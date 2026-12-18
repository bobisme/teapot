//! bn-2zg9: recovery from a runtime impersonate override, on loopback.
//!
//! A job's first native challenge switches the exact host to the
//! impersonate backend, on every port. A POST whose body the backend refuses
//! (here: one past a small request-body limit, bn-1x3zm; the backend sends
//! bodies since then) is refused before any peer sees a byte, on both ports,
//! through replay and through the relay, and the refusal names the backend,
//! the host and `teapot upstream override clear HOST`. After the clear the same POST goes
//! native on both ports; a later challenge is reported once and switches
//! nothing back. No refusal falls back to native on its own.

#![cfg(feature = "impersonate")]

use std::io::{self, Read, Write};
use std::net::TcpListener;
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::thread;
use std::time::Duration;

use asupersync::io::{AsyncReadExt, AsyncWriteExt};
use asupersync::net::tcp::TcpListenerApi;
use serde_json::json;
use teapot_api::registry::{AuditError, AuditRecord, CommandError, CommandLine, Exit};
use teapot_core::flow::connection::UpstreamBackend;
use teapot_core::flow::{
    ConnectionFacts, Destination, Headers, HttpVersion, Request, RequestLine, Scheme, Timing,
    WireBytes,
};
use teapot_core::names::canonical::canonicalize_server_name;
use teapot_engine::challenge::{ChallengeSwitcher, SwitchAudit, SwitchNotice, SwitchOutcome};
use teapot_engine::dispatch::{ConnContext, ConnSettings};
use teapot_engine::jobs::{JobSpec, Jobs, RequestTarget};
use teapot_engine::pipeline::provenance::ListenerRole;
use teapot_engine::relay::http1::{ConnInfo, RelayParts, serve_http1};
use teapot_engine::replay::{Message, Send as Replay, SendError};
use teapot_engine::sessions::{SendOptions, SessionRequest, SessionSend, Sessions};
use teapot_engine::stop::WorkKind;
use teapot_engine::upstream::backend::BackendChoice;
use teapot_engine::upstream::dial::TcpDialer;
use teapot_engine::upstream::impersonate::ImpersonateBackend;
use teapot_lab::clock::LabClock;
use teapot_lab::resolver::{ScriptedResolver, Step};
use teapot_lab::vnet::VirtualNet;
use teapot_store::config::challenge::ChallengeConfig;

use super::m6_impersonate::{HOST, on_runtime, retry_jobs, tcp_replay_client, unbound};
use teapot_test_support::sock::bounded_within;

const CLEAR: &str = "teapot upstream override clear profile.example.test";
const FIREFOX_UA: &str = "Mozilla/5.0 (X11; Linux x86_64; rv:151.0) Gecko/20100101 Firefox/151.0";
const CHALLENGE: &[u8] = b"HTTP/1.1 403 Forbidden\r\ncf-mitigated: challenge\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
const OK: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";

/// Commits every row at once and keeps it.
#[derive(Default)]
struct Rows(Mutex<Vec<AuditRecord>>);

impl Rows {
    fn commands(&self) -> Vec<String> {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .map(|row| row.command.clone())
            .collect()
    }
}

impl SwitchAudit for Rows {
    fn write_committed<'a>(
        &'a self,
        record: &'a AuditRecord,
    ) -> Pin<Box<dyn std::future::Future<Output = Result<(), AuditError>> + std::marker::Send + 'a>>
    {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(record.clone());
        Box::pin(std::future::ready(Ok(())))
    }
}

/// Answers `answers` connections in order and returns each request read
/// (head and `Content-Length` body).
fn answer(listener: &TcpListener, answers: Vec<&'static [u8]>) -> thread::JoinHandle<Vec<Vec<u8>>> {
    let listener = listener.try_clone().expect("listener clone");
    listener.set_nonblocking(false).expect("blocking peer");
    thread::spawn(move || {
        let mut seen = Vec::new();
        for answer in answers {
            let (stream, peer) = listener.accept().expect("planned connection");
            assert!(peer.ip().is_loopback());
            let mut stream = bounded_within(stream, Duration::from_secs(5));
            let mut request = Vec::new();
            let mut piece = [0_u8; 4096];
            loop {
                let read = stream.read(&mut piece).expect("read request");
                if read == 0 {
                    break;
                }
                request.extend_from_slice(&piece[..read]);
                let text = String::from_utf8_lossy(&request).into_owned();
                if let Some(end) = text.find("\r\n\r\n") {
                    let length = text[..end]
                        .lines()
                        .find_map(|line| {
                            let (name, value) = line.split_once(':')?;
                            name.eq_ignore_ascii_case("content-length")
                                .then(|| value.trim().parse::<usize>().ok())
                                .flatten()
                        })
                        .unwrap_or(0);
                    if request.len() >= end + 4 + length {
                        break;
                    }
                }
            }
            stream.write_all(answer).expect("answer");
            seen.push(request);
        }
        seen
    })
}

/// No connection reached `listener`.
fn untouched(listener: &TcpListener) {
    listener.set_nonblocking(true).expect("nonblocking peer");
    thread::sleep(Duration::from_millis(25));
    assert_eq!(
        listener
            .accept()
            .expect_err("a refused request reached the peer")
            .kind(),
        io::ErrorKind::WouldBlock
    );
}

fn request(port: u16, method: &str, body: Option<&[u8]>) -> Replay {
    let authority = format!("{HOST}:{port}");
    let mut headers = Headers::default();
    headers.push("host", authority.as_bytes());
    headers.push("user-agent", FIREFOX_UA);
    if body.is_some() {
        headers.push("content-type", "application/x-www-form-urlencoded");
    }
    Replay::replay(
        Message::Request {
            request: Box::new(Request {
                line: Some(RequestLine {
                    method: WireBytes::from(method),
                    target: WireBytes::from("/orders"),
                    version: HttpVersion::Http11,
                }),
                headers,
                body: None,
                trailers: None,
                raw_head: WireBytes::default(),
                anomalies: Vec::new(),
                timing: Timing::starting(time::OffsetDateTime::UNIX_EPOCH),
            }),
            body: body.map(<[u8]>::to_vec),
        },
        Destination {
            scheme: Scheme::Http,
            host: HOST.to_owned(),
            port,
        },
        None,
    )
}

/// Runs one admitted job GET to `port` and returns the job's notices.
fn challenged_job(jobs: &Jobs, sender: &Sender, port: u16) -> Vec<SwitchNotice> {
    let (jobs, sender) = (jobs.clone(), sender.clone());
    on_runtime(move |cx| async move {
        let handle = jobs
            .start(&cx, JobSpec::new("crawl", json!({})).max_requests(8))
            .await
            .expect("job starts");
        let job = handle.job_ref();
        let id = job.id().0;
        let mut send = request(port, "GET", None);
        send.kind = WorkKind::Job;
        send.job = Some(job.id());
        let admission = job
            .admit(&cx, "override lab", &RequestTarget::new("http", HOST, port))
            .await
            .expect("admitted");
        let answered = sender
            .send(
                &cx,
                SessionRequest::new(send, None)
                    .with_options(SendOptions::default().in_job(job.clone())),
            )
            .await
            .expect("challenged job request");
        admission.sent();
        if !answered.job_block_accounted() {
            job.record_block(HOST, answered.blocked());
        }
        drop(job);
        let _ = handle.finish(json!({}));
        jobs.challenge_notices(id)
    })
}

type Sender = SessionSend<ScriptedResolver, TcpDialer>;

/// bn-1x3zm: a request-body limit below every POST body here, so the
/// backend refuses those POSTs before it connects.
const SMALL_BODY_LIMIT: u64 = 4;

fn assert_override_refusal(error: &SendError) {
    let SendError::BackendRefused { code, message, fix } = error else {
        panic!("not a backend refusal: {error:?}");
    };
    assert_eq!(*code, "backend-refused");
    for needle in [
        "the impersonate backend refused the request to profile.example.test",
        "request-body limit",
        "nothing was sent",
        "because a challenge switched it",
        CLEAR,
    ] {
        assert!(message.contains(needle), "{needle:?} in {message}");
    }
    assert_eq!(fix.as_ref().map(CommandLine::as_str), Some(CLEAR));
    let command = CommandError::from(error);
    assert_eq!(command.exit(), Exit::Refused);
    assert_eq!(command.reason(), "backend-refused");
    assert_eq!(command.fix(), Some(CLEAR));
}

#[test]
fn a_switched_host_refuses_a_post_on_every_port_and_its_clear_sends_it_native() {
    let first = TcpListener::bind("127.0.0.1:0").expect("first port");
    let second = TcpListener::bind("127.0.0.1:0").expect("second port");
    let (one, two) = (
        first.local_addr().expect("first").port(),
        second.local_addr().expect("second").port(),
    );
    let clock = LabClock::default().shared();
    let gate = unbound(clock.clone());
    let backends = Arc::new(BackendChoice::default());
    let other = canonicalize_server_name(b"other.example.test").expect("other host");
    backends.set_override(other.clone(), Some(UpstreamBackend::Impersonate));
    let replay = tcp_replay_client(
        clock.clone(),
        &gate,
        Arc::clone(&backends),
        ImpersonateBackend::spawn_with_body_limit("chrome-149", &[], SMALL_BODY_LIMIT)
            .expect("impersonate backend"),
        first.local_addr().expect("first"),
    );
    let rows = Arc::new(Rows::default());
    let switcher = ChallengeSwitcher::new(
        ChallengeConfig {
            auto_impersonate: true,
            ..ChallengeConfig::default()
        },
        Arc::clone(&backends),
        gate.scope().clone(),
        Arc::clone(&rows) as Arc<dyn SwitchAudit>,
        Arc::new(|| None),
        clock.clone(),
    );
    let jobs = retry_jobs(&clock, &gate);
    let sender = SessionSend::new(replay.clone(), Sessions::new(clock.clone()))
        .with_challenge_switch(switcher);
    let host = canonicalize_server_name(HOST.as_bytes()).expect("host");
    let body: &[u8] = b"order=1&token=lab-secret";

    // A job's challenged GET switches the host; its one retry goes out over
    // the impersonate backend.
    let switch_peer = answer(&first, vec![CHALLENGE, OK]);
    let notices = challenged_job(&jobs, &sender, one);
    assert_eq!(switch_peer.join().expect("switch peer").len(), 2);
    assert_eq!(notices.len(), 1, "{notices:?}");
    assert_eq!(notices[0].outcome, SwitchOutcome::Switched);
    assert_eq!(backends.for_host(&host), UpstreamBackend::Impersonate);

    // A POST with a body past the limit is refused before any byte, on both
    // ports.
    for port in [one, two] {
        let error = on_runtime({
            let replay = replay.clone();
            move |cx| async move { replay.send(&cx, &request(port, "POST", Some(body))).await }
        })
        .expect_err("refused before sending");
        assert_override_refusal(&error);
        assert!(!error.to_string().contains("lab-secret"), "{error}");
    }
    untouched(&first);
    untouched(&second);
    assert_eq!(
        backends.for_host(&host),
        UpstreamBackend::Impersonate,
        "no fallback"
    );

    // The clear: this host goes native on every port; the other is kept.
    backends
        .clear_override(&host, clock.now_utc())
        .expect("cleared");
    assert_eq!(backends.for_host(&host), UpstreamBackend::Native);
    assert_eq!(backends.for_host(&other), UpstreamBackend::Impersonate);
    for (listener, port) in [(&first, one), (&second, two)] {
        let peer = answer(listener, vec![OK]);
        let sent = on_runtime({
            let replay = replay.clone();
            move |cx| async move { replay.send(&cx, &request(port, "POST", Some(body))).await }
        })
        .expect("native POST");
        assert_eq!(sent.hops[0].status, Some(200));
        let seen = peer.join().expect("native peer");
        assert!(
            seen[0].starts_with(b"POST /orders HTTP/1.1\r\n"),
            "{seen:?}"
        );
        assert!(seen[0].ends_with(body), "{seen:?}");
    }

    // A later challenge is reported once, with no retry and no switch.
    let again_peer = answer(&first, vec![CHALLENGE]);
    let notices = challenged_job(&jobs, &sender, one);
    jobs.shutdown("override lab complete");
    assert_eq!(again_peer.join().expect("again peer").len(), 1);
    untouched(&first);
    assert_eq!(notices.len(), 1, "{notices:?}");
    assert_eq!(notices[0].outcome, SwitchOutcome::Cleared);
    assert_eq!(backends.for_host(&host), UpstreamBackend::Native);
    assert_eq!(
        rows.commands(),
        ["challenge.auto-impersonate"],
        "one switch"
    );
}

/// The relay refuses a browser's POST to an overridden host with the same
/// recovery, and nothing reaches the peer.
#[test]
fn the_relay_refusal_of_a_post_to_a_switched_host_names_the_clear() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("loopback peer");
    let peer_addr = listener.local_addr().expect("peer address");
    let backends = Arc::new(BackendChoice::default());
    let host = canonicalize_server_name(HOST.as_bytes()).expect("host");
    backends.set_override(host, Some(UpstreamBackend::Impersonate));
    let resolver = ScriptedResolver::new().script(HOST, [Step::answer([peer_addr.ip()])]);
    let net = VirtualNet::new();
    let inbound = net.listen("127.0.0.1:18191".parse().expect("virtual listener"));
    let clock = LabClock::default().shared();
    let gate = unbound(clock.clone());
    let mut relay = RelayParts::new(Arc::clone(&gate), vec![inbound.addr()]);
    relay.backends = backends;
    relay.impersonate = Some(
        ImpersonateBackend::spawn_with_body_limit("chrome-149", &[], SMALL_BODY_LIMIT)
            .expect("backend"),
    );
    let settings = ConnSettings::new(Duration::from_secs(5), Duration::from_secs(5));
    let ctx = ConnContext::new(clock, Arc::new(resolver), Arc::new(net.clone()), settings)
        .with_relay(relay);
    let request = format!(
        "POST http://{HOST}:{port}/orders HTTP/1.1\r\nHost: {HOST}:{port}\r\nUser-Agent: {FIREFOX_UA}\r\nContent-Length: 7\r\nConnection: close\r\n\r\norder=1",
        port = peer_addr.port(),
    );
    let response = on_runtime(move |cx| async move {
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
        client
            .write_all(request.as_bytes())
            .await
            .expect("write request");
        let mut response = Vec::new();
        client
            .read_to_end(&mut response)
            .await
            .expect("read response");
        task.join(&cx).await.expect("relay ends");
        peers.stop(&cx).await;
        response
    });
    let text = String::from_utf8_lossy(&response);
    assert!(text.starts_with("HTTP/1.1 403"), "{text}");
    for needle in [
        "impersonate backend refused",
        "request-body limit",
        "nothing was sent",
        CLEAR,
    ] {
        assert!(text.contains(needle), "{needle:?} in {text}");
    }
    untouched(&listener);
}
