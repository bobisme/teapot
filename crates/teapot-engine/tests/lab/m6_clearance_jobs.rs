//! bn-33km: Contained clearance job integration and resource cleanup tests.

#![cfg(feature = "impersonate")]

use std::collections::BTreeMap;
use std::future::Future;
use std::io::{self, Read as _, Write as _};
use std::net::TcpListener;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::task::{Context, Poll, Wake, Waker};
use std::time::Duration;

use asupersync::Cx;
use asupersync::time::sleep;
use rcgen::{CertificateParams, KeyPair};
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{ServerConfig, ServerConnection, StreamOwned};
use serde_json::json;
use teapot_core::flow::Scheme;
use teapot_core::flow::connection::UpstreamBackend;
use teapot_core::session::{ClearanceRecordId, EgressIdentity, Secret, TransportGeneration};
use teapot_engine::clearance::jobs::{CoalescingSolver, SolveError, SolveRequest, Solved, Solver};
use teapot_engine::clearance::{AlpnOffer, CapturedClearance, Clearances, FixedEgress};
use teapot_engine::gate::window::RequestTime;
use teapot_engine::jobs::{JobSpec, RequestTarget};
use teapot_engine::replay::outcome::Outcome;
use teapot_engine::sessions::{SendOptions, SessionRequest, SessionSend, Sessions};
use teapot_engine::stop::WorkKind;
use teapot_engine::upstream::backend::BackendChoice;
use teapot_engine::upstream::impersonate::ImpersonateBackend;
use teapot_lab::clock::LabClock;

use super::m6_impersonate::{
    HOST, clearance_with_stopped_writer, on_runtime, replay_request, retry_jobs,
    retry_jobs_with_host_limit, retry_jobs_with_time, serve_responses_and_count, tcp_replay_client,
    tcp_replay_client_with_time, unbound,
};

#[derive(Debug)]
struct FakeBrowser {
    calls: AtomicU64,
    requests: Mutex<Vec<SolveRequest>>,
    clearances: Clearances,
}

impl FakeBrowser {
    const fn new(clearances: Clearances) -> Self {
        Self {
            calls: AtomicU64::new(0),
            requests: Mutex::new(Vec::new()),
            clearances,
        }
    }
}

impl Solver for FakeBrowser {
    fn solve<'a>(
        &'a self,
        _cx: &'a Cx,
        request: SolveRequest,
    ) -> Pin<Box<dyn Future<Output = Result<Solved, SolveError>> + Send + 'a>> {
        Box::pin(async move {
            self.calls.fetch_add(1, Ordering::AcqRel);
            self.requests
                .lock()
                .expect("fake requests")
                .push(request.clone());
            let mut destination = request.destination.clone();
            destination.scheme = Scheme::Https;
            let recorded = self
                .clearances
                .record(
                    &destination,
                    CapturedClearance {
                        cookies: BTreeMap::from([(
                            "cf_clearance".to_owned(),
                            Secret::new("fake-solve-clearance"),
                        )]),
                        user_agent: Secret::new("FakeSolveBrowser/1"),
                        client_hints: BTreeMap::new(),
                        earned_at: time::OffsetDateTime::UNIX_EPOCH,
                        expires_at: None,
                        alpn: AlpnOffer::Http1,
                    },
                )
                .expect("fake solve records clearance");
            Ok(Solved {
                host: recorded.host().to_owned(),
                record_id: recorded.record_id(),
            })
        })
    }
}

#[derive(Debug, Default)]
struct UnavailableBrowser {
    calls: AtomicU64,
}

impl Solver for UnavailableBrowser {
    fn solve<'a>(
        &'a self,
        _cx: &'a Cx,
        _request: SolveRequest,
    ) -> Pin<Box<dyn Future<Output = Result<Solved, SolveError>> + Send + 'a>> {
        Box::pin(async move {
            self.calls.fetch_add(1, Ordering::AcqRel);
            Err(SolveError::Unavailable)
        })
    }
}

#[derive(Debug, Default)]
struct StoppingBrowser {
    active: AtomicU64,
}

#[derive(Debug)]
struct PausedBrowser {
    calls: AtomicU64,
    release: AtomicBool,
    record_id: ClearanceRecordId,
}

impl Default for PausedBrowser {
    fn default() -> Self {
        Self {
            calls: AtomicU64::new(0),
            release: AtomicBool::new(false),
            record_id: ClearanceRecordId::from_bytes([0x33; 16]),
        }
    }
}

impl Solver for PausedBrowser {
    fn solve<'a>(
        &'a self,
        cx: &'a Cx,
        request: SolveRequest,
    ) -> Pin<Box<dyn Future<Output = Result<Solved, SolveError>> + Send + 'a>> {
        Box::pin(async move {
            self.calls.fetch_add(1, Ordering::AcqRel);
            while !self.release.load(Ordering::Acquire) {
                sleep(cx.now(), Duration::from_millis(5)).await;
            }
            Ok(Solved {
                host: request.destination.host,
                record_id: self.record_id,
            })
        })
    }
}

/// Polls `future` exactly once with the calling task's waker.
async fn poll_once<F: Future + ?Sized>(mut future: Pin<&mut F>) -> Poll<F::Output> {
    std::future::poll_fn(move |task| Poll::Ready(future.as_mut().poll(task))).await
}

/// A waker that counts its wakes, so a test can assert one fired.
#[derive(Debug, Default)]
struct CountingWake(AtomicU64);

impl CountingWake {
    fn count(&self) -> u64 {
        self.0.load(Ordering::Acquire)
    }
}

impl Wake for CountingWake {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.0.fetch_add(1, Ordering::AcqRel);
    }
}

/// A TLS peer for two concurrent challenged originals and one retry. A solve
/// is only started for an HTTPS destination (bn-3a87).
fn serve_two_concurrent_challenges(
    listener: TcpListener,
) -> (mpsc::Receiver<Vec<Vec<u8>>>, std::thread::JoinHandle<()>) {
    let (tx, rx) = mpsc::sync_channel(1);
    let config = tls_server_config();
    let peer = std::thread::spawn(move || {
        let accept = |listener: &TcpListener| {
            let (stream, address) = listener.accept().expect("planned TLS connection");
            assert!(address.ip().is_loopback());
            stream
                .set_read_timeout(Some(Duration::from_secs(3)))
                .expect("peer read timeout");
            StreamOwned::new(
                ServerConnection::new(Arc::clone(&config)).expect("TLS connection"),
                stream,
            )
        };
        let read_head = |stream: &mut StreamOwned<ServerConnection, std::net::TcpStream>| {
            let mut request = Vec::new();
            let mut piece = [0_u8; 1024];
            while !request.windows(4).any(|window| window == b"\r\n\r\n") {
                let read = stream.read(&mut piece).expect("read TLS request");
                assert_ne!(read, 0, "request head ended early");
                request.extend_from_slice(&piece[..read]);
            }
            request
        };
        let mut originals = Vec::new();
        let mut original_streams = Vec::new();
        for _ in 0..2 {
            let mut stream = accept(&listener);
            originals.push(read_head(&mut stream));
            original_streams.push(stream);
        }
        let challenge = b"HTTP/1.1 403 Forbidden\r\ncf-mitigated: challenge\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
        for stream in &mut original_streams {
            stream.write_all(challenge).expect("write challenge");
            stream.flush().expect("flush challenge");
        }
        drop(original_streams);

        let mut requests = originals;
        let mut stream = accept(&listener);
        requests.push(read_head(&mut stream));
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
            .expect("write answer");
        stream.flush().expect("flush answer");
        tx.send(requests).expect("return requests");
    });
    (rx, peer)
}

impl Solver for StoppingBrowser {
    fn solve<'a>(
        &'a self,
        cx: &'a Cx,
        request: SolveRequest,
    ) -> Pin<Box<dyn Future<Output = Result<Solved, SolveError>> + Send + 'a>> {
        Box::pin(async move {
            self.active.fetch_add(1, Ordering::AcqRel);
            while request.job.ending().is_none() {
                sleep(cx.now(), Duration::from_millis(5)).await;
            }
            self.active.fetch_sub(1, Ordering::AcqRel);
            Err(SolveError::EngineStopped)
        })
    }
}

fn generation() -> TransportGeneration {
    TransportGeneration::parse("00000000000000000000000000000033").expect("generation")
}

fn tls_server_config() -> Arc<ServerConfig> {
    let key = KeyPair::generate().expect("TLS key");
    let certificate = CertificateParams::new(vec![HOST.to_owned()])
        .expect("TLS names")
        .self_signed(&key)
        .expect("TLS certificate");
    let mut config =
        ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions()
            .expect("TLS versions")
            .with_no_client_auth()
            .with_single_cert(
                vec![certificate.der().clone()],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
            )
            .expect("TLS server config");
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Arc::new(config)
}

fn serve_tls_responses_and_count(
    listener: TcpListener,
    responses: Vec<Vec<u8>>,
) -> (
    std::sync::mpsc::Receiver<Vec<Vec<u8>>>,
    std::thread::JoinHandle<()>,
) {
    let config = tls_server_config();
    let (requests_tx, requests_rx) = std::sync::mpsc::sync_channel(1);
    let peer = std::thread::spawn(move || {
        let mut requests = Vec::new();
        for response in responses {
            let (stream, _) = listener.accept().expect("planned TLS connection");
            stream
                .set_read_timeout(Some(Duration::from_secs(3)))
                .expect("TLS peer timeout");
            let connection = ServerConnection::new(Arc::clone(&config)).expect("TLS connection");
            let mut stream = StreamOwned::new(connection, stream);
            let mut request = Vec::new();
            let mut piece = [0_u8; 1024];
            while !request.windows(4).any(|window| window == b"\r\n\r\n") {
                let read = stream.read(&mut piece).expect("read TLS request");
                assert_ne!(read, 0, "TLS request head ended early");
                request.extend_from_slice(&piece[..read]);
            }
            requests.push(request);
            stream.write_all(&response).expect("write TLS response");
            stream.flush().expect("flush TLS response");
        }
        listener
            .set_nonblocking(true)
            .expect("TLS counting listener");
        let until = std::time::Instant::now() + Duration::from_millis(250);
        while std::time::Instant::now() < until {
            match listener.accept() {
                Ok(_) => requests.push(Vec::new()),
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(error) => panic!("count extra TLS request: {error}"),
            }
        }
        requests_tx.send(requests).expect("return TLS requests");
    });
    (requests_rx, peer)
}

#[test]
fn fake_browser_second_challenge_drops_clearance_and_stops_host_without_looping() {
    // Also run as a child by a witness test (bn-2sce).
    teapot_test_support::exit_with_parent();
    let listener = TcpListener::bind("127.0.0.1:0").expect("challenge peer");
    let address = listener.local_addr().expect("peer address");
    let challenge = b"HTTP/1.1 403 Forbidden\r\ncf-mitigated: challenge\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec();
    let (requests_rx, peer) =
        serve_tls_responses_and_count(listener, vec![challenge.clone(), challenge]);

    let clock = LabClock::default().shared();
    let gate = unbound(clock.clone());
    let replay = tcp_replay_client(
        clock.clone(),
        &gate,
        Arc::new(BackendChoice::default()),
        ImpersonateBackend::spawn("chrome-149", &[]).expect("impersonate backend"),
        address,
    );
    let clearances = Clearances::memory(clock.clone());
    clearances.bind_egress_provider(Arc::new(FixedEgress::new(EgressIdentity::direct(
        generation(),
        UpstreamBackend::Native,
    ))));
    let fake = Arc::new(FakeBrowser::new(clearances.clone()));
    let sender =
        SessionSend::new(replay, Sessions::new(clock.clone())).with_clearances(clearances.clone());
    sender.attach_clearance_solver(fake.clone());
    let jobs = retry_jobs(&clock, &gate);

    let (sent, stopped, counters, result) = on_runtime(move |cx| async move {
        let handle = jobs
            .start(
                &cx,
                JobSpec::new("scan", json!({}))
                    .max_requests(4)
                    .solve()
                    .headed_solve(true),
            )
            .await
            .expect("job starts");
        let job = handle.job_ref();
        let mut request = replay_request(address, Scheme::Https);
        request.kind = WorkKind::Job;
        request.job = Some(job.id());
        let admission = job
            .admit(
                &cx,
                "original challenge",
                &RequestTarget::new("https", HOST, address.port()),
            )
            .await
            .expect("original admitted");
        let outcome = sender
            .send(
                &cx,
                SessionRequest::new(request, None)
                    .with_options(SendOptions::default().in_job(job.clone())),
            )
            .await
            .expect("one solve and retry");
        admission.sent();
        if !outcome.job_block_accounted() {
            job.record_block(HOST, outcome.blocked());
        }
        let stopped = job.host_stopped(HOST);
        let counters = job.counters();
        drop(job);
        let result = handle.finish(json!({})).result;
        jobs.shutdown("clearance solve test complete");
        (outcome, stopped, counters, result)
    });

    assert_eq!(fake.calls.load(Ordering::Acquire), 1, "one solve only");
    let requests = requests_rx
        .recv_timeout(Duration::from_secs(3))
        .expect("peer request count");
    peer.join().expect("peer");
    assert_eq!(requests.len(), 2, "one original and one retry");
    let solved = fake.requests.lock().expect("fake requests");
    assert_eq!(solved.len(), 1);
    assert!(solved[0].headed);
    assert!(solved[0].url.ends_with("/controlled"), "{}", solved[0].url);
    // This focused replay has no capture sink, so it cannot allocate a flow
    // id; listener provenance uses this field whenever production capture
    // supplies one.
    assert!(solved[0].parent.is_none());
    drop(solved);
    assert!(stopped, "second challenge stops this host");
    assert_eq!(counters.sent, 2, "original and retry count once each");
    assert_eq!(counters.blocked, 2, "each challenge counts once");
    assert_eq!(clearances.count(), 0, "failed retry drops the clearance");
    let hop = sent.replayed.hops.first().expect("retry hop");
    assert!(matches!(hop.outcome, Outcome::Complete));
    assert!(hop.tags.iter().any(|tag| tag == "retry:clearance"));
    assert!(
        result
            .get("clearance_solve_errors")
            .is_some_and(|errors| errors.as_array().is_some_and(|errors| errors.len() == 1)),
        "clear error is retained: {result}"
    );
    // bn-dmw5: a challenge still there after the solve is a failed solve.
    assert_eq!(
        result["challenged_not_cleared"],
        json!([{
            "host": HOST,
            "reason": "the one clearance retry after the solve was challenged again",
        }]),
        "{result}"
    );
}

#[test]
fn later_challenge_in_the_same_job_revokes_exact_clearance_without_a_fresh_solve() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("challenge peer");
    let address = listener.local_addr().expect("peer address");
    let challenge = b"HTTP/1.1 403 Forbidden\r\ncf-mitigated: challenge\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec();
    let answer = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok".to_vec();
    let (requests_rx, peer) =
        serve_tls_responses_and_count(listener, vec![challenge.clone(), answer, challenge]);
    let clock = LabClock::default().shared();
    let gate = unbound(clock.clone());
    let replay = tcp_replay_client(
        clock.clone(),
        &gate,
        Arc::new(BackendChoice::default()),
        ImpersonateBackend::spawn("chrome-149", &[]).expect("impersonate backend"),
        address,
    );
    let clearances = Clearances::memory(clock.clone());
    clearances.bind_egress_provider(Arc::new(FixedEgress::new(EgressIdentity::direct(
        generation(),
        UpstreamBackend::Native,
    ))));
    let browser = Arc::new(FakeBrowser::new(clearances.clone()));
    let sender =
        SessionSend::new(replay, Sessions::new(clock.clone())).with_clearances(clearances.clone());
    sender.attach_clearance_solver(browser.clone());
    let jobs = retry_jobs(&clock, &gate);

    let (stopped, counters, result) = on_runtime(move |cx| async move {
        let handle = jobs
            .start(&cx, JobSpec::new("scan", json!({})).max_requests(6).solve())
            .await
            .expect("job starts");
        let job = handle.job_ref();
        for label in ["first challenge", "later challenge"] {
            let mut request = replay_request(address, Scheme::Https);
            request.kind = WorkKind::Job;
            request.job = Some(job.id());
            let admission = job
                .admit(
                    &cx,
                    label,
                    &RequestTarget::new("https", HOST, address.port()),
                )
                .await
                .expect("original admitted");
            let sent = sender
                .send(
                    &cx,
                    SessionRequest::new(request, None)
                        .with_options(SendOptions::default().in_job(job.clone())),
                )
                .await
                .expect("send result");
            admission.sent();
            if !sent.job_block_accounted() {
                job.record_block(HOST, sent.blocked());
            }
        }
        let stopped = job.host_stopped(HOST);
        let counters = job.counters();
        drop(job);
        let result = handle.finish(json!({})).result;
        jobs.shutdown("later challenge test complete");
        (stopped, counters, result)
    });

    assert!(stopped, "later challenge is terminal for the host");
    assert_eq!(browser.calls.load(Ordering::Acquire), 1, "no second solve");
    assert_eq!(
        clearances.count(),
        0,
        "the exact applied clearance is revoked"
    );
    assert_eq!(counters.sent, 3, "original, retry, later original");
    assert_eq!(counters.blocked, 2, "both original challenges count once");
    assert!(
        result.to_string().contains("later challenge was terminal"),
        "truthful terminal reason is retained: {result}"
    );
    let requests = requests_rx
        .recv_timeout(Duration::from_secs(3))
        .expect("peer request count");
    peer.join().expect("peer");
    assert_eq!(requests.len(), 3, "no fourth request or fresh solve loop");
}

#[test]
fn missing_browser_preserves_blocking_and_does_not_consume_the_host_solve_allowance() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("challenge peer");
    let address = listener.local_addr().expect("peer address");
    let challenge = b"HTTP/1.1 403 Forbidden\r\ncf-mitigated: challenge\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec();
    let (requests_rx, peer) =
        serve_tls_responses_and_count(listener, vec![challenge.clone(), challenge]);

    let clock = LabClock::default().shared();
    let gate = unbound(clock.clone());
    let replay = tcp_replay_client(
        clock.clone(),
        &gate,
        Arc::new(BackendChoice::default()),
        ImpersonateBackend::spawn("chrome-149", &[]).expect("impersonate backend"),
        address,
    );
    let clearances = Clearances::memory(clock.clone());
    let missing = Arc::new(UnavailableBrowser::default());
    let sender = SessionSend::new(replay, Sessions::new(clock.clone())).with_clearances(clearances);
    sender.attach_clearance_solver(missing.clone());
    let jobs = retry_jobs(&clock, &gate);

    let (outcomes, stopped, counters, failure, not_cleared) = on_runtime(move |cx| async move {
        let handle = jobs
            .start(&cx, JobSpec::new("scan", json!({})).max_requests(2).solve())
            .await
            .expect("job starts");
        let job = handle.job_ref();
        let mut outcomes = Vec::new();
        for label in [
            "first challenge",
            "later challenge while Chromium is absent",
        ] {
            let mut request = replay_request(address, Scheme::Https);
            request.kind = WorkKind::Job;
            request.job = Some(job.id());
            let admission = job
                .admit(
                    &cx,
                    label,
                    &RequestTarget::new("https", HOST, address.port()),
                )
                .await
                .expect("challenge admitted");
            let outcome = sender
                .send(
                    &cx,
                    SessionRequest::new(request, None)
                        .with_options(SendOptions::default().in_job(job.clone())),
                )
                .await
                .expect("ordinary challenge is returned");
            admission.sent();
            if !outcome.job_block_accounted() {
                job.record_block(HOST, outcome.blocked());
            }
            outcomes.push(outcome);
        }
        let stopped = job.host_stopped(HOST);
        let counters = job.counters();
        let failure = job.clearance_solve_failure(HOST);
        let (not_cleared, _) = job.challenged_not_cleared();
        drop(job);
        let _ = handle.finish(json!({}));
        jobs.shutdown("missing-browser test complete");
        (outcomes, stopped, counters, failure, not_cleared)
    });

    assert_eq!(
        missing.calls.load(Ordering::Acquire),
        2,
        "Unavailable is environmental and does not consume the job's host-wide solve allowance"
    );
    let requests = requests_rx
        .recv_timeout(Duration::from_secs(3))
        .expect("peer request count");
    peer.join().expect("peer");
    assert_eq!(requests.len(), 2, "unavailable browser never retries");
    assert!(
        outcomes.iter().all(|outcome| outcome.blocked().is_some()),
        "every ordinary challenge remains outwardly visible"
    );
    assert!(
        !stopped,
        "browser absence does not permanently stop the host"
    );
    assert_eq!(counters.sent, 2);
    assert_eq!(counters.blocked, 2);
    // bn-dmw5: no browser ran, so it is no failed solve; the host is still
    // reported as challenged and not cleared, with why.
    assert_eq!(failure, None);
    assert_eq!(not_cleared.len(), 1, "{not_cleared:?}");
    assert_eq!(
        not_cleared[0].reason,
        "no Chromium is available for a contained clearance solve"
    );
    assert!(!not_cleared[0].failed_solve);
}

/// bn-3a87: `Clearances::record` refuses a non-HTTPS destination, so a solve
/// for a plain-HTTP host could never store a clearance. The solver refuses
/// it before any browser starts. The send is returned as the ordinary
/// challenge, the host is reported as challenged and not cleared with the
/// reason, and nothing is stopped or counted as a failed solve: no browser
/// ran, as when Chromium is absent.
#[test]
fn a_plain_http_challenge_starts_no_browser_and_the_report_says_why() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("challenge peer");
    let address = listener.local_addr().expect("peer address");
    let challenge = b"HTTP/1.1 403 Forbidden\r\ncf-mitigated: challenge\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec();
    let (requests_rx, peer) =
        serve_responses_and_count(listener, vec![challenge.clone(), challenge]);

    let clock = LabClock::default().shared();
    let gate = unbound(clock.clone());
    let replay = tcp_replay_client(
        clock.clone(),
        &gate,
        Arc::new(BackendChoice::default()),
        ImpersonateBackend::spawn("chrome-149", &[]).expect("impersonate backend"),
        address,
    );
    let clearances = Clearances::memory(clock.clone());
    // A browser that would record a clearance and let the retry go out, if
    // it were ever started.
    let browser = Arc::new(FakeBrowser::new(clearances.clone()));
    let sender = SessionSend::new(replay, Sessions::new(clock.clone())).with_clearances(clearances);
    sender.attach_clearance_solver(browser.clone());
    let jobs = retry_jobs(&clock, &gate);

    let (outcomes, stopped, counters, failure, not_cleared) = on_runtime(move |cx| async move {
        let handle = jobs
            .start(&cx, JobSpec::new("scan", json!({})).max_requests(2).solve())
            .await
            .expect("job starts");
        let job = handle.job_ref();
        let mut outcomes = Vec::new();
        for label in ["first plain challenge", "second plain challenge"] {
            let mut request = replay_request(address, Scheme::Http);
            request.kind = WorkKind::Job;
            request.job = Some(job.id());
            let admission = job
                .admit(
                    &cx,
                    label,
                    &RequestTarget::new("http", HOST, address.port()),
                )
                .await
                .expect("challenge admitted");
            let outcome = sender
                .send(
                    &cx,
                    SessionRequest::new(request, None)
                        .with_options(SendOptions::default().in_job(job.clone())),
                )
                .await
                .expect("ordinary challenge is returned");
            admission.sent();
            if !outcome.job_block_accounted() {
                job.record_block(HOST, outcome.blocked());
            }
            outcomes.push(outcome);
        }
        let stopped = job.host_stopped(HOST);
        let counters = job.counters();
        let failure = job.clearance_solve_failure(HOST);
        let (not_cleared, _) = job.challenged_not_cleared();
        drop(job);
        let _ = handle.finish(json!({}));
        jobs.shutdown("plain http solve test complete");
        (outcomes, stopped, counters, failure, not_cleared)
    });

    assert_eq!(
        browser.calls.load(Ordering::Acquire),
        0,
        "a solve that could never record a clearance never reaches the browser"
    );
    let requests = requests_rx
        .recv_timeout(Duration::from_secs(3))
        .expect("peer request count");
    peer.join().expect("peer");
    assert_eq!(requests.len(), 2, "no retry went out");
    assert!(
        outcomes.iter().all(|outcome| outcome.blocked().is_some()),
        "every ordinary challenge remains outwardly visible"
    );
    assert!(!stopped, "refusing the solve does not stop the host");
    assert_eq!(counters.sent, 2);
    assert_eq!(counters.blocked, 2);
    assert_eq!(failure, None, "no browser ran, so no solve failed");
    assert_eq!(not_cleared.len(), 1, "{not_cleared:?}");
    assert_eq!(not_cleared[0].host, HOST);
    assert_eq!(
        not_cleared[0].reason,
        "plain HTTP: a clearance cannot be stored"
    );
    assert!(!not_cleared[0].failed_solve);
}

/// bn-3a87: the solver-level half. A plain-HTTP solve is refused before the
/// browser and before the job's one-solve ledger, so it neither starts a
/// browser nor spends the host's allowance: an HTTPS solve for the same host
/// still makes exactly one, and a failure of it still skips later ones.
#[test]
fn a_plain_http_solve_is_refused_without_spending_the_hosts_one_https_solve() {
    let clock = LabClock::default().shared();
    let gate = unbound(clock.clone());
    let jobs = retry_jobs(&clock, &gate);
    let browser = Arc::new(NeverClearsHost::default());
    browser.release.store(true, Ordering::Release);
    let solver = Arc::new(CoalescingSolver::new(browser.clone()));
    let observed = browser;
    on_runtime(move |cx| async move {
        let handle = jobs
            .start(&cx, JobSpec::new("scan", json!({})).solve())
            .await
            .expect("job starts");
        let job = handle.job_ref();
        let request_for = |scheme: Scheme, port: u16| SolveRequest {
            job: job.clone(),
            url: format!("{}://{HOST}:{port}/a", scheme.as_str()),
            destination: teapot_core::flow::Destination {
                scheme,
                host: HOST.to_owned(),
                port,
            },
            parent: None,
            vendor: "cloudflare".to_owned(),
            headed: false,
        };

        for _ in 0..3 {
            assert_eq!(
                solver.solve(&cx, request_for(Scheme::Http, 80)).await,
                Err(SolveError::PlainHttp)
            );
        }
        assert_eq!(observed.solves_for(HOST), 0, "no browser for plain HTTP");
        assert_eq!(job.clearance_solve_failure(HOST), None);
        assert_eq!(job.challenged_not_cleared().0.len(), 0);

        // The HTTPS solve for the host is still its one solve.
        assert_eq!(
            solver.solve(&cx, request_for(Scheme::Https, 443)).await,
            Err(SolveError::Budget(
                "time budget of 90 seconds was exhausted".to_owned()
            ))
        );
        assert_eq!(observed.solves_for(HOST), 1, "exactly one HTTPS solve");
        assert_eq!(
            solver.solve(&cx, request_for(Scheme::Https, 443)).await,
            Err(SolveError::FailedEarlier(NEVER_CLEARED.to_owned()))
        );
        // Plain HTTP is still refused as such after a failure.
        assert_eq!(
            solver.solve(&cx, request_for(Scheme::Http, 80)).await,
            Err(SolveError::PlainHttp)
        );
        assert_eq!(observed.solves_for(HOST), 1, "still one browser");

        drop(job);
        let _ = handle.finish(json!({}));
        jobs.shutdown("plain http solver test complete");
    });
}

#[test]
fn original_challenge_reaching_host_limit_is_counted_before_and_prevents_solve_traffic() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("challenge peer");
    let address = listener.local_addr().expect("peer address");
    let challenge = b"HTTP/1.1 403 Forbidden\r\ncf-mitigated: challenge\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec();
    let (requests_rx, peer) = serve_tls_responses_and_count(listener, vec![challenge]);
    let clock = LabClock::default().shared();
    let gate = unbound(clock.clone());
    let replay = tcp_replay_client(
        clock.clone(),
        &gate,
        Arc::new(BackendChoice::default()),
        ImpersonateBackend::spawn("chrome-149", &[]).expect("impersonate backend"),
        address,
    );
    let browser = Arc::new(FakeBrowser::new(Clearances::memory(clock.clone())));
    let sender = SessionSend::new(replay, Sessions::new(clock.clone()));
    sender.attach_clearance_solver(browser.clone());
    let jobs = retry_jobs_with_host_limit(&clock, &gate, 1);

    let (stopped, counters) = on_runtime(move |cx| async move {
        let handle = jobs
            .start(&cx, JobSpec::new("scan", json!({})).max_requests(4).solve())
            .await
            .expect("job starts");
        let job = handle.job_ref();
        let mut request = replay_request(address, Scheme::Https);
        request.kind = WorkKind::Job;
        request.job = Some(job.id());
        let admission = job
            .admit(
                &cx,
                "host-limit challenge",
                &RequestTarget::new("https", HOST, address.port()),
            )
            .await
            .expect("original admitted");
        let sent = sender
            .send(
                &cx,
                SessionRequest::new(request, None)
                    .with_options(SendOptions::default().in_job(job.clone())),
            )
            .await
            .expect("terminal challenge");
        admission.sent();
        assert!(sent.blocked().is_some());
        assert!(sent.job_block_accounted());
        let result = (job.host_stopped(HOST), job.counters());
        drop(job);
        let _ = handle.finish(json!({}));
        jobs.shutdown("host-limit-before-solve test complete");
        result
    });

    assert!(stopped);
    assert_eq!(counters.sent, 1);
    assert_eq!(counters.blocked, 1, "the original challenge counts once");
    assert_eq!(
        browser.calls.load(Ordering::Acquire),
        0,
        "host stop precedes solve"
    );
    let requests = requests_rx
        .recv_timeout(Duration::from_secs(3))
        .expect("peer request count");
    peer.join().expect("peer");
    assert_eq!(
        requests.len(),
        1,
        "no backend or clearance follow-up was sent"
    );
}

#[test]
fn durable_revoke_failure_stops_host_and_never_claims_the_clearance_was_dropped() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("challenge peer");
    let address = listener.local_addr().expect("peer address");
    let challenge = b"HTTP/1.1 403 Forbidden\r\ncf-mitigated: challenge\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec();
    let (requests_rx, peer) =
        serve_tls_responses_and_count(listener, vec![challenge.clone(), challenge]);
    let clock = LabClock::default().shared();
    let gate = unbound(clock.clone());
    let replay = tcp_replay_client(
        clock.clone(),
        &gate,
        Arc::new(BackendChoice::default()),
        ImpersonateBackend::spawn("chrome-149", &[]).expect("impersonate backend"),
        address,
    );
    let (clearances, record_id) = clearance_with_stopped_writer(clock.clone());
    assert_eq!(clearances.count(), 1, "durable row loaded before failure");
    let fake = Arc::new(PausedBrowser {
        calls: AtomicU64::new(0),
        release: AtomicBool::new(true),
        record_id,
    });
    let sender =
        SessionSend::new(replay, Sessions::new(clock.clone())).with_clearances(clearances.clone());
    sender.attach_clearance_solver(fake.clone());
    let jobs = retry_jobs(&clock, &gate);

    let (stopped, counters, result) = on_runtime(move |cx| async move {
        let handle = jobs
            .start(&cx, JobSpec::new("scan", json!({})).max_requests(4).solve())
            .await
            .expect("job starts");
        let job = handle.job_ref();
        let mut request = replay_request(address, Scheme::Https);
        request.kind = WorkKind::Job;
        request.job = Some(job.id());
        let admission = job
            .admit(
                &cx,
                "original challenge",
                &RequestTarget::new("https", HOST, address.port()),
            )
            .await
            .expect("original admitted");
        let outcome = sender
            .send(
                &cx,
                SessionRequest::new(request, None)
                    .with_options(SendOptions::default().in_job(job.clone())),
            )
            .await
            .expect("one solve and retry");
        admission.sent();
        if !outcome.job_block_accounted() {
            job.record_block(HOST, outcome.blocked());
        }
        let stopped = job.host_stopped(HOST);
        let counters = job.counters();
        drop(job);
        let result = handle.finish(json!({})).result;
        jobs.shutdown("failed durable revocation test complete");
        (stopped, counters, result)
    });

    assert_eq!(fake.calls.load(Ordering::Acquire), 1);
    assert_eq!(counters.sent, 2, "original and retry count once each");
    assert_eq!(counters.blocked, 2, "each challenge counts once");
    assert!(
        stopped,
        "revocation failure still stops every later host send"
    );
    assert_eq!(
        clearances.count(),
        1,
        "failed durable revoke retains the row"
    );
    let error = result.to_string();
    assert!(error.contains("clearance revocation failed"), "{error}");
    assert!(!error.contains("clearance dropped"), "{error}");
    let requests = requests_rx
        .recv_timeout(Duration::from_secs(3))
        .expect("peer request count");
    peer.join().expect("peer");
    assert_eq!(requests.len(), 2, "one original and one retry");
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "the two concurrent callers and single shared retry postconditions are one indivisible race regression"
)]
fn concurrent_same_host_challenges_share_one_solve_and_exactly_one_retry() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("challenge peer");
    let address = listener.local_addr().expect("peer address");
    let (requests_rx, peer) = serve_two_concurrent_challenges(listener);
    let clock = LabClock::default().shared();
    let gate = unbound(clock.clone());
    let time = RequestTime {
        connect: Duration::from_secs(2),
        head: Duration::from_secs(2),
        body_idle: Duration::from_secs(2),
    };
    let replay = tcp_replay_client_with_time(
        clock.clone(),
        &gate,
        Arc::new(BackendChoice::default()),
        ImpersonateBackend::spawn("chrome-149", &[]).expect("impersonate backend"),
        address,
        time,
    );
    let browser = Arc::new(PausedBrowser::default());
    let sender = SessionSend::new(replay, Sessions::new(clock.clone()));
    sender.attach_clearance_solver(browser.clone());
    let jobs = retry_jobs_with_time(&clock, &gate, time);
    let observed = browser.clone();
    let (first, second, stopped, counters) = on_runtime(move |cx| async move {
        let handle = jobs
            .start(
                &cx,
                JobSpec::new("scan", json!({}))
                    .max_requests(8)
                    .concurrency(2)
                    .solve(),
            )
            .await
            .expect("job starts");
        let job = handle.job_ref();
        let send_one = |sender: SessionSend<_, _>, job: teapot_engine::jobs::JobRef| {
            let mut request = replay_request(address, Scheme::Https);
            request.kind = WorkKind::Job;
            request.job = Some(job.id());
            move |task_cx: Cx| async move {
                let admission = job
                    .admit(
                        &task_cx,
                        "original concurrent challenge",
                        &RequestTarget::new("https", HOST, address.port()),
                    )
                    .await
                    .expect("original admitted");
                let sent = sender
                    .send(
                        &task_cx,
                        SessionRequest::new(request, None)
                            .with_options(SendOptions::default().in_job(job.clone())),
                    )
                    .await;
                if let Ok(sent) = &sent {
                    admission.sent();
                    if !sent.job_block_accounted() {
                        job.record_block(HOST, sent.blocked());
                    }
                }
                sent
            }
        };
        let mut one = cx
            .spawn(send_one(sender.clone(), job.clone()))
            .expect("first challenged send");
        let mut two = cx
            .spawn(send_one(sender, job.clone()))
            .expect("second challenged send");
        while observed.calls.load(Ordering::Acquire) == 0 {
            sleep(cx.now(), Duration::from_millis(5)).await;
        }
        // Give the second challenged send a scheduling turn while the owner
        // remains paused inside the shared solve.
        for _ in 0..10 {
            asupersync::runtime::yield_now().await;
        }
        observed.release.store(true, Ordering::Release);
        let first = one
            .join(&cx)
            .await
            .expect("first task")
            .expect("first send");
        let second = two
            .join(&cx)
            .await
            .expect("second task")
            .expect("second send");
        let stopped = job.host_stopped(HOST);
        let counters = job.counters();
        drop(job);
        drop(handle);
        jobs.shutdown("concurrent clearance solve test complete");
        (first, second, stopped, counters)
    });

    assert_eq!(browser.calls.load(Ordering::Acquire), 1, "one shared solve");
    assert!(
        !stopped,
        "the successful single retry keeps the host active"
    );
    assert_eq!(
        counters.sent, 3,
        "two originals and the generation's single retry count once"
    );
    assert_eq!(
        counters.blocked, 2,
        "only the two original challenges count"
    );
    let returned = [&first, &second];
    assert_eq!(
        returned
            .iter()
            .filter(|sent| sent.blocked().is_some())
            .count(),
        1,
        "the non-owner remains the original blocked answer"
    );
    assert_eq!(
        returned
            .iter()
            .filter(|sent| {
                sent.replayed
                    .hops
                    .first()
                    .is_some_and(|hop| hop.tags.iter().any(|tag| tag == "retry:clearance"))
            })
            .count(),
        1,
        "only the selected owner receives the shared clearance for retry"
    );
    let requests = requests_rx
        .recv_timeout(Duration::from_secs(3))
        .expect("peer request count");
    peer.join().expect("peer");
    assert_eq!(requests.len(), 3, "two originals and one bounded retry");
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "the owner, waiter, cross-destination, rejected-join, and lifetime assertions are one coalescing regression"
)]
fn coalesced_waiter_stops_immediately_and_a_job_never_reopens_a_used_destination() {
    let clock = LabClock::default().shared();
    let gate = unbound(clock.clone());
    let jobs = retry_jobs(&clock, &gate);
    let browser = Arc::new(PausedBrowser::default());
    let solver = Arc::new(CoalescingSolver::new(browser.clone()));
    let observed = browser;
    on_runtime(move |cx| async move {
        let owner_handle = jobs
            .start(&cx, JobSpec::new("scan", json!({})).solve())
            .await
            .expect("owner job starts");
        let waiter_handle = jobs
            .start(&cx, JobSpec::new("scan", json!({})).solve())
            .await
            .expect("waiter job starts");
        let owner_job = owner_handle.job_ref();
        let waiter_job = waiter_handle.job_ref();
        let destination = teapot_core::flow::Destination {
            scheme: Scheme::Https,
            host: HOST.to_owned(),
            port: 443,
        };
        let request_for = |job: teapot_engine::jobs::JobRef,
                           destination: teapot_core::flow::Destination| {
            SolveRequest {
                job,
                url: format!(
                    "https://{}:{}/controlled",
                    destination.host, destination.port
                ),
                destination,
                parent: None,
                vendor: "cloudflare".to_owned(),
                headed: false,
            }
        };

        // bn-xku3: the owner and the waiter are driven by hand on this task,
        // so their order is fixed by the polls below, not by elapsed time.
        // One poll that returns Pending means the owner holds the flight and
        // is paused in the browser.
        let mut owner = solver.solve(&cx, request_for(owner_job.clone(), destination.clone()));
        assert!(
            poll_once(owner.as_mut()).await.is_pending(),
            "the owner is paused in the browser"
        );
        assert_eq!(observed.calls.load(Ordering::Acquire), 1);

        // One poll of the waiter with its own waker: Pending means it joined
        // the owner's flight, found no result and no job end, and parked on
        // both notifications.
        let waiter_wake = Arc::new(CountingWake::default());
        let waiter_waker = Waker::from(Arc::clone(&waiter_wake));
        let mut waiter_context = Context::from_waker(&waiter_waker);
        let mut waiter = solver.solve(&cx, request_for(waiter_job.clone(), destination.clone()));
        assert!(
            waiter.as_mut().poll(&mut waiter_context).is_pending(),
            "the waiter joins the owner's flight and parks"
        );
        assert_eq!(
            observed.calls.load(Ordering::Acquire),
            1,
            "a coalesced waiter starts no browser of its own"
        );
        assert_eq!(
            waiter_wake.count(),
            0,
            "nothing has woken the parked waiter"
        );
        let mut other_vendor = request_for(owner_job.clone(), destination.clone());
        other_vendor.vendor = "akamai".to_owned();
        assert_eq!(
            solver.solve(&cx, other_vendor).await,
            Err(SolveError::IncompatibleActive),
            "different challenge vendors and cookie families cannot share a solve result"
        );
        let mut headed = request_for(owner_job.clone(), destination.clone());
        headed.headed = true;
        assert_eq!(
            solver.solve(&cx, headed).await,
            Err(SolveError::IncompatibleActive),
            "a headed waiter cannot inherit a headless solve or skip its operator interaction"
        );
        let mut other_url = request_for(owner_job.clone(), destination.clone());
        other_url.url = format!("https://{}:{}/other", destination.host, destination.port);
        assert_eq!(
            solver.solve(&cx, other_url).await,
            Err(SolveError::IncompatibleActive),
            "different challenged URLs cannot share browser work"
        );
        let mut other_port = destination.clone();
        other_port.port = 8443;
        assert_eq!(
            solver
                .solve(&cx, request_for(owner_job.clone(), other_port.clone()))
                .await,
            Err(SolveError::IncompatibleActive),
            "the canonical host admits no simultaneous cross-port solve and does not reuse an incompatible result"
        );
        let mut other_scheme = destination.clone();
        other_scheme.scheme = Scheme::Http;
        other_scheme.port = 80;
        assert_eq!(
            solver
                .solve(&cx, request_for(owner_job.clone(), other_scheme))
                .await,
            Err(SolveError::PlainHttp),
            "bn-3a87: a plain-HTTP destination is refused before it can join or contest the host's solve"
        );
        assert!(
            jobs.stop_job(waiter_job.id(), "stop only the coalesced waiter")
                .is_some()
        );
        // The stop ends the job inside the call, so the job-end notification
        // has woken the parked waiter by the time stop_job returns. The owner
        // has not been polled since it paused, so it cannot have finished.
        assert!(
            waiter_wake.count() > 0,
            "the waiter's own job stop wakes it while the owner is still paused"
        );
        assert!(!observed.release.load(Ordering::Acquire));
        assert_eq!(
            waiter.as_mut().poll(&mut waiter_context),
            Poll::Ready(Err(SolveError::EngineStopped)),
            "the waiter wakes from its own job stop without the owner finishing"
        );
        drop(waiter);

        observed.release.store(true, Ordering::Release);
        assert!(owner.await.is_ok());

        // Keep a compatible flight owned by another job alive while the
        // first job's canonical-host ledger is already Done. Its rejected
        // join exercises the early-return path that must not drop the
        // upgraded SharedSolve while the active-map mutex is held.
        observed.release.store(false, Ordering::Release);
        let other_handle = jobs
            .start(&cx, JobSpec::new("scan", json!({})).solve())
            .await
            .expect("other owner job starts");
        let other_job = other_handle.job_ref();
        let mut other_owner =
            solver.solve(&cx, request_for(other_job.clone(), destination.clone()));
        assert!(
            poll_once(other_owner.as_mut()).await.is_pending(),
            "the other owner is paused in the browser"
        );
        assert_eq!(observed.calls.load(Ordering::Acquire), 2);
        assert_eq!(
            solver
                .solve(&cx, request_for(owner_job.clone(), destination.clone()),)
                .await,
            Err(SolveError::AlreadyAttempted),
            "join rejection is prompt and cannot relock the active map from SharedSolve::drop"
        );
        observed.release.store(true, Ordering::Release);
        assert!(other_owner.await.is_ok());
        assert_eq!(
            solver
                .solve(&cx, request_for(owner_job.clone(), other_port))
                .await,
            Err(SolveError::AlreadyAttempted),
            "the one-solve lifetime allowance is canonical-host-wide across ports"
        );
        assert_eq!(observed.calls.load(Ordering::Acquire), 2);

        drop(owner_job);
        drop(waiter_job);
        drop(other_job);
        let _ = owner_handle.finish(json!({}));
        let _ = waiter_handle.finish(json!({}));
        let _ = other_handle.finish(json!({}));
        jobs.shutdown("coalesced stop test complete");
    });
}

#[test]
fn cancelling_a_started_browser_solve_consumes_the_jobs_host_generation() {
    let clock = LabClock::default().shared();
    let gate = unbound(clock.clone());
    let jobs = retry_jobs(&clock, &gate);
    let browser = Arc::new(PausedBrowser::default());
    let solver = Arc::new(CoalescingSolver::new(browser.clone()));
    on_runtime(move |cx| async move {
        let handle = jobs
            .start(&cx, JobSpec::new("scan", json!({})).solve())
            .await
            .expect("job starts");
        let job = handle.job_ref();
        let request = SolveRequest {
            job: job.clone(),
            url: format!("https://{HOST}/controlled"),
            destination: teapot_core::flow::Destination {
                scheme: Scheme::Https,
                host: HOST.to_owned(),
                port: 443,
            },
            parent: None,
            vendor: "cloudflare".to_owned(),
            headed: false,
        };
        let mut running = solver.solve(&cx, request.clone());
        std::future::poll_fn(|task| match running.as_mut().poll(task) {
            Poll::Pending => Poll::Ready(()),
            Poll::Ready(result) => panic!("paused browser completed unexpectedly: {result:?}"),
        })
        .await;
        assert_eq!(browser.calls.load(Ordering::Acquire), 1);

        // Model a bounded caller (for example Lua timing work) dropping its
        // still-pending solve future while the job itself continues.
        drop(running);

        assert_eq!(
            solver.solve(&cx, request).await,
            Err(SolveError::AlreadyAttempted),
            "cancelling after the browser starts terminalizes this job's canonical-host generation"
        );
        assert_eq!(
            browser.calls.load(Ordering::Acquire),
            1,
            "cancellation cannot launch a second browser for the host"
        );
        drop(job);
        let _ = handle.finish(json!({}));
        jobs.shutdown("cancelled solve lifetime test complete");
    });
}

#[test]
fn stopping_the_job_during_a_fake_solve_cleans_up_the_browser_worker() {
    // Also run as a child by a witness test (bn-2sce).
    teapot_test_support::exit_with_parent();
    let listener = TcpListener::bind("127.0.0.1:0").expect("challenge peer");
    let address = listener.local_addr().expect("peer address");
    let challenge = b"HTTP/1.1 403 Forbidden\r\ncf-mitigated: challenge\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec();
    let (requests_rx, peer) = serve_tls_responses_and_count(listener, vec![challenge]);
    let clock = LabClock::default().shared();
    let gate = unbound(clock.clone());
    let replay = tcp_replay_client(
        clock.clone(),
        &gate,
        Arc::new(BackendChoice::default()),
        ImpersonateBackend::spawn("chrome-149", &[]).expect("impersonate backend"),
        address,
    );
    let browser = Arc::new(StoppingBrowser::default());
    let sender = SessionSend::new(replay, Sessions::new(clock.clone()));
    sender.attach_clearance_solver(browser.clone());
    let jobs = retry_jobs(&clock, &gate);
    let observed = browser.clone();
    on_runtime(move |cx| async move {
        let handle = jobs
            .start(&cx, JobSpec::new("scan", json!({})).max_requests(4).solve())
            .await
            .expect("job starts");
        let job = handle.job_ref();
        let mut request = replay_request(address, Scheme::Https);
        request.kind = WorkKind::Job;
        request.job = Some(job.id());
        let mut task = cx
            .spawn(move |task_cx| async move {
                sender
                    .send(
                        &task_cx,
                        SessionRequest::new(request, None)
                            .with_options(SendOptions::default().in_job(job)),
                    )
                    .await
            })
            .expect("spawn challenged send");
        while observed.active.load(Ordering::Acquire) == 0 {
            sleep(cx.now(), Duration::from_millis(5)).await;
        }
        jobs.shutdown("teapot stop during clearance solve");
        let _ = task.join(&cx).await.expect("send task");
        assert_eq!(observed.active.load(Ordering::Acquire), 0);
        drop(handle);
    });
    let requests = requests_rx
        .recv_timeout(Duration::from_secs(3))
        .expect("challenge request");
    assert_eq!(requests.len(), 1);
    peer.join().expect("peer");
    assert_eq!(browser.active.load(Ordering::Acquire), 0);
}

/// bn-dmw5: a browser that never clears `HOST` (each solve for it holds
/// until released, then fails as a solve that ran out its time budget) and
/// clears every other host at once. It counts its solves by host.
#[derive(Debug, Default)]
struct NeverClearsHost {
    solves: Mutex<Vec<String>>,
    release: AtomicBool,
}

impl NeverClearsHost {
    fn solves_for(&self, host: &str) -> usize {
        self.solves
            .lock()
            .expect("solves")
            .iter()
            .filter(|h| *h == host)
            .count()
    }
}

const NEVER_CLEARED: &str =
    "the clearance solve ended without a clearance: time budget of 90 seconds was exhausted";

impl Solver for NeverClearsHost {
    fn solve<'a>(
        &'a self,
        cx: &'a Cx,
        request: SolveRequest,
    ) -> Pin<Box<dyn Future<Output = Result<Solved, SolveError>> + Send + 'a>> {
        Box::pin(async move {
            let host = request.destination.host.clone();
            self.solves.lock().expect("solves").push(host.clone());
            if host != HOST {
                return Ok(Solved {
                    host,
                    record_id: ClearanceRecordId::from_bytes([0x44; 16]),
                });
            }
            while !self.release.load(Ordering::Acquire) {
                sleep(cx.now(), Duration::from_millis(5)).await;
            }
            Err(SolveError::Budget(
                "time budget of 90 seconds was exhausted".to_owned(),
            ))
        })
    }
}

/// bn-dmw5: the job's failed-solve memory. Concurrent callers for one host
/// start one browser: a compatible one waits for its result, another skips
/// at once. Once it failed, every later solve for the host in the job is
/// skipped at once with the failure as its reason, on any port or URL; a
/// host that clears is unaffected; another job (another scan) starts fresh.
#[test]
#[allow(
    clippy::too_many_lines,
    reason = "the concurrent, failed, skipped, unaffected and next-job assertions are one scenario"
)]
fn a_failed_solve_skips_every_later_solve_for_the_host_in_the_job_with_its_reason() {
    let clock = LabClock::default().shared();
    let gate = unbound(clock.clone());
    let jobs = retry_jobs(&clock, &gate);
    let browser = Arc::new(NeverClearsHost::default());
    let solver = Arc::new(CoalescingSolver::new(browser.clone()));
    let observed = browser;
    on_runtime(move |cx| async move {
        let handle = jobs
            .start(&cx, JobSpec::new("scan", json!({})).solve())
            .await
            .expect("job starts");
        let job = handle.job_ref();
        let request_for =
            |job: &teapot_engine::jobs::JobRef, host: &str, port: u16, path: &str| SolveRequest {
                job: job.clone(),
                url: format!("https://{host}:{port}{path}"),
                destination: teapot_core::flow::Destination {
                    scheme: Scheme::Https,
                    host: host.to_owned(),
                    port,
                },
                parent: None,
                vendor: "cloudflare".to_owned(),
                headed: false,
            };

        // Three workers of the scan are challenged by HOST at once.
        let mut owner = solver.solve(&cx, request_for(&job, HOST, 443, "/a"));
        assert!(
            poll_once(owner.as_mut()).await.is_pending(),
            "the first starts the browser and is paused in it"
        );
        let mut waiter = solver.solve(&cx, request_for(&job, HOST, 443, "/a"));
        assert!(
            poll_once(waiter.as_mut()).await.is_pending(),
            "the same challenged URL waits for that solve's result"
        );
        assert_eq!(
            solver.solve(&cx, request_for(&job, HOST, 443, "/b")).await,
            Err(SolveError::IncompatibleActive),
            "another URL of the host skips at once instead of a second browser"
        );
        assert_eq!(observed.solves_for(HOST), 1, "one browser for the host");

        observed.release.store(true, Ordering::Release);
        assert_eq!(
            owner.await,
            Err(SolveError::Budget(
                "time budget of 90 seconds was exhausted".to_owned()
            ))
        );
        assert_eq!(
            waiter.await,
            Err(SolveError::Budget(
                "time budget of 90 seconds was exhausted".to_owned()
            )),
            "the waiter gets the one solve's failure"
        );

        // Every later solve for the host is skipped at once, with why.
        for (port, path) in [(443, "/a"), (443, "/c"), (8443, "/a")] {
            assert_eq!(
                solver.solve(&cx, request_for(&job, HOST, port, path)).await,
                Err(SolveError::FailedEarlier(NEVER_CLEARED.to_owned())),
                "port {port} path {path}"
            );
        }
        assert_eq!(
            observed.solves_for(HOST),
            1,
            "no second browser for the host"
        );
        assert_eq!(
            job.clearance_solve_failure(HOST).as_deref(),
            Some(NEVER_CLEARED)
        );

        // A host that clears is unaffected.
        assert!(
            solver
                .solve(&cx, request_for(&job, "cleared.example.test", 443, "/"))
                .await
                .is_ok()
        );
        assert_eq!(observed.solves_for("cleared.example.test"), 1);
        assert_eq!(job.clearance_solve_failure("cleared.example.test"), None);
        let (not_cleared, omitted) = job.challenged_not_cleared();
        assert_eq!(omitted, 0);
        assert_eq!(not_cleared.len(), 1, "{not_cleared:?}");
        assert_eq!(not_cleared[0].host, HOST);
        assert_eq!(not_cleared[0].reason, NEVER_CLEARED);
        assert!(not_cleared[0].failed_solve);

        // The memory is the job's: the next scan tries the host again.
        let next = jobs
            .start(&cx, JobSpec::new("scan", json!({})).solve())
            .await
            .expect("next job starts");
        let next_job = next.job_ref();
        assert_eq!(
            solver
                .solve(&cx, request_for(&next_job, HOST, 443, "/a"))
                .await,
            Err(SolveError::Budget(
                "time budget of 90 seconds was exhausted".to_owned()
            ))
        );
        assert_eq!(observed.solves_for(HOST), 2);

        drop(job);
        drop(next_job);
        let result = handle.finish(json!({})).result;
        assert_eq!(
            result["challenged_not_cleared"],
            json!([{"host": HOST, "reason": NEVER_CLEARED}]),
            "{result}"
        );
        let _ = next.finish(json!({}));
        jobs.shutdown("failed solve memory test complete");
    });
}
