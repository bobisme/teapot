//! bn-zpj2: what a crawl reports after a challenge switched its host to the
//! impersonate backend, on loopback.
//!
//! A crawl of the testbed's address (`127.0.0.1`) reported
//! `backend-refused 2` after the switch: the impersonate backend carries a
//! DNS name only (the name is its TLS server name), so every later request
//! to an address was refused with "the checked request scope is invalid",
//! and the retry's own refusal was in the job's count but not in the
//! crawl's. Now:
//!
//! - a challenge on an address host switches nothing (`AddressHost`), and
//!   the crawl goes on natively: no refusal at all;
//! - on a named host the switch holds, the crawl's POST form is refused
//!   before any byte (its body is past the backend's request-body limit,
//!   set small here; bn-1x3zm), and the summary says
//!   how many, which, why and the exact `upstream override clear` command
//!   the send path prints, in `refused_by_reason`, `backend_refused` and the
//!   advice built from them;
//! - the refusal of the retry after the switch is counted in the same place.

#![cfg(feature = "impersonate")]

use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread;
use std::time::Duration;

use serde_json::json;
use teapot_api::commands::crawl::{CrawlReport, CrawlSettings};
use teapot_api::commands::sessions::{SessionSource, SessionUsed};
use teapot_api::registry::{AuditError, AuditRecord, CommandLine};
use teapot_core::crawl::{FormsMode, Options};
use teapot_core::flow::connection::UpstreamBackend;
use teapot_core::flow::{
    Destination, Headers, HttpVersion, Request, RequestLine, Scheme, Timing, WireBytes,
};
use teapot_core::html::Url;
use teapot_core::names::canonical::canonicalize_server_name;
use teapot_core::scope::{Scope, ScopeEntry};
use teapot_engine::challenge::{
    ChallengeSwitcher, SwitchAudit, SwitchNotice, SwitchOutcome, backend_refusal_advice,
};
use teapot_engine::crawl::http::{CrawlEnv, CrawlPlan, Live, blank, run_in_job};
use teapot_engine::jobs::{JobSpec, RequestTarget};
use teapot_engine::replay::{Message, Send as Replay};
use teapot_engine::sessions::{SendOptions, SessionRequest, SessionSend, Sessions};
use teapot_engine::stop::WorkKind;
use teapot_engine::upstream::backend::BackendChoice;
use teapot_engine::upstream::impersonate::ImpersonateBackend;
use teapot_lab::clock::LabClock;
use teapot_store::config::challenge::ChallengeConfig;

use super::m6_impersonate::{HOST, on_runtime, retry_jobs, tcp_replay_client, unbound};
use teapot_test_support::sock::bounded_within;

const CLEAR: &str = "teapot upstream override clear profile.example.test";
const CHALLENGE: &[u8] = b"HTTP/1.1 403 Forbidden\r\ncf-mitigated: challenge\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
const NOT_FOUND: &[u8] =
    b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
const PAGE: &str = "<!doctype html><html><body>\
    <a href=\"/about\">about</a>\
    <form method=\"post\" action=\"/note\"><input type=\"text\" name=\"text\" value=\"tea\"></form>\
    </body></html>";

/// What the peer answers: the first `GET /` is the challenge, `/` after it
/// is a page with a link and a POST form, `/about` is a page, the rest is
/// not found.
fn answer(method: &str, path: &str, nth: usize) -> Vec<u8> {
    let html = |body: &str| {
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
        .into_bytes()
    };
    match (method, path, nth) {
        ("GET", "/" | "/a\\b", 0) => CHALLENGE.to_vec(),
        ("GET", "/", _) => html(PAGE),
        ("GET", "/about", _) => html("<html><body>about</body></html>"),
        _ => NOT_FOUND.to_vec(),
    }
}

/// One loopback peer serving every connection until it is dropped, and the
/// `METHOD target` of each request it read, in order.
struct Site {
    seen: Arc<Mutex<Vec<String>>>,
    stop: Arc<AtomicBool>,
    thread: Option<thread::JoinHandle<()>>,
}

impl Site {
    fn start(listener: TcpListener) -> Self {
        listener.set_nonblocking(true).expect("nonblocking peer");
        let seen = Arc::new(Mutex::new(Vec::<String>::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let (log, flag) = (Arc::clone(&seen), Arc::clone(&stop));
        let thread = thread::spawn(move || {
            while !flag.load(Ordering::SeqCst) {
                let Ok((stream, _)) = listener.accept() else {
                    thread::sleep(Duration::from_millis(5));
                    continue;
                };
                stream.set_nonblocking(false).expect("blocking stream");
                let mut stream = bounded_within(stream, Duration::from_secs(5));
                let mut request = Vec::new();
                let mut piece = [0_u8; 4096];
                while !request.windows(4).any(|w| w == b"\r\n\r\n") {
                    match stream.read(&mut piece) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => request.extend_from_slice(&piece[..n]),
                    }
                }
                let head = String::from_utf8_lossy(&request).into_owned();
                let mut words = head.split_whitespace();
                let (method, target) = (
                    words.next().unwrap_or_default().to_owned(),
                    words.next().unwrap_or_default().to_owned(),
                );
                let line = format!("{method} {target}");
                let nth = {
                    let mut log = log.lock().unwrap_or_else(PoisonError::into_inner);
                    let nth = log.iter().filter(|seen| **seen == line).count();
                    log.push(line);
                    nth
                };
                let _ = stream.write_all(&answer(&method, &target, nth));
            }
        });
        Self {
            seen,
            stop,
            thread: Some(thread),
        }
    }

    fn requests(&self) -> Vec<String> {
        self.seen
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn count(&self, line: &str) -> usize {
        self.requests().iter().filter(|seen| *seen == line).count()
    }
}

impl Drop for Site {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// Commits every row at once and keeps none.
struct NoAudit;

impl SwitchAudit for NoAudit {
    fn write_committed<'a>(
        &'a self,
        _: &'a AuditRecord,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<(), AuditError>> + std::marker::Send + 'a>,
    > {
        Box::pin(std::future::ready(Ok(())))
    }
}

struct Crawled {
    report: CrawlReport,
    notices: Vec<SwitchNotice>,
    backends: Arc<BackendChoice>,
}

/// One crawl of `seed` (a host of the testbed's loopback peer, by name or by
/// address) with POST forms on, through the engine's own sender, switcher and
/// impersonate backend.
fn crawl(listener: &TcpListener, seed_host: &str) -> Crawled {
    let address = listener.local_addr().expect("peer address");
    let seed = format!("http://{seed_host}:{}/", address.port());
    let clock = LabClock::default().shared();
    let gate = unbound(clock.clone());
    let backends = Arc::new(BackendChoice::default());
    // bn-1x3zm: a body limit below the form's `text=tea`, so the backend
    // refuses the POST before it connects.
    let replay = tcp_replay_client(
        clock.clone(),
        &gate,
        Arc::clone(&backends),
        ImpersonateBackend::spawn_with_body_limit("chrome-149", &[], 4)
            .expect("impersonate backend"),
        address,
    );
    // The client scoped the named host; the crawl's frontier reads this
    // scope too, so it holds the address as well.
    let mut scope = Scope::default();
    for entry in [HOST, "127.0.0.1"] {
        assert_eq!(
            scope.add(ScopeEntry::parse(entry).expect("scope entry")),
            Ok(true)
        );
    }
    gate.scope().replace(scope);
    let switcher = ChallengeSwitcher::new(
        ChallengeConfig {
            auto_impersonate: true,
            ..ChallengeConfig::default()
        },
        Arc::clone(&backends),
        gate.scope().clone(),
        Arc::new(NoAudit),
        Arc::new(|| None),
        clock.clone(),
    );
    let jobs = retry_jobs(&clock, &gate);
    let sender = SessionSend::new(replay, Sessions::new(clock)).with_challenge_switch(switcher);
    let scope = gate.scope().clone();
    let (report, notices) = on_runtime(move |cx| async move {
        let job = jobs
            .start(
                &cx,
                JobSpec::new("crawl", json!({ "seeds": [seed] })).max_requests(50),
            )
            .await
            .expect("job starts");
        let id = job.id().0;
        let settings = CrawlSettings {
            mode: "http".to_owned(),
            max_requests: 50,
            max_time_secs: 600,
            depth: 5,
            max_pages: 100,
            rate: None,
            forms: "all".to_owned(),
            robots: "list".to_owned(),
            include_destructive: false,
        };
        let live = Live::register(
            id,
            blank(
                SessionUsed {
                    name: None,
                    source: SessionSource::Flag,
                },
                vec![seed.clone()],
                settings,
                CommandLine::fixed("teapot sitemap show"),
            ),
        );
        let env = CrawlEnv {
            sender: &sender,
            scope: &scope,
        };
        let plan = CrawlPlan {
            seeds: vec![(Url::parse(&seed).expect("seed"), None)],
            options: Options {
                forms: FormsMode::All,
                ..Options::default()
            },
            session: None,
            api: None,
        };
        let (report, failure) = Box::pin(run_in_job(&cx, &env, &job.job_ref(), plan, &live)).await;
        assert!(failure.is_none(), "{failure:?}");
        let _ = job.finish(serde_json::to_value(&report).expect("report json"));
        Live::unregister(id);
        let notices = jobs.challenge_notices(id);
        jobs.shutdown("crawl refusals lab complete");
        (report, notices)
    });
    Crawled {
        report,
        notices,
        backends,
    }
}

#[test]
fn a_crawl_of_an_address_host_is_not_switched_and_refuses_nothing() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("loopback peer");
    let site = Site::start(listener.try_clone().expect("clone"));
    let crawled = crawl(&listener, "127.0.0.1");
    let host = canonicalize_server_name(b"127.0.0.1").expect("address");

    // The challenge is recorded and says why nothing switched.
    assert_eq!(crawled.notices.len(), 1, "{:?}", crawled.notices);
    assert_eq!(crawled.notices[0].outcome, SwitchOutcome::AddressHost);
    let message = crawled.notices[0].message();
    for needle in [
        "127.0.0.1 is behind",
        "IP address",
        "DNS name",
        "stayed on native",
    ] {
        assert!(message.contains(needle), "{needle:?} in {message}");
    }
    assert_eq!(crawled.backends.for_host(&host), UpstreamBackend::Native);

    // robots.txt and sitemap.xml went out natively and were answered; the
    // crawl refused nothing.
    assert_eq!(site.count("GET /robots.txt"), 1, "{:?}", site.requests());
    assert_eq!(site.count("GET /sitemap.xml"), 1, "{:?}", site.requests());
    assert_eq!(
        site.count("GET /"),
        1,
        "no retry on a host that stayed native"
    );
    assert!(
        crawled.report.refused_by_reason.is_empty(),
        "{:?}",
        crawled.report.refused_by_reason
    );
    assert_eq!(crawled.report.backend_refused, Vec::new());
}

#[test]
fn a_switched_crawl_lists_the_post_it_refused_with_the_clear_command() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("loopback peer");
    let site = Site::start(listener.try_clone().expect("clone"));
    let crawled = crawl(&listener, HOST);
    let port = listener.local_addr().expect("address").port();
    let host = canonicalize_server_name(HOST.as_bytes()).expect("host");

    // The host switched and the crawl's retry and GETs went out over the
    // impersonate backend: the page behind the challenge was read.
    assert_eq!(crawled.notices.len(), 1, "{:?}", crawled.notices);
    assert_eq!(crawled.notices[0].outcome, SwitchOutcome::Switched);
    assert_eq!(
        crawled.backends.for_host(&host),
        UpstreamBackend::Impersonate
    );
    assert_eq!(site.count("GET /"), 2, "native, then the impersonate retry");
    assert_eq!(site.count("GET /about"), 1, "{:?}", site.requests());

    // The POST form was refused before any byte: the peer never saw it.
    assert_eq!(site.count("POST /note"), 0, "{:?}", site.requests());

    // One refusal, counted once, in the one place the summary counts them.
    let report = &crawled.report;
    assert_eq!(
        report
            .refused_by_reason
            .iter()
            .map(|r| (r.reason.as_str(), r.count))
            .collect::<Vec<_>>(),
        [("backend-refused", 1)],
        "{:?}",
        report.refused_by_reason
    );
    assert_eq!(
        report.backend_refused.len(),
        1,
        "{:?}",
        report.backend_refused
    );
    let refused = &report.backend_refused[0];
    assert_eq!(refused.host, HOST);
    assert_eq!(refused.reason, "backend-refused");
    assert_eq!(refused.count, 1);
    assert_eq!(refused.requests.len(), 1);
    assert_eq!(refused.requests[0].method, "POST");
    assert_eq!(
        refused.requests[0].url.as_str(),
        format!("http://{HOST}:{port}/note")
    );
    for needle in [
        "the impersonate backend refused the request to profile.example.test",
        "request-body limit",
        "nothing was sent",
        "because a challenge switched it",
        CLEAR,
    ] {
        assert!(
            refused.message.contains(needle),
            "{needle:?} in {}",
            refused.message
        );
    }
    assert_eq!(refused.fix.as_ref().map(CommandLine::as_str), Some(CLEAR));

    // The advice is that message and that command, with the count and the
    // request: nothing is composed a second time.
    let advice = backend_refusal_advice(refused);
    assert_eq!(advice.kind, "backend-refused");
    assert_eq!(advice.command.as_deref(), Some(CLEAR));
    for needle in [
        "1 request(s) to profile.example.test were refused",
        &format!("POST http://{HOST}:{port}/note"),
        &refused.message,
    ] {
        assert!(
            advice.message.contains(needle),
            "{needle:?} in {}",
            advice.message
        );
    }
}

/// The retry after a switch is a request of the job like any other: when the
/// backend refuses it (a header value it cannot rebuild), the refusal is
/// in the job's record, the same one the crawl's summary reads, not only in a
/// log line and the job's total.
#[test]
#[allow(
    clippy::too_many_lines,
    reason = "one job, one challenged request, its refused retry and the peer's log form one witness"
)]
fn the_retry_after_a_switch_is_refused_and_recorded_with_the_clear_command() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("loopback peer");
    let site = Site::start(listener.try_clone().expect("clone"));
    let address = listener.local_addr().expect("peer address");
    let clock = LabClock::default().shared();
    let gate = unbound(clock.clone());
    let backends = Arc::new(BackendChoice::default());
    let replay = tcp_replay_client(
        clock.clone(),
        &gate,
        Arc::clone(&backends),
        ImpersonateBackend::spawn("chrome-149", &[]).expect("impersonate backend"),
        address,
    );
    let switcher = ChallengeSwitcher::new(
        ChallengeConfig {
            auto_impersonate: true,
            ..ChallengeConfig::default()
        },
        Arc::clone(&backends),
        gate.scope().clone(),
        Arc::new(NoAudit),
        Arc::new(|| None),
        clock.clone(),
    );
    let jobs = retry_jobs(&clock, &gate);
    let sender = SessionSend::new(replay, Sessions::new(clock)).with_challenge_switch(switcher);
    let port = address.port();
    let (refusals, counters, notices) = on_runtime(move |cx| async move {
        let handle = jobs
            .start(&cx, JobSpec::new("crawl", json!({})).max_requests(8))
            .await
            .expect("job starts");
        let job = handle.job_ref();
        let id = job.id().0;
        let mut headers = Headers::default();
        headers.push("host", format!("{HOST}:{port}").as_bytes());
        headers.push("user-agent", "Mozilla/5.0 Firefox/151.0");
        let mut send = Replay::replay(
            Message::Request {
                request: Box::new(Request {
                    line: Some(RequestLine {
                        method: WireBytes::from("GET"),
                        // The headers are fine, so the host is switched; this
                        // one target the backend cannot send unchanged.
                        target: WireBytes::from("/a\\b"),
                        version: HttpVersion::Http11,
                    }),
                    headers,
                    body: None,
                    trailers: None,
                    raw_head: WireBytes::default(),
                    anomalies: Vec::new(),
                    timing: Timing::starting(time::OffsetDateTime::UNIX_EPOCH),
                }),
                body: None,
            },
            Destination {
                scheme: Scheme::Http,
                host: HOST.to_owned(),
                port,
            },
            None,
        );
        send.kind = WorkKind::Job;
        send.job = Some(job.id());
        let admission = job
            .admit(&cx, "retry lab", &RequestTarget::new("http", HOST, port))
            .await
            .expect("admitted");
        let answered = sender
            .send(
                &cx,
                SessionRequest::new(send, None)
                    .with_options(SendOptions::default().in_job(job.clone())),
            )
            .await
            .expect("the challenged answer comes back");
        admission.sent();
        if !answered.job_block_accounted() {
            job.record_block(HOST, answered.blocked());
        }
        let refusals = job.backend_refusals();
        let counters = job.counters();
        drop(job);
        let _ = handle.finish(json!({}));
        let notices = jobs.challenge_notices(id);
        jobs.shutdown("retry refusal lab complete");
        (refusals, counters, notices)
    });
    assert_eq!(notices.len(), 1, "{notices:?}");
    assert_eq!(notices[0].outcome, SwitchOutcome::Switched);
    // The challenged answer was the one sent; the retry never was.
    assert_eq!(site.requests(), ["GET /a\\b"], "the retry reached the peer");
    assert_eq!(counters.refused, 1, "{counters:?}");
    assert_eq!(refusals.total("backend-refused"), 1);
    let group = &refusals.groups()[0];
    assert_eq!(group.host, HOST);
    assert_eq!(group.count, 1);
    assert_eq!(group.examples[0].method, "GET");
    for needle in ["must not contain a backslash", "nothing was sent", CLEAR] {
        assert!(
            group.message.contains(needle),
            "{needle:?} in {}",
            group.message
        );
    }
    assert_eq!(group.fix.as_ref().map(CommandLine::as_str), Some(CLEAR));
}
