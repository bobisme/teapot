//! bn-16w2u: what the impersonate backend refuses on a job's listener is
//! said to the job's client and kept in the job's list of backend refusals,
//! as a refused send of the job's own is (`SessionSend`). Three places
//! refuse: the dial, the end of a body that cannot be rebuilt, and a body
//! that grows past the limit while it is written.
//!
//! The client may be a hostile page (a page reads the answer to its own
//! request), so the reply has the backend's reason and nothing of the
//! operator's: no command, no config key. The job's list has both.

#![cfg(feature = "impersonate")]

use std::sync::Arc;

use asupersync::io::{AsyncReadExt, AsyncWriteExt};
use asupersync::net::tcp::TcpListenerApi;
use serde_json::json;
use teapot_core::flow::Origin;
use teapot_core::flow::connection::UpstreamBackend;
use teapot_core::names::canonical::canonicalize_server_name;
use teapot_engine::allocator::Allocator;
use teapot_engine::gate::window::Window;
use teapot_engine::jobs::backend_refusals::BackendRefusalLog;
use teapot_engine::jobs::listener::JobTraffic;
use teapot_engine::jobs::{JobCounters, JobRecords, JobSpec, Jobs, JobsParts, MemoryRecords};
use teapot_engine::pipeline::provenance::ListenerRole;
use teapot_engine::relay::http1::serve_http1;
use teapot_engine::stop::StopController;
use teapot_engine::upstream::backend::BackendChoice;
use teapot_engine::upstream::gate_hook::CandidateSource;
use teapot_engine::upstream::impersonate::ImpersonateBackend;
use teapot_engine::upstream::proxy::UpstreamProxy;
use teapot_impersonate::Concurrency;
use teapot_lab::clock::LabClock;
use teapot_lab::vnet::VirtualNet;
use teapot_store::config::jobs::JobLimits;

use super::m6_impersonate::{HOST, backend_choice, unbound};
use super::m7_impersonate_concurrency::{HANG_GUARD, LONG_TIME, h1_lab, lock, open};
use super::m7_impersonate_cut_together::{
    conn_info, on_workers, relay_context_through, wait_blocking,
};

const COOKIE: &str = "sid=client-secret-16w2";

/// What one refused request of a job left behind.
struct Refused {
    reply: String,
    log: BackendRefusalLog,
    counters: JobCounters,
    /// Requests the host read.
    seen: usize,
}

/// Sends `wire` (with `PORT` filled in) on a job's listener, after a first
/// request that holds the host's turn when `held`.
fn refused(backend: &Arc<ImpersonateBackend>, held: bool, wire: &str) -> Refused {
    refused_through((backend_choice(), None), backend, held, wire, None)
}

/// A step between two parts of a request, once the backend took its head:
/// the step, then the rest of the wire.
type Then<'a> = (&'a dyn Fn(), &'a str);

/// [`refused`] with these backend choices and proxy, and `then` in the
/// middle of the request.
fn refused_through(
    route: (Arc<BackendChoice>, Option<UpstreamProxy>),
    backend: &Arc<ImpersonateBackend>,
    held: bool,
    wire: &str,
    then: Option<Then<'_>>,
) -> Refused {
    let (address, lab) = h1_lab(usize::MAX);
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
        instance: "impersonate-job-refusal-lab".to_owned(),
        limits: JobLimits::default(),
        records: MemoryRecords::new() as Arc<dyn JobRecords>,
        challenge_host_limit: 3,
        challenge_solve: true,
    });
    let net = Arc::new(VirtualNet::new());
    let inbound = net.listen("127.0.0.1:18097".parse().expect("virtual listener"));
    let mut ctx = relay_context_through(
        &clock,
        &gate,
        &net,
        inbound.addr(),
        address,
        backend,
        route,
        HANG_GUARD,
    );
    ctx.stop = Some(stop);
    let wire = wire.replace("PORT", &address.port().to_string());

    on_workers(async |cx| {
        let peers = net.start(&cx).expect("virtual network");
        let handle = jobs
            .start(&cx, JobSpec::new("crawl", json!({})))
            .await
            .expect("job starts");
        let job = handle.job_ref();
        ctx.job = Some(Arc::new(JobTraffic::new(job.clone(), Origin::Crawl)));
        let ctx = Arc::new(ctx);
        let first = format!(
            "GET /first HTTP/1.1\r\nHost: {HOST}:{}\r\nConnection: close\r\n\r\n",
            address.port()
        );
        let mut clients = Vec::new();
        for request in held.then_some(first).into_iter().chain([wire]) {
            let mut client = net.client(inbound.addr()).expect("job client");
            let (server, _) = inbound.accept().await.expect("accept job client");
            let relay = Arc::clone(&ctx);
            job.spawn(move |cx| async move {
                let info = conn_info(ListenerRole::Job(Origin::Crawl));
                Box::pin(serve_http1(&cx, &relay, server, info)).await
            })
            .expect("a task of the job");
            client
                .write_all(request.as_bytes())
                .await
                .expect("write job request");
            clients.push(client);
            if held && clients.len() == 1 {
                wait_blocking(&cx, || lock(&lab).seen == 1).await;
            }
        }
        if let Some((step, rest)) = then {
            // The backend took the head and the first bytes of the body.
            wait_blocking(&cx, || backend.held_upload_bytes() > 0).await;
            step();
            let client = clients.last_mut().expect("the client");
            client
                .write_all(rest.as_bytes())
                .await
                .expect("write the rest");
        }
        let mut reply = Vec::new();
        clients
            .pop()
            .expect("the refused client")
            .read_to_end(&mut reply)
            .await
            .expect("read the reply");
        let seen = lock(&lab).seen;
        open(&lab);
        for mut client in clients {
            let mut answer = Vec::new();
            client.read_to_end(&mut answer).await.expect("first answer");
            assert!(answer.starts_with(b"HTTP/1.1 200"), "{answer:?}");
        }
        let log = job.backend_refusals();
        let ended = handle.finish(json!({}));
        // bn-228o: the row of any job has what its listener's clients were
        // refused (a browser crawl's browser is one).
        assert_eq!(ended.result["backend_refused"], json!(log.listed()));
        assert!(!log.groups().is_empty(), "a refusal was recorded");
        let counters = ended.counters;
        jobs.shutdown("job refusal lab complete");
        peers.stop(&cx).await;
        Refused {
            reply: String::from_utf8(reply).expect("text reply"),
            log,
            counters,
            seen,
        }
    })
}

/// The reply says `reason` and nothing of the operator's or the request's;
/// the job lists the refusal once, with the reason and the way out.
fn assert_told_and_listed(refused: &Refused, method: &str, path: &str, reason: &str) {
    let reply = &refused.reply;
    assert!(reply.starts_with("HTTP/1.1 403"), "{reply}");
    assert!(
        reply.contains("X-Teapot-Refused: backend-refused"),
        "{reply}"
    );
    assert!(reply.contains(reason), "{reason:?} in {reply}");
    for hidden in [
        "client-secret",
        "teapot ",
        "config.toml",
        "buffer-limit",
        "concurrency",
        path,
    ] {
        assert!(!reply.contains(hidden), "{hidden:?} in {reply}");
    }

    let groups = refused.log.groups();
    assert_eq!(groups.len(), 1, "{groups:?}");
    let group = &groups[0];
    assert_eq!(
        (group.host.as_str(), group.code.as_str(), group.count),
        (HOST, "backend-refused", 1)
    );
    assert_eq!(group.examples[0].method, method);
    assert!(group.examples[0].url.as_str().ends_with(path), "{group:?}");
    let command = format!("teapot upstream backend unset {HOST}");
    assert!(group.message.contains(reason), "{group:?}");
    assert!(group.message.contains(&command), "{group:?}");
    assert_eq!(
        group
            .fix
            .as_ref()
            .map(teapot_api::registry::CommandLine::as_str),
        Some(&*command)
    );
    assert!(!group.message.contains("client-secret"), "{group:?}");
}

fn backend_with(body_limit: u64, limits: Concurrency) -> Arc<ImpersonateBackend> {
    ImpersonateBackend::spawn_with_limits("chrome-149", &[], body_limit, limits, HANG_GUARD)
        .expect("backend")
}

#[test]
fn a_full_queue_is_said_to_the_jobs_client_and_listed() {
    let backend = backend_with(
        1024 * 1024,
        Concurrency {
            per_host: 1,
            queue: 0,
        },
    );
    let wire = format!(
        "GET /second HTTP/1.1\r\nHost: {HOST}:PORT\r\nCookie: {COOKIE}\r\nConnection: close\r\n\r\n"
    );
    let refused = refused(&backend, true, &wire);
    assert_told_and_listed(&refused, "GET", "/second", "queue is full");
    assert_eq!(refused.seen, 1, "only the first request was sent");
    // As on the session path: a refusal of the job, and not a sent request.
    assert_eq!((refused.counters.sent, refused.counters.refused), (1, 1));
}

#[test]
fn a_request_the_backend_cannot_carry_is_said_and_listed() {
    let backend = backend_with(1024 * 1024, Concurrency::default());
    let wire = format!(
        "TRACE /cors HTTP/1.1\r\nHost: {HOST}:PORT\r\nCookie: {COOKIE}\r\nConnection: close\r\n\r\n"
    );
    let refused = refused(&backend, false, &wire);
    assert_told_and_listed(&refused, "TRACE", "/cors", "only GET, HEAD, POST");
    assert_eq!((refused.counters.sent, refused.counters.refused), (0, 1));
}

/// A host stored as impersonate behind an upstream proxy (bn-f05w8): the
/// proxy is another host, so only the job's list names it.
#[test]
fn a_refusal_behind_an_upstream_proxy_does_not_name_the_proxy_to_the_client() {
    let proxy = UpstreamProxy::new(
        "proxy.internal.test",
        3128,
        &[std::net::Ipv4Addr::LOCALHOST.into()],
        CandidateSource::Literal,
        None,
    )
    .expect("proxy");
    let backend = backend_with(1024 * 1024, Concurrency::default());
    let wire = format!(
        "GET /proxied HTTP/1.1\r\nHost: {HOST}:PORT\r\nCookie: {COOKIE}\r\nConnection: close\r\n\r\n"
    );
    let refused = refused_through(
        (backend_choice(), Some(proxy)),
        &backend,
        false,
        &wire,
        None,
    );
    assert_told_and_listed(
        &refused,
        "GET",
        "/proxied",
        "this backend cannot send through a proxy",
    );
    for hidden in ["proxy.internal", "3128", "127.0.0.1"] {
        assert!(
            !refused.reply.contains(hidden),
            "{hidden:?} in {}",
            refused.reply
        );
    }
    let message = &refused.log.groups()[0].message;
    assert!(
        message.contains("http://proxy.internal.test:3128"),
        "{message}"
    );
    assert_eq!(refused.seen, 0);
    assert_eq!((refused.counters.sent, refused.counters.refused), (0, 1));
}

/// Both are known only once the body is read, after the backend took the
/// head.
#[test]
fn a_body_refused_while_it_is_read_is_said_and_listed() {
    for (body, reason) in [
        (
            "3\r\nabc\r\n0\r\nX-Approval: yes\r\n\r\n",
            "request trailers",
        ),
        (
            "a\r\n0123456789\r\na\r\nabcdefghij\r\n0\r\n\r\n",
            "request-body limit",
        ),
    ] {
        let backend = backend_with(16, Concurrency::default());
        let wire = format!(
            "POST /upload HTTP/1.1\r\nHost: {HOST}:PORT\r\nCookie: {COOKIE}\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{body}"
        );
        let refused = refused(&backend, false, &wire);
        assert_told_and_listed(&refused, "POST", "/upload", reason);
        assert_eq!(refused.seen, 0, "{reason}");
        // Nothing left teapot: a refusal, as one before the dial is.
        assert_eq!(
            (refused.counters.sent, refused.counters.refused),
            (0, 1),
            "{reason}"
        );
    }
}

/// cr-237lsj th-1cufn2: the operator is told the setting that holds the
/// limit, the page is not, and not the limit either.
#[test]
fn a_body_past_the_limit_names_the_setting_to_the_operator_only() {
    for (framing, body) in [
        // Refused before the dial.
        ("Content-Length: 17", "x".repeat(17)),
        // Refused as the chunk's size is read, after the head was taken.
        (
            "Transfer-Encoding: chunked",
            format!("11\r\n{}\r\n0\r\n\r\n", "x".repeat(17)),
        ),
    ] {
        let backend = backend_with(16, Concurrency::default());
        let wire = format!(
            "POST /upload HTTP/1.1\r\nHost: {HOST}:PORT\r\nCookie: {COOKIE}\r\n{framing}\r\nConnection: close\r\n\r\n{body}"
        );
        let refused = refused(&backend, false, &wire);
        assert_told_and_listed(&refused, "POST", "/upload", "request-body limit");
        assert!(!refused.reply.contains("16 bytes"), "{}", refused.reply);
        let message = &refused.log.groups()[0].message;
        assert!(message.contains("`buffer-limit-bytes`"), "{message}");
        assert_eq!(refused.seen, 0, "{framing}");
        assert_eq!(
            (refused.counters.sent, refused.counters.refused),
            (0, 1),
            "{framing}"
        );
    }
}

/// A request the backend's own check refuses: the check's words, which can
/// quote the request, go to the operator, and the page gets a fixed text.
#[test]
fn a_failed_scope_check_is_explained_to_the_operator_only() {
    let backend = backend_with(1024 * 1024, Concurrency::default());
    let wire = format!(
        "GET /a\\b HTTP/1.1\r\nHost: {HOST}:PORT\r\nCookie: {COOKIE}\r\nConnection: close\r\n\r\n"
    );
    let refused = refused(&backend, false, &wire);
    let reply = &refused.reply;
    assert!(reply.starts_with("HTTP/1.1 403"), "{reply}");
    assert!(reply.contains("cannot send unchanged"), "{reply}");
    assert!(!reply.contains("backslash"), "{reply}");
    let message = &refused.log.groups()[0].message;
    assert!(
        message.contains("it cannot send a backslash in a URL"),
        "{message}"
    );
    assert_eq!(refused.seen, 0);
}

/// cr-237lsj th-7l365a: an override cleared while the body is held does not
/// change what the job's list says: the backend that refused, and why the
/// host used it.
#[test]
fn a_late_refusal_names_the_route_the_request_was_opened_for() {
    let backend = backend_with(16, Concurrency::default());
    let host = canonicalize_server_name(HOST.as_bytes()).expect("host");
    for (rest, reason) in [
        ("0\r\nX-Approval: yes\r\n\r\n", "request trailers"),
        ("11\r\nxxxxxxxxxxxxxxxxx\r\n", "request-body limit"),
    ] {
        let backends = Arc::new(BackendChoice::default());
        backends.set_override(host.clone(), Some(UpstreamBackend::Impersonate));
        let clear = || {
            backends
                .clear_override(&host, time::OffsetDateTime::UNIX_EPOCH)
                .expect("cleared");
        };
        let wire = format!(
            "POST /upload HTTP/1.1\r\nHost: {HOST}:PORT\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n3\r\nabc\r\n"
        );
        let refused = refused_through(
            (Arc::clone(&backends), None),
            &backend,
            false,
            &wire,
            Some((&clear, rest)),
        );
        assert_eq!(backends.for_host(&host), UpstreamBackend::Native);
        assert!(refused.reply.contains(reason), "{}", refused.reply);
        let group = &refused.log.groups()[0];
        assert!(
            group.message.contains("the impersonate backend refused"),
            "{group:?}"
        );
        assert_eq!(
            group
                .fix
                .as_ref()
                .map(teapot_api::registry::CommandLine::as_str),
            Some(&*format!("teapot upstream override clear {HOST}"))
        );
        assert_eq!(refused.seen, 0, "{reason}");
    }
}
