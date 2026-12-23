//! bn-1wv04: a request in the impersonate transport that has not started is
//! not sent once `scope remove` or `scope clear` has returned and its
//! destination is no longer covered. What has started finishes; a request
//! still in scope gets the turn; unedited relayed traffic is not cut.
//!
//! As in `m7_impersonate_cut_together`, one request holds its host's one
//! turn and others wait for it. The native backend's cases are in
//! `scope_suite`.

#![cfg(feature = "impersonate")]

use std::net::SocketAddr;
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::Duration;

use asupersync::io::{AsyncReadExt, AsyncWriteExt};
use asupersync::net::tcp::TcpListenerApi;
use serde_json::json;
use teapot_api::registry::{CommandError, Exit};
use teapot_core::flow::{FlowState, Origin, Scheme, WireBytes};
use teapot_core::scope::{Scope, ScopeEntry};
use teapot_engine::allocator::Allocator;
use teapot_engine::gate::Gate;
use teapot_engine::gate::window::Window;
use teapot_engine::jobs::listener::JobTraffic;
use teapot_engine::jobs::{JobRecords, JobSpec, Jobs, JobsParts, MemoryRecords};
use teapot_engine::pipeline::provenance::ListenerRole;
use teapot_engine::relay::http1::serve_http1;
use teapot_engine::replay::{Message, Replayed, Send as Replay, SendError};
use teapot_engine::stop::StopController;
use teapot_engine::upstream::impersonate::{DispatchPause, ImpersonateBackend, StreamPauses};
use teapot_impersonate::Concurrency;
use teapot_lab::clock::LabClock;
use teapot_lab::vnet::VirtualNet;
use teapot_store::config::jobs::JobLimits;

use super::m6_impersonate::{
    DORMANT_TIME, HOST, backend_choice, on_runtime, replay_request, tcp_replay_client_with_time,
    unbound,
};
use super::m7_impersonate_concurrency::{
    HANG_GUARD, LONG_TIME, Shared, h1_lab, h2_lab_in_turn, lock, open, wait_for,
};
use super::m7_impersonate_cut_together::{
    conn_info, final_states, on_workers, relay_context, wait_blocking,
};

/// One turn per host, room for two to wait.
fn backend(pauses: StreamPauses) -> Arc<ImpersonateBackend> {
    ImpersonateBackend::spawn_with_limits(
        "chrome-149",
        &[],
        1024 * 1024,
        Concurrency {
            per_host: 1,
            queue: 4,
        },
        HANG_GUARD,
    )
    .expect("backend")
    .with_stream_pauses_for_test(pauses)
}

/// The scope of [`HOST`]'s `path` alone.
fn only(path: &str) -> Scope {
    let mut scope = Scope::default();
    let entry = ScopeEntry::parse(HOST).and_then(|entry| entry.with_path(path));
    assert_eq!(scope.add(entry.expect("scope entry")), Ok(true));
    scope
}

fn lab(scheme: Scheme) -> (SocketAddr, Shared) {
    match scheme {
        Scheme::Http => h1_lab(usize::MAX),
        _ => h2_lab_in_turn(),
    }
}

/// `method` for `path`, a POST with a body.
fn request(address: SocketAddr, scheme: Scheme, method: &str, path: &str) -> Replay {
    let mut send = replay_request(address, scheme);
    if let Message::Request { request, body } = &mut send.message {
        let line = request.line.as_mut().expect("request line");
        line.method = WireBytes::from(method);
        line.target = WireBytes::from(path);
        *body = (method == "POST").then(|| b"scope-change".to_vec());
    }
    send
}

type Sent = JoinHandle<Result<Replayed, SendError>>;

/// A replay client whose sends each run on a thread of their own.
fn sender(
    gate: &Arc<Gate>,
    backend: &Arc<ImpersonateBackend>,
    address: SocketAddr,
) -> impl Fn(Replay) -> Sent + use<> {
    let replay = Arc::new(tcp_replay_client_with_time(
        LabClock::default().shared(),
        gate,
        backend_choice(),
        Arc::clone(backend),
        address,
        LONG_TIME,
    ));
    move |request| {
        let replay = Arc::clone(&replay);
        thread::spawn(move || on_runtime(async move |cx| replay.send(&cx, &request).await))
    }
}

/// Exit 4 with the reason and the fix of any request out of scope.
#[track_caller]
fn assert_out_of_scope(sent: Result<Replayed, SendError>) {
    let error = sent.expect_err("the scope no longer covers it");
    assert!(matches!(error, SendError::Gate(_)), "{error:?}");
    let command = CommandError::from(&error);
    assert_eq!(command.exit(), Exit::Refused, "{error}");
    assert_eq!(command.reason(), "out-of-scope", "{error}");
    let fix = command.fix().expect("a fix");
    assert!(fix.starts_with("teapot scope add "), "{fix}");
}

#[track_caller]
fn assert_answered(sent: Result<Replayed, SendError>) {
    assert_eq!(sent.expect("answered").hops[0].status, Some(200));
}

#[test]
fn requests_waiting_for_a_turn_are_withdrawn_when_their_host_leaves_the_scope() {
    for scheme in [Scheme::Http, Scheme::Https] {
        let (address, lab) = lab(scheme);
        let gate = unbound(LabClock::default().shared());
        let backend = backend(StreamPauses::default());
        let send = sender(&gate, &backend, address);
        let holder = send(request(address, scheme, "GET", "/first"));
        wait_for(&lab, "the holder", |counts| counts.seen == 1);
        let post = send(request(address, scheme, "POST", "/second"));
        let get = send(request(address, scheme, "GET", "/third"));
        assert!(backend.wait_until_waiting_for_turn(2, HANG_GUARD));

        gate.scope().replace(Scope::default());
        // They end while the holder still has the turn.
        assert_out_of_scope(post.join().expect("post"));
        assert_out_of_scope(get.join().expect("get"));
        assert!(!holder.is_finished(), "what has started goes on");
        open(&lab);
        assert_answered(holder.join().expect("holder"));
        assert!(backend.wait_until_idle(HANG_GUARD));
        assert_eq!(lock(&lab).seen, 1, "{scheme:?}: sent out of scope");
    }
}

#[test]
fn the_turn_goes_to_the_waiting_request_still_in_scope() {
    for scheme in [Scheme::Http, Scheme::Https] {
        let (address, lab) = lab(scheme);
        let gate = unbound(LabClock::default().shared());
        let backend = backend(StreamPauses::default());
        let send = sender(&gate, &backend, address);
        let holder = send(request(address, scheme, "GET", "/first"));
        wait_for(&lab, "the holder", |counts| counts.seen == 1);
        let out = send(request(address, scheme, "POST", "/admin/x"));
        assert!(backend.wait_until_waiting_for_turn(1, HANG_GUARD));
        let kept = send(request(address, scheme, "POST", "/shop/x"));
        assert!(backend.wait_until_waiting_for_turn(2, HANG_GUARD));

        gate.scope().replace(only("/shop/*"));
        assert_out_of_scope(out.join().expect("out"));
        open(&lab);
        // `/first` is not covered either, but it had started.
        assert_answered(holder.join().expect("holder"));
        assert_answered(kept.join().expect("kept"));
        assert_eq!(lock(&lab).seen, 2, "{scheme:?}");
    }
}

/// The scope changes after a request's last check and before the request is
/// where a change finds it.
#[test]
fn a_scope_change_between_the_check_and_the_queue_is_not_missed() {
    for scheme in [Scheme::Http, Scheme::Https] {
        let (address, lab) = lab(scheme);
        open(&lab);
        let gate = unbound(LabClock::default().shared());
        let seam = DispatchPause::default();
        let backend = backend(StreamPauses {
            before_scope_hold: Some(seam.clone()),
            ungated: true,
            ..StreamPauses::default()
        });
        let send = sender(&gate, &backend, address);
        let waiter = send(request(address, scheme, "POST", "/second"));
        seam.wait_until_arrived();
        gate.scope().replace(Scope::default());
        seam.release();
        assert_out_of_scope(waiter.join().expect("waiter"));
        assert!(backend.wait_until_idle(HANG_GUARD));
        assert_eq!(lock(&lab).seen, 0, "{scheme:?}: sent out of scope");
    }
}

/// One relayed request holds the turn and one waits when the scope is
/// cleared; `job` makes them a crawl's, which are originated. The second's
/// reply, the requests the host saw and the flows' final states.
fn relayed(job: bool) -> (String, usize, Vec<FlowState>) {
    let (address, lab) = h1_lab(usize::MAX);
    let backend = backend(StreamPauses::default());
    let clock = LabClock::default().shared();
    let gate = unbound(clock.clone());
    let stop = StopController::new((*gate).clone(), clock.clone());
    let jobs = Jobs::new(JobsParts {
        stop: stop.clone(),
        window: Window::new((*gate).clone(), stop.clone(), clock.clone(), DORMANT_TIME),
        allocator: Allocator::off(),
        clock: clock.clone(),
        gate: (*gate).clone(),
        scope: gate.scope().clone(),
        instance: "impersonate-scope-lab".to_owned(),
        limits: JobLimits::default(),
        records: MemoryRecords::new() as Arc<dyn JobRecords>,
        challenge_host_limit: 3,
        challenge_solve: true,
    });
    let net = Arc::new(VirtualNet::new());
    let inbound = net.listen("127.0.0.1:18093".parse().expect("virtual listener"));
    let mut ctx = relay_context(&clock, &gate, &net, inbound.addr(), address, &backend);
    ctx.stop = Some(stop);
    let events = ctx.bus.subscribe_thread(None);

    let reply = on_workers(async |cx| {
        let peers = net.start(&cx).expect("virtual network");
        let handle = jobs
            .start(&cx, JobSpec::new("crawl", json!({})))
            .await
            .expect("job starts");
        if job {
            ctx.job = Some(Arc::new(JobTraffic::new(handle.job_ref(), Origin::Crawl)));
        }
        let ctx = Arc::new(ctx);
        let mut clients = Vec::new();
        let mut relays = Vec::new();
        for path in ["/first", "/second"] {
            let mut client = net.client(inbound.addr()).expect("client");
            let (server, _) = inbound.accept().await.expect("accept");
            let relay = Arc::clone(&ctx);
            let role = if job {
                ListenerRole::Job(Origin::Crawl)
            } else {
                ListenerRole::Main
            };
            relays.push(
                cx.spawn(move |cx| async move {
                    Box::pin(serve_http1(&cx, &relay, server, conn_info(role))).await
                })
                .expect("relay task"),
            );
            let target = format!("http://{HOST}:{}{path}", address.port());
            let request = format!(
                "GET {target} HTTP/1.1\r\nHost: {HOST}:{}\r\nConnection: close\r\n\r\n",
                address.port()
            );
            client.write_all(request.as_bytes()).await.expect("request");
            clients.push(client);
            if path == "/first" {
                wait_blocking(&cx, || lock(&lab).seen == 1).await;
            } else {
                wait_blocking(&cx, || {
                    backend.wait_until_waiting_for_turn(1, Duration::ZERO)
                })
                .await;
            }
        }
        gate.scope().replace(Scope::default());
        if !job {
            open(&lab);
        }
        let mut reply = Vec::new();
        clients[1].read_to_end(&mut reply).await.expect("reply");
        open(&lab);
        let mut first = Vec::new();
        clients[0].read_to_end(&mut first).await.expect("reply");
        assert!(first.starts_with(b"HTTP/1.1 200 "), "what started finishes");
        for mut relay in relays {
            let _ = relay.join(&cx).await;
        }
        drop(clients);
        let _ = handle.finish(json!({}));
        peers.stop(&cx).await;
        String::from_utf8_lossy(&reply).into_owned()
    });
    let seen = lock(&lab).seen;
    (reply, seen, final_states(&events))
}

#[test]
fn a_jobs_request_waiting_for_a_turn_is_withdrawn_when_its_host_leaves_the_scope() {
    let (reply, seen, states) = relayed(true);
    assert!(reply.starts_with("HTTP/1.1 403 "), "{reply}");
    assert!(reply.contains("code: out-of-scope"), "{reply}");
    assert_eq!(seen, 1, "sent out of scope");
    assert_eq!(states, [FlowState::Error, FlowState::Complete]);
}

#[test]
fn an_unedited_relayed_request_waiting_for_a_turn_is_not_cut_by_a_scope_change() {
    let (reply, seen, states) = relayed(false);
    assert!(reply.starts_with("HTTP/1.1 200 "), "{reply}");
    assert_eq!(seen, 2);
    assert_eq!(states, [FlowState::Complete; 2]);
}
