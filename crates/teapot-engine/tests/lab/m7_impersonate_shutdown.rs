//! bn-1n7ys: the engine's shutdown, and the end of the Lua check state, cut
//! many requests that no one job or connection carries. In the impersonate
//! transport the first to end frees its host's turn; the next in line must
//! not be sent by that, whatever carries it.
//!
//! As in `m7_impersonate_cut_together`: one request holds the host's one
//! turn, a second waits for it, and the seam `before_unsent_cut` holds the
//! second at its own cut.

#![cfg(feature = "impersonate")]

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, mpsc};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use asupersync::io::AsyncWriteExt;
use asupersync::net::tcp::TcpListenerApi;
use asupersync::runtime::TaskHandle;
use asupersync::signal::ShutdownController;
use serde_json::{Value, json};
use teapot_api::registry::{
    ClientKind, CollectItems, CommandError, Confirmation, Exit, Failure as _,
};
use teapot_api::socket::client::{ClientConfig, Connection};
use teapot_api::socket::protocol::Hello;
use teapot_core::dirs::Env;
use teapot_core::flow::{FlowState, Origin, Scheme};
use teapot_engine::allocator::Allocator;
use teapot_engine::capture::bus::FlowTransition;
use teapot_engine::dispatch::{ConnContext, Dispatcher};
use teapot_engine::engine::{self, EngineError, EngineOptions, Started, Stopped};
use teapot_engine::gate::window::Window;
use teapot_engine::jobs::listener::JobTraffic;
use teapot_engine::jobs::{JobHandle, JobRecords, JobSpec, Jobs, JobsParts};
use teapot_engine::listener::{self, ListenerStats, RegionMode, ServeConfig};
use teapot_engine::lua::ops::http::send_all;
use teapot_engine::pipeline::provenance::ListenerRole;
use teapot_engine::relay::http1::serve_http1;
use teapot_engine::stop::WorkKind;
use teapot_lab::clock::LabClock;
use teapot_lab::vnet::{NetStream, VirtualNet};
use teapot_lua::ops::{Caller, HttpSend, HttpSendAll, Job, JobId, JobKind};
use teapot_store::config::jobs::JobLimits;
use teapot_store::project::ProjectDir;
use teapot_test_support::sock::bounded_within;

use super::m6_impersonate::{
    DORMANT_TIME, HOST, backend_choice, replay_client_with_stop_and_time, replay_request, unbound,
};
use super::m7_impersonate_concurrency::{HANG_GUARD, LONG_TIME, h1_lab, lock, open};
use super::m7_impersonate_cut_together::{
    HeldEnd, conn_info, final_states, on_workers, one_turn, relay_context,
    seen_once_the_turn_is_free, transitions, wait_blocking,
};

/// What carries a request when the engine shuts down.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Carrier {
    /// A client's connection to the main listener.
    Relay,
    /// A running job.
    Job,
    /// A standalone script (or any other send that is no job of the engine).
    Script,
}

/// A script's GET.
fn get(url: String) -> HttpSend {
    HttpSend {
        method: "GET".to_owned(),
        url,
        headers: Vec::new(),
        body: None,
        follow: 0,
        timeout: None,
        script: None,
        session: None,
    }
}

/// Shuts down as the engine does (`listener::serve_with_drain`, the jobs
/// stopped in its drain) with `holder`'s request in flight and `waiter`'s in
/// line, and says how many requests the host saw.
#[allow(
    clippy::too_many_lines,
    reason = "the listener, the two carriers and the shutdown form one witness"
)]
fn shutdown_with_a_request_in_line(holder: Carrier, waiter: Carrier) {
    let case = format!("{holder:?} frees the turn, {waiter:?} waits");
    let (address, lab) = h1_lab(usize::MAX);
    let (backend, unsent_cut) = one_turn();
    let clock = LabClock::default().shared();
    let gate = unbound(clock.clone());
    let (replay, stop) = replay_client_with_stop_and_time(
        clock.clone(),
        &gate,
        backend_choice(),
        Arc::clone(&backend),
        address,
        LONG_TIME,
    );
    let rows = HeldEnd::new();
    let jobs = Jobs::new(JobsParts {
        stop: stop.clone(),
        window: Window::new((*gate).clone(), stop.clone(), clock.clone(), DORMANT_TIME),
        allocator: Allocator::off(),
        clock: clock.clone(),
        gate: (*gate).clone(),
        scope: gate.scope().clone(),
        instance: "impersonate-shutdown-lab".to_owned(),
        limits: JobLimits::default(),
        records: Arc::clone(&rows) as Arc<dyn JobRecords>,
        challenge_host_limit: 3,
        challenge_solve: true,
    });
    let net = Arc::new(VirtualNet::new());
    let main = net.listen("127.0.0.1:18101".parse().expect("main listener"));
    let main_addr = main.addr();
    let mut main_ctx = relay_context(&clock, &gate, &net, main_addr, address, &backend);
    main_ctx.stop = Some(stop.clone());
    let events = main_ctx.bus.subscribe_thread(None);
    let job_inbound = net.listen("127.0.0.1:18102".parse().expect("job listener"));
    let mut job_ctx = relay_context(&clock, &gate, &net, job_inbound.addr(), address, &backend);
    job_ctx.stop = Some(stop);
    let mut job_ctx = Some(job_ctx);

    let seen = on_workers(async |cx| {
        let peers = net.start(&cx).expect("virtual network");
        let shutdown = Arc::new(ShutdownController::new());
        let mut asked = shutdown.subscribe();
        let stopping = jobs.clone();
        let mut serve = cx
            .spawn(move |cx| async move {
                listener::serve_with_drain(
                    &cx,
                    main,
                    Arc::new(Dispatcher),
                    Arc::new(main_ctx),
                    ServeConfig {
                        max_connections: 16,
                        shutdown_grace: HANG_GUARD,
                        regions: RegionMode::Shared,
                    },
                    Arc::new(ListenerStats::default()),
                    async move { asked.wait().await },
                    // The engine's drain: its jobs stop before the
                    // connections are cancelled.
                    async move {
                        stopping.shutdown("the lab stops");
                    },
                )
                .await
            })
            .expect("main listener task");

        let mut clients: Vec<NetStream> = Vec::new();
        let mut handles: Vec<JobHandle> = Vec::new();
        let mut scripts: Vec<TaskHandle<()>> = Vec::new();
        for (at, carrier) in [holder, waiter].into_iter().enumerate() {
            let url = format!("http://{HOST}:{}/{at}", address.port());
            match carrier {
                Carrier::Relay => {
                    let mut client = net.client(main_addr).expect("client");
                    let head = format!(
                        "GET {url} HTTP/1.1\r\nHost: {HOST}:{}\r\n\r\n",
                        address.port()
                    );
                    client.write_all(head.as_bytes()).await.expect("request");
                    clients.push(client);
                }
                Carrier::Job => {
                    let handle = jobs
                        .start(&cx, JobSpec::new("crawl", json!({})))
                        .await
                        .expect("job starts");
                    if at == 0 {
                        rows.hold(handle.id().0);
                    }
                    let job = handle.job_ref();
                    let mut ctx: ConnContext<_, _> = job_ctx.take().expect("one job");
                    ctx.job = Some(Arc::new(JobTraffic::new(job.clone(), Origin::Crawl)));
                    let mut client = net.client(job_inbound.addr()).expect("job client");
                    let (server, _) = job_inbound.accept().await.expect("accept");
                    job.spawn(move |cx| async move {
                        let info = conn_info(ListenerRole::Job(Origin::Crawl));
                        Box::pin(serve_http1(&cx, &ctx, server, info)).await
                    })
                    .expect("a task of the job");
                    let head = format!(
                        "GET /{at} HTTP/1.1\r\nHost: {HOST}:{}\r\n\r\n",
                        address.port()
                    );
                    client.write_all(head.as_bytes()).await.expect("request");
                    clients.push(client);
                    handles.push(handle);
                }
                Carrier::Script => {
                    let (replay, clock) = (replay.clone(), clock.clone());
                    let batch = HttpSendAll {
                        requests: vec![get(url)],
                        concurrency: 1,
                    };
                    scripts.push(
                        cx.spawn(move |cx| async move {
                            let _ = send_all(&cx, &replay, &clock, JobId(900), batch).await;
                        })
                        .expect("script task"),
                    );
                }
            }
            if at == 0 {
                wait_blocking(&cx, || lock(&lab).seen == 1).await;
            } else {
                assert!(
                    backend.wait_until_waiting_for_turn(1, HANG_GUARD),
                    "{case}: the second request is in line"
                );
            }
        }

        shutdown.shutdown();
        let seen = seen_once_the_turn_is_free(&cx, &backend, &lab, &unsent_cut).await;
        rows.release();
        let report = serve.join(&cx).await.expect("serve task").expect("served");
        assert!(report.quiescent, "{case}: {report:?}");
        for mut script in scripts {
            let _ = script.join(&cx).await;
        }
        drop((clients, handles));
        peers.stop(&cx).await;
        seen
    });
    assert_eq!(seen, 1, "{case}: the shutdown sent the request in line");
    if waiter == Carrier::Relay {
        assert!(
            final_states(&events).contains(&FlowState::Error),
            "{case}: its flow says it was never sent"
        );
    }
}

#[test]
fn a_shutdown_never_sends_a_connections_request_when_it_cuts_another_connection() {
    shutdown_with_a_request_in_line(Carrier::Relay, Carrier::Relay);
}

#[test]
fn a_shutdown_never_sends_a_connections_request_when_it_stops_a_job() {
    shutdown_with_a_request_in_line(Carrier::Job, Carrier::Relay);
}

#[test]
fn a_shutdown_never_sends_a_jobs_request_when_it_cuts_a_connection() {
    shutdown_with_a_request_in_line(Carrier::Relay, Carrier::Job);
}

#[test]
fn a_shutdown_never_sends_a_scripts_request_when_it_cuts_a_connection() {
    shutdown_with_a_request_in_line(Carrier::Relay, Carrier::Script);
}

#[test]
fn a_shutdown_never_sends_a_scripts_request_when_it_stops_a_job() {
    shutdown_with_a_request_in_line(Carrier::Job, Carrier::Script);
}

/// A real engine that sends one request at a time to [`HOST`], which is
/// 127.0.0.1 here, through `transport`.
fn one_turn_engine(
    root: &Path,
    transport: &str,
) -> (Started, JoinHandle<Result<Stopped, EngineError>>) {
    let project = root.join("p");
    std::fs::create_dir_all(project.join(".teapot")).expect("project dir");
    std::fs::create_dir_all(root.join("run")).expect("run dir");
    std::fs::write(
        project.join(".teapot/config.toml"),
        format!(
            "[proxy]\nport = 0\nworkers = 2\nshutdown-grace-secs = 40\n\n[jobs]\nconcurrency = 1\n\n\
             [[scope]]\nhost = \"{HOST}\"\n\n\
             [hosts]\n\"{HOST}\" = \"127.0.0.1\"\n\n\
             [upstream.backend]\n\"{HOST}\" = \"{transport}\"\n"
        ),
    )
    .expect("config");
    let env = Env::new()
        .with("XDG_RUNTIME_DIR", root.join("run"))
        .with("XDG_DATA_HOME", root.join("data"))
        .with("XDG_STATE_HOME", root.join("state"))
        .with("XDG_CONFIG_HOME", root.join("config"));
    let mut options = EngineOptions::new(ProjectDir::new(&project), env);
    options.handle_signals = false;
    options.log = None;
    let (tx, rx) = mpsc::channel();
    let thread = std::thread::spawn(move || {
        engine::run(options, |started| {
            tx.send(started.clone()).expect("send started");
        })
    });
    let Ok(started) = rx.recv_timeout(HANG_GUARD) else {
        panic!(
            "the engine did not start: {:?}",
            thread.join().map(|run| run.map(|_| ()))
        );
    };
    (started, thread)
}

/// What the engine's shutdown does before it cuts anything: it admits no new
/// exchange and lets those it has admitted finish, for at most half of
/// `[proxy] shutdown-grace-secs`. A request that waits for its host's turn is one
/// of them, and is still sent when the turn is free.
#[test]
fn a_shutdown_lets_an_admitted_request_in_line_finish_within_its_drain() {
    let (address, lab) = h1_lab(usize::MAX);
    let tmp = tempfile::tempdir().expect("tempdir");
    let (started, thread) = one_turn_engine(tmp.path(), "impersonate");
    let events = started.engine.bus.subscribe_thread(None);
    let mut begun = 0;
    let mut clients = Vec::new();
    for at in 0..2 {
        let client = TcpStream::connect(started.listener).expect("proxy client");
        let mut client = bounded_within(client, HANG_GUARD);
        let head = format!(
            "GET http://{HOST}:{port}/{at} HTTP/1.1\r\nHost: {HOST}:{port}\r\n\
             Connection: close\r\n\r\n",
            port = address.port()
        );
        client.write_all(head.as_bytes()).expect("request");
        clients.push(client);
        let until = Instant::now() + HANG_GUARD;
        while begun <= at || lock(&lab).seen == 0 {
            assert!(Instant::now() < until, "request {at} was not admitted");
            begun += transitions(&events)
                .iter()
                .filter(|transition| matches!(transition, FlowTransition::Started))
                .count();
            std::thread::sleep(Duration::from_millis(1));
        }
    }
    started.shutdown.request();
    // The drain has begun once the listener is closed.
    let until = Instant::now() + HANG_GUARD;
    while TcpStream::connect(started.listener).is_ok() {
        assert!(Instant::now() < until, "the listener stayed open");
        std::thread::sleep(Duration::from_millis(1));
    }
    assert_eq!(lock(&lab).seen, 1, "the second waits for the first's turn");
    open(&lab);
    for (at, mut client) in clients.into_iter().enumerate() {
        let mut answer = String::new();
        client.read_to_string(&mut answer).expect("an answer");
        assert!(answer.starts_with("HTTP/1.1 200"), "{at}: {answer:?}");
    }
    assert_eq!(lock(&lab).seen, 2);
    thread
        .join()
        .expect("engine thread")
        .expect("stopped cleanly");
}

/// How long the first script job's end is held back for the host to see
/// another request: that one was sent if it comes.
const SENT_WITHIN: Duration = Duration::from_millis(500);

/// The check state ends its jobs one after the other, each job's `done` in
/// between. The `done` of the job that has the turn waits for the host to
/// see the request of a job that is not ended yet.
#[test]
fn a_check_state_that_stops_never_sends_the_request_of_the_job_it_ends_next() {
    // The state ends its jobs in no fixed order: a round in which the job
    // with the turn is the last one shows nothing.
    let shown = (0..20).any(|_| check_state_stops_with_requests_in_line());
    assert!(shown, "the job with the turn was always ended last");
}

/// False when the job with the turn was ended last.
#[allow(
    clippy::too_many_lines,
    reason = "the engine, its script jobs and the stop form one witness"
)]
fn check_state_stops_with_requests_in_line() -> bool {
    const WAITING: u64 = 4;
    let (address, lab) = h1_lab(usize::MAX);
    let tmp = tempfile::tempdir().expect("tempdir");
    let (started, thread) = one_turn_engine(tmp.path(), "impersonate");
    let ctx = Arc::clone(&started.engine);

    let ended = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let was_last = Arc::new(AtomicBool::new(false));
    let results = Arc::new(std::sync::Mutex::new(Vec::new()));
    let submit = |id: u64| {
        let (lab, ended, was_last) = (Arc::clone(&lab), Arc::clone(&ended), Arc::clone(&was_last));
        let results = Arc::clone(&results);
        let url = format!("http://{HOST}:{}/{id}", address.port());
        ctx.lua
            .submit(Job {
                id: JobId(90_000 + id),
                kind: JobKind::Eval {
                    chunk: format!("return require('teapot').http.send{{url='{url}'}}.status"),
                },
                caller: Caller {
                    script: None,
                    depth: 0,
                },
                done: Box::new(move |result| {
                    results
                        .lock()
                        .expect("results")
                        .push(format!("{id}: {result:?}"));
                    let before = ended.fetch_add(1, Ordering::AcqRel);
                    if id == 0 {
                        was_last.store(before == WAITING, Ordering::Release);
                        let until = Instant::now() + SENT_WITHIN;
                        while lock(&lab).seen < 2 && Instant::now() < until {
                            std::thread::sleep(Duration::from_millis(1));
                        }
                    }
                }),
            })
            .expect("job queued");
    };
    let wait = |what: &str, ready: &dyn Fn() -> bool| {
        let until = Instant::now() + HANG_GUARD;
        while !ready() {
            assert!(
                Instant::now() < until,
                "{what}: {:?}",
                results.lock().expect("results")
            );
            std::thread::sleep(Duration::from_millis(1));
        }
    };
    submit(0);
    wait("the first request came", &|| lock(&lab).seen == 1);
    for id in 1..=WAITING {
        submit(id);
    }
    // Each job's life ticket and its send's.
    let tickets = usize::try_from(2 * (WAITING + 1)).expect("small");
    wait("every send has its ticket", &|| {
        ctx.stop.in_flight().len() == tickets
    });
    // From its ticket to the line is the resolver's and the pool's way.
    std::thread::sleep(Duration::from_millis(200));

    ctx.lua.stop();
    wait("every job ended", &|| {
        ended.load(Ordering::Acquire) == WAITING + 1
    });
    let seen = lock(&lab).seen;
    open(&lab);
    started.shutdown.request();
    drop(ctx);
    thread
        .join()
        .expect("engine thread")
        .expect("stopped cleanly");
    if was_last.load(Ordering::Acquire) {
        return false;
    }
    assert_eq!(seen, 1, "an ended job's turn went to a job that ends next");
    true
}

/// The reviewer's seam (review cr-76e5ml): the shutdown has passed its
/// cutoff and is held at the end row of the job whose turn it freed. A
/// command's send, a script's operation and a new job come only now.
#[test]
fn what_comes_after_the_shutdowns_cutoff_is_refused_and_not_sent() {
    let (address, lab) = h1_lab(usize::MAX);
    let (backend, _unsent_cut) = one_turn();
    let clock = LabClock::default().shared();
    let gate = unbound(clock.clone());
    let (replay, stop) = replay_client_with_stop_and_time(
        clock.clone(),
        &gate,
        backend_choice(),
        Arc::clone(&backend),
        address,
        LONG_TIME,
    );
    let rows = HeldEnd::new();
    let jobs = Jobs::new(JobsParts {
        stop: stop.clone(),
        window: Window::new((*gate).clone(), stop.clone(), clock.clone(), DORMANT_TIME),
        allocator: Allocator::off(),
        clock: clock.clone(),
        gate: (*gate).clone(),
        scope: gate.scope().clone(),
        instance: "impersonate-cutoff-lab".to_owned(),
        limits: JobLimits::default(),
        records: Arc::clone(&rows) as Arc<dyn JobRecords>,
        challenge_host_limit: 3,
        challenge_solve: true,
    });
    let late = on_workers(async |cx| {
        let handle = jobs
            .start(&cx, JobSpec::new("crawl", json!({})))
            .await
            .expect("job starts");
        rows.hold(handle.id().0);
        let (sender, first) = (replay.clone(), {
            let mut first = replay_request(address, Scheme::Http);
            first.kind = WorkKind::Job;
            first.job = Some(handle.id());
            first
        });
        handle
            .job_ref()
            .spawn(move |cx| async move {
                let _ = sender.send(&cx, &first).await;
            })
            .expect("a task of the job");
        wait_blocking(&cx, || lock(&lab).seen == 1).await;

        let stopping = jobs.clone();
        let mut shutdown = cx
            .spawn(move |_| async move { stopping.shutdown("the lab stops") })
            .expect("shutdown task");
        wait_blocking(&cx, || rows.has_arrived()).await;
        // Whatever is sent now is answered at once.
        open(&lab);

        let command = replay
            .send(&cx, &replay_request(address, Scheme::Http))
            .await
            .map(|_| ())
            .map_err(|refused| refused.to_string());
        let script = send_all(
            &cx,
            &replay,
            &clock,
            JobId(900),
            HttpSendAll {
                requests: vec![get(format!("http://{HOST}:{}/late", address.port()))],
                concurrency: 1,
            },
        )
        .await;
        let job = jobs
            .start(&cx, JobSpec::new("crawl", json!({})))
            .await
            .map(|_| ())
            .map_err(|refused| refused.reason().to_owned());
        let seen = lock(&lab).seen;
        rows.release();
        shutdown.join(&cx).await.expect("shutdown");
        (command, format!("{script:?}"), job, seen)
    });
    let (command, script, job, seen) = late;
    assert_eq!(
        seen, 1,
        "sent after the cutoff: {command:?} {script} {job:?}"
    );
    let command = command.expect_err("the command is refused");
    assert!(command.contains("(engine-stopping)"), "{command}");
    assert!(script.contains("engine-stopping"), "{script}");
    assert_eq!(job, Err("engine-stopping".to_owned()));
    // The history has the job the shutdown ended, and no engine-wide stop.
    let status = stop.status();
    assert!(status.latched.is_none(), "{status:?}");
    assert_eq!(status.generation, 0, "{status:?}");
    assert_eq!(status.history.len(), 1, "{status:?}");
    assert!(status.history[0].job.is_some(), "{status:?}");
}

/// One command over the control socket, as the CLI sends it.
fn call(started: &Started, command: &str, args: &Value) -> Result<Value, CommandError> {
    let mut conn = Connection::connect(
        &started.control_socket,
        &Hello::new(ClientKind::Cli, None),
        &ClientConfig::default(),
    )
    .expect("control socket");
    let mut items = CollectItems::default();
    conn.call(command, args, Confirmation::Yes, &mut items)
        .map(|envelope| envelope.value)
}

/// One request on a client connection that stays open; the answer's head.
fn ask(client: &mut (impl Read + Write), request: &str) -> String {
    client.write_all(request.as_bytes()).expect("request");
    let mut head = Vec::new();
    let mut byte = [0];
    while !head.ends_with(b"\r\n\r\n") && client.read(&mut byte).expect("an answer") == 1 {
        head.push(byte[0]);
    }
    String::from_utf8_lossy(&head).into_owned()
}

/// A real engine past its cutoff, its control socket and its connections
/// still open: every way out refuses.
fn nothing_leaves_an_engine_past_its_cutoff(transport: &str) {
    let (address, lab) = h1_lab(usize::MAX);
    open(&lab);
    let port = address.port();
    let tmp = tempfile::tempdir().expect("tempdir");
    let (started, thread) = one_turn_engine(tmp.path(), transport);
    let url = format!("http://{HOST}:{port}/x");
    let request = json!({"method": "GET", "url": url});
    let relayed = format!("GET {url} HTTP/1.1\r\nHost: {HOST}:{port}\r\n\r\n");

    // Before the cutoff each of them goes out.
    let sent = call(&started, "requests.send", &request).expect("sent before the cutoff");
    let flow = sent["id"].as_u64().or_else(|| sent["flow"].as_u64());
    let flow = flow
        .unwrap_or_else(|| panic!("no flow id: {sent}"))
        .to_string();
    let connect = || {
        let client = TcpStream::connect(started.listener).expect("proxy client");
        bounded_within(client, HANG_GUARD)
    };
    let mut client = connect();
    let answer = ask(&mut client, &relayed);
    assert!(answer.starts_with("HTTP/1.1 200"), "{transport}: {answer}");
    let mut body = [0; 2];
    client.read_exact(&mut body).expect("the body");
    let before = lock(&lab).seen;
    assert_eq!(before, 2, "{transport}");

    started.engine.jobs.shutdown("the lab stops");

    let chunk = format!("return require('teapot').http.send{{url='{url}'}}.status");
    for (command, args) in [
        ("requests.send", request),
        ("flows.replay", json!({"flow": flow})),
        ("lua.eval", json!({"code": chunk})),
        ("crawl.start", json!({"url": url})),
    ] {
        let refused = call(&started, command, &args).expect_err(command);
        let case = format!("{transport} {command}: {refused:?}");
        assert_eq!(refused.reason(), "engine-stopping", "{case}");
        assert_eq!(refused.exit(), Exit::Refused, "{case}");
    }
    // A relayed request holds no ticket, nor does a tunnel.
    let mut late = connect();
    late.write_all(relayed.as_bytes()).expect("request");
    let mut answer = String::new();
    late.read_to_string(&mut answer).expect("an answer");
    assert!(!answer.starts_with("HTTP/1.1 200"), "{transport}: {answer}");
    assert!(answer.contains("engine-stopping"), "{transport}: {answer}");
    let connections = lock(&lab).connections;
    let mut tunnel = connect();
    let opened = format!("CONNECT {HOST}:{port} HTTP/1.1\r\nHost: {HOST}:{port}\r\n\r\n");
    let _ = ask(&mut tunnel, &opened);
    // No TLS and no HTTP: a raw tunnel. It ends unopened.
    tunnel.write_all(b"\x00\x01raw\n").expect("raw bytes");
    let mut rest = Vec::new();
    let _ = tunnel.read_to_end(&mut rest);
    assert_eq!(rest, b"", "{transport}");
    assert_eq!(lock(&lab).connections, connections, "{transport}: a tunnel");
    assert_eq!(lock(&lab).seen, before, "{transport}: sent past the cutoff");

    let status = started.engine.stop.status();
    assert!(status.latched.is_none(), "{status:?}");
    assert!(status.history.is_empty(), "{status:?}");
    drop(client);
    started.shutdown.request();
    drop(started);
    thread
        .join()
        .expect("engine thread")
        .expect("stopped cleanly");

    // Nothing of it is stored: the project's next engine sends.
    let (started, thread) = one_turn_engine(tmp.path(), transport);
    call(
        &started,
        "requests.send",
        &json!({"method": "GET", "url": url}),
    )
    .expect("the next engine sends");
    assert_eq!(lock(&lab).seen, before + 1, "{transport}");
    started.shutdown.request();
    drop(started);
    thread
        .join()
        .expect("engine thread")
        .expect("stopped cleanly");
}

#[test]
fn nothing_leaves_an_engine_past_its_cutoff_by_the_impersonate_transport() {
    nothing_leaves_an_engine_past_its_cutoff("impersonate");
}

#[test]
fn nothing_leaves_an_engine_past_its_cutoff_by_the_native_transport() {
    nothing_leaves_an_engine_past_its_cutoff("native");
}

/// The out-of-band server's API is reached with no ticket and by none of the
/// two transports.
#[test]
fn an_engine_past_its_cutoff_does_not_reach_the_out_of_band_server() {
    // It hangs up on every connection: what counts is whether one comes.
    let server = TcpListener::bind("127.0.0.1:0").expect("bind the server");
    let address = server.local_addr().expect("its address");
    let connections = Arc::new(AtomicUsize::new(0));
    let accepted = Arc::clone(&connections);
    std::thread::spawn(move || {
        for client in server.incoming() {
            accepted.fetch_add(1, Ordering::AcqRel);
            drop(client);
        }
    });
    let tmp = tempfile::tempdir().expect("tempdir");
    let (started, thread) = one_turn_engine(tmp.path(), "native");
    let origin = format!("https://{address}");
    let pin = format!("sha256:{}", "0".repeat(64));
    let session = json!({"name": "oob", "origin": [origin], "secret": ["client=lab-client-secret-0123456789"]});
    call(&started, "sessions.create", &session).expect("session");
    for (key, value) in [
        ("server", &*origin),
        ("pin", &*pin),
        ("client", "oob.client"),
    ] {
        let set = json!({"key": format!("oob.{key}"), "value": value});
        call(&started, "config.set", &set).expect(key);
    }
    let mint = || call(&started, "oob.mint", &json!({})).expect_err("no such server");

    let before = mint();
    assert_eq!(connections.load(Ordering::Acquire), 1, "{before:?}");
    started.engine.jobs.shutdown("the lab stops");
    let refused = mint();
    assert_eq!(refused.reason(), "engine-stopping", "{refused:?}");
    assert_eq!(refused.exit(), Exit::Refused);
    assert_eq!(
        connections.load(Ordering::Acquire),
        1,
        "connected past the cutoff"
    );
    started.shutdown.request();
    thread
        .join()
        .expect("engine thread")
        .expect("stopped cleanly");
}
