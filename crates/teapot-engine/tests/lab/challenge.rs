//! Lab tests of bn-175c (M4, notes/m4-layout.md): the challenge fixture
//! through the proxy is tagged and a Lua response hook sees the tag; a job
//! stops a host after three challenges and keeps the others.
//!
//! The proxy cases run the production HTTP/1 loop (`listener::serve` with
//! the `Dispatcher`) on the virtual network with the engine's classify stage
//! over the bundled signatures and the real Lua host (hook calls answered
//! with virtual time stopped, as `lua_stage.rs` explains). The origin
//! of the first test is the testbed's own `/app/challenge` page (bn-3qy7),
//! served on the virtual network; the other proxy tests need a chunked body
//! whose first piece is one byte, with pauses between pieces, so their origin
//! serves the `DataDome` block page of `teapot-core/tests/challenge/positive`.
//! What the client got is read at the client, what was recorded from the
//! store.
//!
//! The job case drives the replay client as a job does (bn-1woy's jobs are
//! not merged yet: the loop here stands in for `admit()`), with the per-host
//! count of `challenge::HostBlocks`: the challenged host is stopped after
//! three blocked answers and the other host is still served.

use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use asupersync::Cx;
use asupersync::io::AsyncWriteExt;
use asupersync::signal::ShutdownController;
use asupersync::time::sleep;
use teapot_core::flow::{Destination, Flow, FlowId, Scheme};
use teapot_core::scope::{Scope, ScopeEntry};
use teapot_engine::capture::bus::{BusConfig, EventBus};
use teapot_engine::challenge::{
    Blocked, ChallengeStage, Challenges, HostBlocks, HostVerdict, decode_prefix,
};
use teapot_engine::dispatch::{ConnContext, ConnSettings, Dispatcher};
use teapot_engine::gate::window::{RequestTime, Window};
use teapot_engine::gate::{Gate, GateSettings, RelayPolicy, load};
use teapot_engine::listener::{self, ListenerStats, RegionMode, ServeConfig};
use teapot_engine::obs::counters::Counters;
use teapot_engine::pipeline::headers_phase::{BodyLimits, DEFAULT_CAPTURE_CAP};
use teapot_engine::pipeline::stage::{Stage, StageSlot, Stages};
use teapot_engine::relay::http1::RelayParts;
use teapot_engine::relay::loop_guard::OwnListeners;
use teapot_engine::replay::{Message, ReplayClient, ReplayParts, ReplaySettings, Send as Replay};
use teapot_engine::stop::StopController;
use teapot_engine::stream::read_some;
use teapot_lab::clock::LabClock;
use teapot_lab::driver::{Lab, name_task};
use teapot_lab::peer::{Peer, Step as PeerStep};
use teapot_lab::resolver::{ScriptedResolver, Step};
use teapot_lab::vnet::VirtualNet;
use teapot_store::backup::GcGate;
use teapot_store::blob::BlobConfig;
use teapot_store::budget::{CaptureHandle, CaptureSupervisor, SupervisorParts, SystemProbes};
use teapot_store::config::budget::BudgetConfig;
use teapot_store::config::challenge::ChallengeConfig;
use teapot_store::open::open_read;
use teapot_store::project::{Acquired, ProjectDir};
use teapot_store::query::FlowReader;
use teapot_store::writer::WriterConfig;
use time::OffsetDateTime;

use crate::lua_stage::ScriptHost;

const PROXY: &str = "127.0.0.1:8080";
const APP: &str = "app.example.test";
const APP_IP: &str = "192.0.2.10";
const OPEN: &str = "open.example.test";
const OPEN_IP: &str = "192.0.2.20";
const MAX_STEPS: u64 = 5_000_000;

const DATADOME: &[u8] =
    include_bytes!("../../../teapot-core/tests/challenge/positive/datadome_block.html");

fn sock(ip: &str, port: u16) -> SocketAddr {
    SocketAddr::new(ip.parse::<IpAddr>().expect("ip"), port)
}

fn scope(entries: &[&str]) -> Scope {
    let mut s = Scope::default();
    for text in entries {
        assert_eq!(s.add(ScopeEntry::parse(text).expect("entry")), Ok(true));
    }
    s
}

fn resolver() -> ScriptedResolver {
    let ip = |s: &str| s.parse::<IpAddr>().expect("ip");
    ScriptedResolver::new()
        .script(APP, [Step::answer([ip(APP_IP)])])
        .script(OPEN, [Step::answer([ip(OPEN_IP)])])
}

/// The `DataDome` page as a chunked `403`: a 1-byte first chunk, then pieces
/// of 7 bytes, each written alone with a pause (the hold must gather them).
fn challenge_origin() -> Peer {
    let mut steps = vec![
        PeerStep::read_until(b"\r\n\r\n"),
        PeerStep::write(
            "HTTP/1.1 403 Forbidden\r\nContent-Type: text/html\r\nTransfer-Encoding: chunked\r\n\r\n",
        ),
    ];
    let (first, rest) = DATADOME.split_at(1);
    for piece in std::iter::once(first).chain(rest.chunks(7)) {
        let mut chunk = format!("{:x}\r\n", piece.len()).into_bytes();
        chunk.extend_from_slice(piece);
        chunk.extend_from_slice(b"\r\n");
        steps.push(PeerStep::write(chunk));
        steps.push(PeerStep::Sleep(Duration::from_millis(1)));
    }
    steps.push(PeerStep::write("0\r\n\r\n"));
    steps.push(PeerStep::ReadToEnd);
    Peer::script(steps)
}

// ----- the store --------------------------------------------------------------------

pub struct Store {
    _tmp: tempfile::TempDir,
    dir: ProjectDir,
    _acquired: Acquired,
    supervisor: Option<CaptureSupervisor>,
}

impl Store {
    pub fn start() -> Self {
        let tmp = tempfile::tempdir().expect("tempdir");
        let dir = ProjectDir::new(tmp.path());
        let acquired = dir.acquire("challenge-test").expect("acquire");
        let supervisor = CaptureSupervisor::start(
            SupervisorParts {
                dir: dir.clone(),
                writer: WriterConfig {
                    batch_window: Duration::from_millis(5),
                    ..WriterConfig::default()
                },
                blobs: BlobConfig::default(),
                budget: BudgetConfig {
                    max_store: 64 * 1024 * 1024,
                    min_free: 16 * 1024 * 1024,
                    check_interval: Duration::from_secs(600),
                    ..BudgetConfig::default()
                },
                probes: Arc::new(SystemProbes),
                clock: Arc::new(|| OffsetDateTime::UNIX_EPOCH + time::Duration::days(20_000)),
                gate: GcGate::new(),
            },
            &acquired.lock,
        )
        .expect("supervisor");
        Self {
            _tmp: tmp,
            dir,
            _acquired: acquired,
            supervisor: Some(supervisor),
        }
    }

    fn handle(&self) -> CaptureHandle {
        self.supervisor.as_ref().expect("running").handle()
    }

    /// Stops the writer (every record committed) and reads every flow whole.
    pub fn flows(mut self) -> Vec<Flow> {
        if let Some(supervisor) = self.supervisor.take() {
            supervisor.shutdown().expect("writer");
        }
        let ids: Vec<i64> = {
            let conn = open_read(&self.dir).expect("reader");
            let mut stmt = conn
                .prepare("SELECT id FROM flows ORDER BY id")
                .expect("prepare");
            stmt.query_map((), |r| r.get(0))
                .expect("query")
                .collect::<Result<_, _>>()
                .expect("rows")
        };
        let reader = FlowReader::open(&self.dir).expect("flow reader");
        ids.into_iter()
            .map(|id| {
                let id = FlowId(u64::try_from(id).expect("id"));
                reader.get(id).expect("get").expect("flow")
            })
            .collect()
    }
}

pub fn has_tag(flow: &Flow, tag: &str) -> bool {
    flow.annotations.tags.contains(tag)
}

// ----- the proxy --------------------------------------------------------------------

/// Runs the proxy with the classify stage over `challenges` and the Lua
/// stage of `host`, the origin `origin` at the app's address, and `client`.
/// What answers at the app's address.
pub enum Origin {
    /// A scripted peer.
    Peer(Peer),
    /// The testbed's own `/app/` endpoints, served on the virtual network (bn-3qy7).
    Testbed,
}

fn proxy<T, F, Fut>(
    seed: u64,
    challenges: &Challenges,
    host: &ScriptHost,
    limits: BodyLimits,
    origin: Peer,
    client: F,
) -> (T, Vec<Flow>)
where
    T: Send + 'static,
    F: FnOnce(Cx, VirtualNet) -> Fut + Send + 'static,
    Fut: Future<Output = T> + Send + 'static,
{
    proxy_on(seed, challenges, host, limits, Origin::Peer(origin), client)
}

/// Serve the testbed's endpoints at the app's address on the virtual network.
fn spawn_testbed(cx: &Cx, net: &VirtualNet) -> asupersync::runtime::TaskHandle<()> {
    let listener = net.listen(sock(APP_IP, 80));
    cx.spawn(move |scx| async move {
        name_task(&scx, "testbed");
        teapot_testbed::server::serve(scx, listener, None, teapot_testbed::server::Recorder::new())
            .await;
    })
    .expect("spawn testbed")
}

fn proxy_on<T, F, Fut>(
    seed: u64,
    challenges: &Challenges,
    host: &ScriptHost,
    limits: BodyLimits,
    origin: Origin,
    client: F,
) -> (T, Vec<Flow>)
where
    T: Send + 'static,
    F: FnOnce(Cx, VirtualNet) -> Fut + Send + 'static,
    Fut: Future<Output = T> + Send + 'static,
{
    let store = Store::start();
    let out = proxy_in(&store, seed, challenges, Some(host), limits, origin, client);
    (out, store.flows())
}

/// [`proxy`] over a store the caller owns (several runs record into one
/// store), and with the Lua stage only when `host` is given (bn-1jao: its
/// tests load scripts into a host of their own and need only the classify
/// stage).
pub fn proxy_in<T, F, Fut>(
    store: &Store,
    seed: u64,
    challenges: &Challenges,
    host: Option<&ScriptHost>,
    limits: BodyLimits,
    origin: Origin,
    client: F,
) -> T
where
    T: Send + 'static,
    F: FnOnce(Cx, VirtualNet) -> Fut + Send + 'static,
    Fut: Future<Output = T> + Send + 'static,
{
    let capture = Some(store.handle());
    let clock = LabClock::default().shared();
    let gate = Arc::new(Gate::unbound(GateSettings::default(), clock.clone()));
    gate.scope().replace(scope(&[APP]));
    let mut slots = vec![(
        StageSlot::Classify,
        Arc::new(ChallengeStage::new(challenges.clone())) as Arc<dyn Stage>,
    )];
    if let Some(host) = host {
        slots.push((
            StageSlot::Lua,
            Arc::new(host.blocking_stage(gate.scope().clone())) as Arc<dyn Stage>,
        ));
    }
    let stages = Stages::new(slots);
    let net = VirtualNet::new();
    let testbed = match origin {
        Origin::Peer(peer) => {
            net.peer(sock(APP_IP, 80), peer);
            false
        }
        Origin::Testbed => true,
    };
    let resolver = resolver();
    let lab =
        Lab::new("challenge")
            .workers(2)
            .max_steps(MAX_STEPS)
            .run(seed, move |cx| async move {
                let peers = net.start(&cx).expect("peers");
                let origin_task = testbed.then(|| spawn_testbed(&cx, &net));
                let main = net.listen(PROXY.parse().expect("addr"));
                let mut ctx = ConnContext {
                    capture,
                    ..ConnContext::new(
                        clock,
                        Arc::new(resolver),
                        Arc::new(net.clone()),
                        ConnSettings {
                            upstream_timeout: Duration::from_secs(9),
                            ..ConnSettings::new(Duration::from_secs(5), Duration::from_secs(120))
                        },
                    )
                }
                .with_relay(RelayParts::new(
                    Arc::clone(&gate),
                    vec![PROXY.parse().expect("addr")],
                ));
                ctx.streaming.stages = stages;
                ctx.streaming.limits = limits;
                let ctx = Arc::new(ctx);
                let shutdown = Arc::new(ShutdownController::new());
                let mut rx = shutdown.subscribe();
                let serve_ctx = Arc::clone(&ctx);
                let mut serve = cx
                    .spawn(move |scx| async move {
                        name_task(&scx, "serve");
                        listener::serve(
                            &scx,
                            main,
                            Arc::new(Dispatcher),
                            serve_ctx,
                            ServeConfig {
                                max_connections: 16,
                                shutdown_grace: Duration::from_secs(1),
                                regions: RegionMode::Shared,
                            },
                            Arc::new(ListenerStats::default()),
                            async move { rx.wait().await },
                        )
                        .await
                    })
                    .expect("spawn serve");
                let out = client(cx.clone(), net.clone()).await;
                sleep(cx.now(), Duration::from_millis(50)).await;
                shutdown.shutdown();
                let report = serve.join(&cx).await.expect("serve task").expect("serve");
                assert!(report.quiescent, "{report:?}");
                drop(ctx);
                peers.stop(&cx).await;
                if let Some(mut task) = origin_task {
                    task.abort();
                    let _ = task.join(&cx).await;
                }
                out
            });
    lab.output
}

/// Sends one `GET` for the app through the proxy and reads the answer to
/// its end (the request asks to close).
pub async fn fetch(net: &VirtualNet) -> Vec<u8> {
    fetch_path(net, "/shop").await
}

/// As [`fetch`], for `path`.
async fn fetch_path(net: &VirtualNet, path: &str) -> Vec<u8> {
    let mut c = net.client(PROXY.parse().expect("addr")).expect("client");
    let request =
        format!("GET http://{APP}{path} HTTP/1.1\r\nHost: {APP}\r\nConnection: close\r\n\r\n");
    c.write_all(request.as_bytes()).await.expect("write");
    let mut got = Vec::new();
    let mut buf = vec![0_u8; 4096];
    loop {
        match read_some(&mut c, &mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(n) => got.extend_from_slice(&buf[..n]),
        }
    }
    got
}

/// The body of a chunked HTTP/1.1 response, framing removed.
fn dechunk(response: &[u8]) -> Vec<u8> {
    let start = response
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("head")
        + 4;
    let mut rest = &response[start..];
    let mut body = Vec::new();
    loop {
        let line = rest.windows(2).position(|w| w == b"\r\n").expect("size");
        let size = usize::from_str_radix(std::str::from_utf8(&rest[..line]).expect("hex"), 16)
            .expect("size");
        rest = &rest[line + 2..];
        if size == 0 {
            return body;
        }
        body.extend_from_slice(&rest[..size]);
        rest = &rest[size + 2..];
    }
}

/// Tags the flow when a hook sees `challenge` among its tags.
const WATCHER: &str = r"local t = require('teapot')
local function seen(flow)
  for _, tag in ipairs(flow.tags) do
    if tag == 'challenge' then return true end
  end
  return false
end
t.on('response_headers', function(flow)
  if seen(flow) then flow:tag('lua-headers-saw-challenge') end
end)
t.on('response', function(flow)
  if seen(flow) then flow:tag('lua-saw-challenge') end
end)
";

#[test]
fn the_challenge_through_the_proxy_is_tagged_and_a_lua_response_hook_sees_the_tag() {
    let host = ScriptHost::load(&[("watcher", WATCHER)]);
    let challenges = Challenges::bundled(ChallengeConfig::default());
    // The origin is the testbed's own challenge page (bn-3qy7): a `403` with
    // `cf-mitigated: challenge` and a "Just a moment..." body.
    let (got, flows) = proxy_on(
        1,
        &challenges,
        &host,
        BodyLimits::default(),
        Origin::Testbed,
        |_cx, net| async move { fetch_path(&net, "/app/challenge?client=lab-proxy").await },
    );
    let text = String::from_utf8_lossy(&got).into_owned();
    assert!(text.starts_with("HTTP/1.1 403"), "{text}");
    // `cf-mitigated: challenge` decides on the head, so nothing is held (the
    // streamed `DataDome` test below covers the hold).
    assert_eq!(challenges.held(), 0);
    assert_eq!(flows.len(), 1, "{flows:?}");
    let flow = &flows[0];
    for tag in [
        "challenge",
        "challenge:cloudflare",
        "lua-headers-saw-challenge",
        "lua-saw-challenge",
    ] {
        assert!(has_tag(flow, tag), "{tag}: {:?}", flow.annotations.tags);
    }
    // The page reached the client whole and unchanged.
    assert!(text.contains("cf-mitigated: challenge"), "{text}");
    assert!(text.contains("<title>Just a moment...</title>"), "{text}");
    assert!(text.trim_end().ends_with("</html>"), "{text}");
}

#[test]
fn a_streamed_challenge_is_tagged_before_the_headers_hooks_and_relayed_byte_for_byte() {
    // A 1-byte buffer limit: the body is streamed, the `response` hook is
    // skipped, and the headers hook still sees the tag because the prefix
    // was classified before it ran.
    let host = ScriptHost::load(&[("watcher", WATCHER)]);
    let challenges = Challenges::bundled(ChallengeConfig::default());
    let limits = BodyLimits {
        buffer_limit: 1,
        capture_cap: DEFAULT_CAPTURE_CAP,
    };
    let (got, flows) = proxy(
        2,
        &challenges,
        &host,
        limits,
        challenge_origin(),
        |_cx, net| async move { fetch(&net).await },
    );
    assert_eq!(
        dechunk(&got),
        DATADOME,
        "the body relayed in order, unchanged"
    );
    let flow = &flows[0];
    assert!(has_tag(flow, "challenge"), "{:?}", flow.annotations.tags);
    assert!(has_tag(flow, "lua-headers-saw-challenge"));
    assert!(
        !has_tag(flow, "lua-saw-challenge"),
        "the body hook was skipped"
    );
    // The stored body (as received) classifies the same way offline.
    let stored = flow
        .response
        .as_ref()
        .and_then(|r| r.body.as_ref())
        .expect("body");
    assert_eq!(stored.captured_len, DATADOME.len() as u64);
    let headers = &flow.response.as_ref().expect("response").headers;
    assert_eq!(&*decode_prefix(headers, DATADOME), DATADOME);
}

#[test]
fn an_ordinary_answer_through_the_proxy_is_not_held() {
    let host = ScriptHost::load(&[("watcher", WATCHER)]);
    let challenges = Challenges::bundled(ChallengeConfig::default());
    let origin = Peer::script([
        PeerStep::read_until(b"\r\n\r\n"),
        PeerStep::write("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello"),
        PeerStep::ReadToEnd,
    ]);
    let (got, flows) = proxy(
        3,
        &challenges,
        &host,
        BodyLimits::default(),
        origin,
        |_cx, net| async move { fetch(&net).await },
    );
    assert!(got.ends_with(b"hello"));
    assert_eq!(challenges.held(), 0, "a 200 is never held");
    assert!(!has_tag(&flows[0], "challenge"));
}

// ----- a job's count per host ---------------------------------------------------------

const TIME: RequestTime = RequestTime {
    connect: Duration::from_secs(5),
    head: Duration::from_secs(10),
    body_idle: Duration::from_secs(10),
};

fn get(host: &str) -> Replay {
    let raw = format!("GET /item HTTP/1.1\r\nHost: {host}\r\n\r\n");
    Replay::replay(
        Message::Raw(raw.into_bytes()),
        Destination {
            scheme: Scheme::Http,
            host: host.to_owned(),
            port: 80,
        },
        None,
    )
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "the replay client is built in start-up order, as replay.rs does"
)]
fn a_job_stops_a_host_after_three_challenges_and_keeps_the_others() {
    let net = VirtualNet::new();
    // The app is behind Cloudflare: every answer is a challenge, decided on
    // the head (`cf-mitigated: challenge`).
    net.peer(
        sock(APP_IP, 80),
        Peer::http(teapot_lab::peer::HttpPeer::new().respond(
            "HTTP/1.1 403 Forbidden\r\ncf-mitigated: challenge\r\nContent-Length: 9\r\n\r\nchallenge",
        )),
    );
    net.peer(
        sock(OPEN_IP, 80),
        Peer::http(
            teapot_lab::peer::HttpPeer::new()
                .respond("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"),
        ),
    );
    let store = Store::start();
    let capture = store.handle();
    let clock = LabClock::default().shared();
    let gate = load::open(
        None,
        GateSettings {
            relay: RelayPolicy::Allow,
            required: false,
        },
        clock.clone(),
    );
    gate.scope().replace(scope(&[APP, OPEN]));
    let resolver = resolver();
    let lab_net = net.clone();
    let lab = Lab::new("challenge-job")
        .workers(2)
        .max_steps(MAX_STEPS)
        .run(4, move |cx| async move {
            let net = lab_net;
            let peers = net.start(&cx).expect("peers");
            let stop = StopController::new(gate.clone(), clock.clone());
            let window = Window::new(gate.clone(), stop.clone(), clock.clone(), TIME);
            let allocator = teapot_engine::allocator::Allocator::start(&gate, &stop, &clock);
            let connector = RelayParts {
                shared: Some(OwnListeners::new(vec![PROXY.parse().expect("addr")])),
                ..RelayParts::new(Arc::new(gate.clone()), Vec::new())
            }
            .connector(
                &clock,
                &Arc::new(resolver),
                &Arc::new(net.clone()),
                &ConnSettings {
                    upstream_timeout: TIME.connect,
                    ..ConnSettings::new(Duration::from_secs(5), Duration::from_secs(60))
                },
            );
            let challenges = Challenges::bundled(ChallengeConfig::default());
            let client = ReplayClient::new(ReplayParts {
                connector: Arc::new(connector),
                gate: gate.clone(),
                window,
                allocator,
                capture: Some(capture),
                bus: EventBus::new(BusConfig::default(), Counters::shared()),
                clock: clock.clone(),
                settings: ReplaySettings::new(TIME),
            })
            .with_challenges(challenges.clone());
            // The job: ten requests, alternating hosts, a host skipped once
            // stopped (bn-1woy's `admit()` will make that call).
            let mut blocks = HostBlocks::new(challenges.config().host_limit);
            let mut sent = Vec::new();
            let mut skipped = 0;
            let mut stops = Vec::new();
            for i in 0..10 {
                let host = if i % 2 == 0 { APP } else { OPEN };
                if blocks.is_stopped(host) {
                    skipped += 1;
                    continue;
                }
                let replayed = client.send(&cx, &get(host)).await.expect("sent");
                let hop = replayed.last().expect("hop").clone();
                if let HostVerdict::Stopped(stop) = blocks.record(host, hop.blocked.as_ref()) {
                    stops.push(stop);
                }
                sent.push((host, hop.blocked, hop.tags));
            }
            peers.stop(&cx).await;
            (sent, skipped, stops)
        });
    let (sent, skipped, stops) = lab.output;
    let flows = store.flows();
    let app: Vec<_> = sent.iter().filter(|(h, ..)| *h == APP).collect();
    let open: Vec<_> = sent.iter().filter(|(h, ..)| *h == OPEN).collect();
    assert_eq!(app.len(), 3, "three challenges, then the host is stopped");
    assert_eq!(skipped, 2);
    assert_eq!(open.len(), 5, "the other host is still served");
    for (_, blocked, tags) in &app {
        assert_eq!(
            blocked.as_ref().map(Blocked::reason),
            Some("challenge"),
            "{blocked:?}"
        );
        assert!(
            tags.contains(&"challenge:cloudflare".to_owned()),
            "{tags:?}"
        );
    }
    assert!(open.iter().all(|(_, blocked, _)| blocked.is_none()));
    assert_eq!(stops.len(), 1);
    assert_eq!(stops[0].host, APP);
    assert!(
        stops[0]
            .describe()
            .contains("after 3 blocked responses in a row; the last was a cloudflare challenge"),
        "{}",
        stops[0].describe()
    );
    // Only what was sent reached the peers, and the stored flows carry the tag.
    assert_eq!(net.handle(sock(APP_IP, 80)).requests().len(), 3);
    assert_eq!(net.handle(sock(OPEN_IP, 80)).requests().len(), 5);
    let challenged = flows.iter().filter(|f| has_tag(f, "challenge")).count();
    assert_eq!(challenged, 3, "{flows:?}");
}
