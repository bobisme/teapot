//! Lab tests of the scope gate for originated traffic (bn-1xl): zero bytes
//! and no connection attempt at any peer for every refusal, through the
//! production HTTP/1 loop on the virtual network (bn-2sl).
//!
//! Originated traffic comes from a job's listener (plan 6.3: whatever arrives
//! there is originated) and from relayed requests a stage changed. The stages
//! here stand in for the intercept editor (bn-1he) and the rules (bn-g4f):
//! they edit through the same `RequestEdit` handle, in the same slots, so the
//! pipeline records the edit and turns the request originated exactly as it
//! will for those stages.
//!
//! The replay client (bn-2gv) is not built yet; the redirect case drives the
//! hop it will send (a new originated request to the `Location`) through the
//! job listener, which reaches the gate by the same call.

use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use asupersync::Cx;
use asupersync::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use asupersync::signal::ShutdownController;
use asupersync::time::sleep;
use teapot_core::flow::{ConnectionFacts, Destination, Origin, Scheme};
use teapot_core::scope::{Scope, ScopeEntry};
use teapot_engine::dispatch::{
    ConnContext, ConnSettings, Connection, Dispatcher, Ended, Handler, MinterSlot,
};
use teapot_engine::gate::load::{self, PassLocation, PassSource};
use teapot_engine::gate::scope::ScopeSnapshot;
use teapot_engine::gate::status::GateStatus;
use teapot_engine::gate::{Gate, GateSettings, RelayPolicy};
use teapot_engine::listener::{self, ListenerStats, RegionMode, ServeConfig};
use teapot_engine::pipeline::provenance::{
    EDITED_CONTENT_TAG, EDITED_DESTINATION_TAG, ListenerRole,
};
use teapot_engine::pipeline::stage::{RequestEdit, Stage, StageOutcome, StageSlot, Stages};
use teapot_engine::relay::http1::{ConnInfo as LoopConn, RelayParts, serve_http1};
use teapot_engine::relay::timeouts::RelayTimeouts;
use teapot_engine::stream::ConnStream;
use teapot_engine::upstream::dial::Dial;
use teapot_engine::upstream::resolve::Resolve;
use teapot_lab::clock::LabClock;
use teapot_lab::driver::{Lab, name_task};
use teapot_lab::peer::{HttpPeer, Peer};
use teapot_lab::resolver::{ScriptedResolver, Step};
use teapot_lab::vnet::{NetStream, VirtualNet};
use teapot_store::backup::GcGate;
use teapot_store::blob::BlobConfig;
use teapot_store::budget::{CaptureHandle, CaptureSupervisor, SupervisorParts, SystemProbes};
use teapot_store::config::budget::BudgetConfig;
use teapot_store::open::open_read;
use teapot_store::project::{Acquired, ProjectDir};
use teapot_store::writer::WriterConfig;
use time::OffsetDateTime;

const PROXY: &str = "127.0.0.1:8080";
const JOB: &str = "127.0.0.1:8090";

const APP: &str = "app.example.test";
const REDIR: &str = "redir.example.test";
const THIRD: &str = "third.example.net";
const APP_IP: &str = "192.0.2.10";
const REDIR_IP: &str = "192.0.2.30";
const THIRD_IP: &str = "198.51.100.9";

const MAX_STEPS: u64 = 1_000_000;

const OK: &[u8] = b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok";
const REDIRECT: &[u8] =
    b"HTTP/1.1 302 Found\r\nlocation: http://third.example.net/next\r\ncontent-length: 0\r\n\r\n";

fn sock(ip: &str, port: u16) -> SocketAddr {
    SocketAddr::new(ip.parse::<IpAddr>().expect("ip"), port)
}

fn addr(s: &str) -> SocketAddr {
    s.parse().expect("addr")
}

fn scope(entries: &[&str]) -> Scope {
    let mut s = Scope::default();
    for text in entries {
        let entry = match text.split_once(" path ") {
            Some((host, path)) => ScopeEntry::parse(host).and_then(|e| e.with_path(path)),
            None => ScopeEntry::parse(text),
        }
        .unwrap_or_else(|e| panic!("{text}: {e}"));
        assert_eq!(s.add(entry), Ok(true));
    }
    s
}

// ---- the world ------------------------------------------------------------------

/// A peer on every address a case could reach, so a wrong dial shows.
fn world() -> (VirtualNet, ScriptedResolver) {
    let net = VirtualNet::new();
    net.peer(sock(APP_IP, 80), Peer::http(HttpPeer::new().respond(OK)));
    net.peer(
        sock(REDIR_IP, 80),
        Peer::http(HttpPeer::new().respond(REDIRECT)),
    );
    net.peer(sock(THIRD_IP, 80), Peer::http(HttpPeer::new().respond(OK)));
    let resolver = ScriptedResolver::new()
        .script(APP, [Step::answer([APP_IP.parse().expect("ip")])])
        .script(REDIR, [Step::answer([REDIR_IP.parse().expect("ip")])])
        .script(THIRD, [Step::answer([THIRD_IP.parse().expect("ip")])]);
    (net, resolver)
}

/// A pass listing the app and the redirector, with no names (so scope is
/// the name rule there), and not the third party.
fn pass_text() -> String {
    format!(
        r#"format = 1
id = "scope-gate-lab"
name = "scope gate lab"

[approval]
owner = "Owner"
reference = "lab"
operator = "tester"
valid_from = "2029-12-31T00:00:00Z"
valid_until = "2030-01-01T01:00:00Z"
revoked = false

[[destination]]
label = "app"
address = "{APP_IP}"
protocol = "tcp"
ports = 80

[[destination]]
label = "redirector"
address = "{REDIR_IP}"
protocol = "tcp"
ports = 80
"#
    )
}

// ---- the store --------------------------------------------------------------------

/// A project in a temporary directory with a running capture supervisor.
struct Store {
    _tmp: tempfile::TempDir,
    dir: ProjectDir,
    _acquired: Acquired,
    supervisor: Option<CaptureSupervisor>,
}

impl Store {
    fn start() -> Self {
        let tmp = tempfile::tempdir().expect("tempdir");
        let dir = ProjectDir::new(tmp.path());
        let acquired = dir.acquire("scope-gate-test").expect("acquire");
        let supervisor = CaptureSupervisor::start(
            SupervisorParts {
                dir: dir.clone(),
                writer: WriterConfig {
                    batch_window: Duration::from_millis(5),
                    ..WriterConfig::default()
                },
                blobs: BlobConfig::default(),
                // /tmp is small: the lowest free-space floor, a small ceiling.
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

    /// Stops the writer (every record committed) and reads every flow.
    fn flows(mut self) -> Vec<FlowRow> {
        if let Some(supervisor) = self.supervisor.take() {
            supervisor.shutdown().expect("writer");
        }
        let conn = open_read(&self.dir).expect("reader");
        let mut stmt = conn
            .prepare("SELECT id, state, provenance, host, status, error FROM flows ORDER BY id")
            .expect("prepare");
        let rows: Vec<(i64, FlowRow)> = stmt
            .query_map((), |r| {
                Ok((
                    r.get(0)?,
                    FlowRow {
                        state: r.get(1)?,
                        provenance: r.get(2)?,
                        host: r.get(3)?,
                        status: r.get(4)?,
                        error: r.get(5)?,
                        tags: Vec::new(),
                    },
                ))
            })
            .expect("query")
            .collect::<Result<_, _>>()
            .expect("rows");
        let mut tags = conn
            .prepare("SELECT tag FROM flow_tags WHERE flow_id = ?1 ORDER BY tag")
            .expect("prepare");
        rows.into_iter()
            .map(|(id, mut row)| {
                row.tags = tags
                    .query_map([id], |r| r.get(0))
                    .expect("query")
                    .collect::<Result<_, _>>()
                    .expect("rows");
                row
            })
            .collect()
    }
}

/// One flow as the store has it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct FlowRow {
    state: String,
    provenance: String,
    host: Option<String>,
    status: Option<i64>,
    error: Option<String>,
    tags: Vec<String>,
}

impl FlowRow {
    fn refused_with(&self, code: &str) -> bool {
        self.state == "error"
            && self
                .error
                .as_deref()
                .is_some_and(|e| e.contains(&format!("refused ({code})")))
    }

    fn has_tag(&self, tag: &str) -> bool {
        self.tags.iter().any(|t| t == tag)
    }
}

// ---- stages standing in for the intercept editor and rules ----------------------

/// What a test stage does to every request.
#[derive(Debug, Clone)]
enum Edit {
    /// Nothing: an intercept resumed unchanged.
    Nothing,
    /// Sets `Host` (and, with a destination, sends it there): an intercept
    /// edit of the host.
    Host(&'static str, Option<Destination>),
    /// Sends it to another destination, `Host` unchanged: `map-remote`.
    MapRemote(Destination),
    /// Adds a header: a content edit, destination unchanged.
    AddHeader,
}

struct TestStage(Edit);

impl Stage for TestStage {
    fn name(&self) -> &'static str {
        "scope-gate-test"
    }

    fn request_headers(&self, edit: &mut RequestEdit<'_>) -> StageOutcome {
        match &self.0 {
            Edit::Nothing => {}
            Edit::Host(host, destination) => {
                edit.headers_mut().set(b"Host", host.as_bytes());
                if let Some(d) = destination {
                    edit.set_destination(d.clone());
                }
            }
            Edit::MapRemote(d) => edit.set_destination(d.clone()),
            Edit::AddHeader => edit.headers_mut().push("X-Edited", "1"),
        }
        StageOutcome::Continue
    }
}

fn http(host: &str) -> Destination {
    Destination {
        scheme: Scheme::Http,
        host: host.to_owned(),
        port: 80,
    }
}

// ---- the engine ---------------------------------------------------------------------

struct Setup {
    pass: bool,
    relay: RelayPolicy,
    scope: Scope,
    stage: Option<(StageSlot, Edit)>,
}

impl Setup {
    const fn unbound(scope: Scope) -> Self {
        Self {
            pass: false,
            relay: RelayPolicy::Allow,
            scope,
            stage: None,
        }
    }

    const fn bound(scope: Scope, relay: RelayPolicy) -> Self {
        Self {
            pass: true,
            relay,
            scope,
            stage: None,
        }
    }

    fn stage(mut self, slot: StageSlot, edit: Edit) -> Self {
        self.stage = Some((slot, edit));
        self
    }
}

/// What a scenario can reach while it runs.
#[derive(Clone)]
struct Ctl {
    net: VirtualNet,
    scope: ScopeSnapshot,
}

impl Ctl {
    fn client(&self) -> NetStream {
        self.net.client(addr(PROXY)).expect("client")
    }

    fn job_client(&self) -> NetStream {
        self.net.client(addr(JOB)).expect("job client")
    }
}

struct Ran<T> {
    out: T,
    gate: GateStatus,
    flows: Vec<FlowRow>,
}

/// Serves a job's listener: every connection is originated traffic of a
/// crawl, through the production HTTP/1 loop.
struct JobHandler;

impl Handler for JobHandler {
    fn handle<'a, S, R, D>(
        &'a self,
        cx: &'a Cx,
        conn: Connection<S>,
        ctx: &'a ConnContext<R, D>,
    ) -> impl Future<Output = Ended> + Send + 'a
    where
        S: ConnStream,
        R: Resolve + 'static,
        D: Dial,
    {
        let Connection { stream, facts } = conn;
        let info = LoopConn {
            facts,
            role: ListenerRole::Job(Origin::Crawl),
            first: Vec::new(),
            inside_tunnel: false,
        };
        serve_http1(cx, ctx, stream, info)
    }
}

fn gate_for(setup: &Setup, dir: &Path) -> Gate {
    let settings = GateSettings {
        relay: setup.relay,
        required: false,
    };
    let clock = LabClock::default().shared();
    let location = setup.pass.then(|| {
        let path = dir.join("engagement.pass.toml");
        std::fs::write(&path, pass_text()).expect("write pass");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).expect("chmod");
        PassLocation {
            path,
            source: PassSource::Flag,
        }
    });
    let gate = load::open(location.as_ref(), settings, clock);
    // As the engine does at start (engine.rs, bn-1xl slot).
    gate.scope().replace(setup.scope.clone());
    gate
}

/// Runs the engine on a fresh world with `setup` and the client
/// `scenario`, then shuts down; returns the net to assert on.
#[allow(
    clippy::too_many_lines,
    reason = "builds and tears down one engine in order; splitting it hides the wiring"
)]
fn run<T, F, Fut>(seed: u64, setup: Setup, scenario: F) -> (Ran<T>, VirtualNet)
where
    T: Send + 'static,
    F: FnOnce(Cx, Ctl) -> Fut + Send + 'static,
    Fut: Future<Output = T> + Send + 'static,
{
    let (net, resolver) = world();
    let store = Store::start();
    let capture = Some(store.handle());
    let dir = tempfile::tempdir().expect("tempdir");
    let gate = Arc::new(gate_for(&setup, dir.path()));
    let ctl = Ctl {
        net: net.clone(),
        scope: gate.scope().clone(),
    };
    let stages = setup.stage.map_or_else(Stages::default, |(slot, edit)| {
        Stages::new(vec![(slot, Arc::new(TestStage(edit)) as Arc<dyn Stage>)])
    });
    let lab_net = net.clone();
    let lab =
        Lab::new("scope gate")
            .workers(2)
            .max_steps(MAX_STEPS)
            .run(seed, move |cx| async move {
                let net = lab_net;
                let peers = net.start(&cx).expect("peers");
                let main = net.listen(addr(PROXY));
                let job = net.listen(addr(JOB));
                let clock = LabClock::default().shared();
                let mut ctx = ConnContext {
                    capture,
                    minter: Arc::new(MinterSlot::default()),
                    relay: RelayTimeouts {
                        upstream_response: Duration::from_secs(11),
                        upstream_idle: Duration::from_secs(13),
                        capture_give_up: Duration::from_secs(30),
                    },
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
                    vec![addr(PROXY), addr(JOB)],
                ));
                ctx.streaming.stages = stages;
                let ctx = Arc::new(ctx);
                let shutdown = Arc::new(ShutdownController::new());
                let serve =
                    |name: &'static str, listener: teapot_lab::vnet::NetListener, job: bool| {
                        let ctx = Arc::clone(&ctx);
                        let mut rx = shutdown.subscribe();
                        cx.spawn(move |scx| async move {
                            name_task(&scx, name);
                            let config = ServeConfig {
                                max_connections: 16,
                                shutdown_grace: Duration::from_secs(1),
                                regions: RegionMode::Shared,
                            };
                            let stats = Arc::new(ListenerStats::default());
                            let stop = async move { rx.wait().await };
                            if job {
                                listener::serve(
                                    &scx,
                                    listener,
                                    Arc::new(JobHandler),
                                    ctx,
                                    config,
                                    stats,
                                    stop,
                                )
                                .await
                            } else {
                                listener::serve(
                                    &scx,
                                    listener,
                                    Arc::new(Dispatcher),
                                    ctx,
                                    config,
                                    stats,
                                    stop,
                                )
                                .await
                            }
                        })
                        .expect("spawn serve")
                    };
                let mut main_task = serve("serve", main, false);
                let mut job_task = serve("serve-job", job, true);
                let out = scenario(cx.clone(), ctl).await;
                sleep(cx.now(), Duration::from_millis(50)).await;
                let status = gate.status();
                shutdown.shutdown();
                for task in [&mut main_task, &mut job_task] {
                    let report = task.join(&cx).await.expect("serve task").expect("serve");
                    assert!(report.quiescent, "{report:?}");
                }
                drop(ctx);
                peers.stop(&cx).await;
                (out, status)
            });
    let (out, gate) = lab.output;
    let flows = store.flows();
    drop(dir);
    (Ran { out, gate, flows }, net)
}

// ---- the client -----------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
struct Reply {
    status: u16,
    head: String,
    body: String,
}

impl Reply {
    /// The refusal code: the `code:` line of a local reply.
    fn code(&self) -> Option<String> {
        self.body
            .lines()
            .find_map(|l| l.strip_prefix("code: "))
            .map(str::to_owned)
    }
}

/// Reads one response: the head, then a `Content-Length` body. `None` when
/// the stream ends before a head.
async fn read_reply<S: AsyncRead + Unpin>(stream: &mut S) -> Option<Reply> {
    let mut got = Vec::new();
    let mut buf = [0_u8; 2048];
    let end = loop {
        if let Some(end) = got.windows(4).position(|w| w == b"\r\n\r\n") {
            break end + 4;
        }
        match stream.read(&mut buf).await {
            Ok(0) | Err(_) => return None,
            Ok(n) => got.extend_from_slice(&buf[..n]),
        }
    };
    let head = String::from_utf8_lossy(&got[..end]).into_owned();
    let status = head
        .split(' ')
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let mut body = got[end..].to_vec();
    let length = head
        .lines()
        .find_map(|l| {
            let (n, v) = l.split_once(':')?;
            n.eq_ignore_ascii_case("content-length")
                .then(|| v.trim().parse::<usize>().ok())
                .flatten()
        })
        .unwrap_or(0);
    while body.len() < length {
        match stream.read(&mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(n) => body.extend_from_slice(&buf[..n]),
        }
    }
    Some(Reply {
        status,
        head,
        body: String::from_utf8_lossy(&body).into_owned(),
    })
}

fn get(target: &str, host: &str) -> Vec<u8> {
    format!("GET {target} HTTP/1.1\r\nHost: {host}\r\n\r\n").into_bytes()
}

async fn send(mut c: NetStream, bytes: &[u8]) -> Option<Reply> {
    c.write_all(bytes).await.expect("write");
    read_reply(&mut c).await
}

// ---- assertions -----------------------------------------------------------------------

/// The refusal the client got: 403, the code, and the fix on its own line.
#[track_caller]
fn assert_refused(reply: Option<&Reply>, code: &str, fix: &str) {
    let reply = reply.expect("a reply");
    assert_eq!(reply.status, 403, "{reply:?}");
    assert_eq!(reply.code().as_deref(), Some(code), "{reply:?}");
    assert!(reply.body.contains(fix), "no `{fix}`: {reply:?}");
}

/// No peer reached: no connection attempt logged, zero bytes everywhere.
#[track_caller]
fn assert_no_peer(net: &VirtualNet) {
    net.assert_no_peer_reached();
}

fn dials(net: &VirtualNet) -> Vec<SocketAddr> {
    net.dials().iter().map(|d| d.addr).collect()
}

// ---- originated traffic ---------------------------------------------------------------

#[test]
fn an_originated_request_out_of_scope_reaches_no_peer() {
    for (seed, setup) in [
        (1, Setup::unbound(scope(&[APP]))),
        (2, Setup::bound(scope(&[APP]), RelayPolicy::Allow)),
    ] {
        let bound = setup.pass;
        let (ran, net) = run(seed, setup, |_cx, ctl| async move {
            send(ctl.job_client(), &get("/", THIRD)).await
        });
        assert_refused(
            ran.out.as_ref(),
            "out-of-scope",
            "teapot scope add third.example.net",
        );
        assert_no_peer(&net);
        let flow = &ran.flows[0];
        assert!(flow.refused_with("out-of-scope"), "{flow:?}");
        assert_eq!(flow.provenance, "originated");
        assert_eq!(ran.gate.refusals.get("out-of-scope"), Some(&1), "{bound}");
    }
}

#[test]
fn an_originated_request_in_scope_and_pass_is_sent() {
    for (seed, setup, tags) in [
        (3, Setup::unbound(scope(&[APP])), vec!["unbound".to_owned()]),
        (4, Setup::bound(scope(&[APP]), RelayPolicy::Block), vec![]),
    ] {
        let (ran, net) = run(seed, setup, |_cx, ctl| async move {
            send(ctl.job_client(), &get("/", APP)).await
        });
        assert_eq!(ran.out.expect("reply").status, 200);
        assert_eq!(dials(&net), [sock(APP_IP, 80)]);
        assert_eq!(ran.flows[0].provenance, "originated");
        assert_eq!(ran.flows[0].tags, tags);
    }
}

#[test]
fn with_an_empty_scope_the_refusal_names_the_one_step_fix() {
    let (ran, net) = run(
        5,
        Setup::bound(Scope::default(), RelayPolicy::Block),
        |_cx, ctl| async move { send(ctl.job_client(), &get("/", APP)).await },
    );
    let reply = ran.out.expect("reply");
    assert_refused(
        Some(&reply),
        "out-of-scope",
        "teapot scope add app.example.test",
    );
    assert!(reply.body.contains("the scope is empty"), "{reply:?}");
    assert_no_peer(&net);
    assert!(ran.flows[0].refused_with("out-of-scope"), "{:?}", ran.flows);
}

#[test]
fn in_scope_is_not_enough_without_the_pass() {
    // Scope names the third party; the pass does not list its address.
    let (ran, net) = run(
        6,
        Setup::bound(scope(&[APP, THIRD]), RelayPolicy::Allow),
        |_cx, ctl| async move { send(ctl.job_client(), &get("/", THIRD)).await },
    );
    let reply = ran.out.expect("reply");
    assert_eq!(reply.status, 403);
    assert_eq!(reply.code().as_deref(), Some("address-not-listed"));
    assert_no_peer(&net);
}

#[test]
fn a_noncanonical_spelling_is_refused_on_a_destination_with_no_names() {
    let (ran, net) = run(
        7,
        Setup::bound(scope(&[APP]), RelayPolicy::Block),
        |_cx, ctl| async move { send(ctl.job_client(), &get("/", "app.example.test.")).await },
    );
    assert_refused(ran.out.as_ref(), "name-not-canonical", "`app.example.test`");
    assert_no_peer(&net);
}

#[test]
fn a_pooled_connection_is_checked_per_request() {
    // Scope binds the path: the second request on the same client and
    // upstream connection is refused, and the peer saw only the first.
    let (ran, net) = run(
        8,
        Setup::bound(scope(&["app.example.test path /api/*"]), RelayPolicy::Block),
        |_cx, ctl| async move {
            let mut c = ctl.job_client();
            c.write_all(&get("/api/a", APP)).await.expect("write");
            let first = read_reply(&mut c).await;
            c.write_all(&get("/admin", APP)).await.expect("write");
            let second = read_reply(&mut c).await;
            (first, second)
        },
    );
    let (first, second) = ran.out;
    assert_eq!(first.expect("first").status, 200);
    // A refusal for scheme, port or path names the narrow origin entry, not
    // the bare host (bn-3hf, lead decision).
    assert_refused(
        second.as_ref(),
        "out-of-scope",
        "teapot scope add http://app.example.test",
    );
    let seen: Vec<String> = net
        .handle(sock(APP_IP, 80))
        .requests()
        .iter()
        .map(|r| r.target.clone())
        .collect();
    assert_eq!(seen, ["/api/a"]);
}

#[test]
fn a_scope_change_applies_from_the_next_request() {
    let (ran, net) = run(9, Setup::unbound(Scope::default()), |_cx, ctl| async move {
        let before = send(ctl.job_client(), &get("/", APP)).await;
        ctl.scope.replace(scope(&[APP]));
        let after = send(ctl.job_client(), &get("/", APP)).await;
        ctl.scope.replace(Scope::default());
        let cleared = send(ctl.job_client(), &get("/", APP)).await;
        (before, after, cleared)
    });
    let (before, after, cleared) = ran.out;
    assert_refused(
        before.as_ref(),
        "out-of-scope",
        "teapot scope add app.example.test",
    );
    assert_eq!(after.expect("after").status, 200);
    assert_refused(
        cleared.as_ref(),
        "out-of-scope",
        "teapot scope add app.example.test",
    );
    assert_eq!(dials(&net), [sock(APP_IP, 80)]);
}

#[test]
fn a_redirect_off_scope_is_refused_and_the_redirect_kept() {
    let (ran, net) = run(
        10,
        Setup::bound(scope(&[REDIR]), RelayPolicy::Block),
        |_cx, ctl| async move {
            let redirect = send(ctl.job_client(), &get("/", REDIR)).await;
            // The hop the replay client sends for `--follow` (bn-2gv).
            let hop = send(ctl.job_client(), &get("/next", THIRD)).await;
            (redirect, hop)
        },
    );
    let (redirect, hop) = ran.out;
    let redirect = redirect.expect("redirect");
    assert_eq!(redirect.status, 302);
    assert!(
        redirect.head.contains("third.example.net/next"),
        "{redirect:?}"
    );
    assert_refused(
        hop.as_ref(),
        "out-of-scope",
        "teapot scope add third.example.net",
    );
    net.assert_untouched(sock(THIRD_IP, 80));
    assert_eq!(dials(&net), [sock(REDIR_IP, 80)]);
    assert_eq!(ran.flows.len(), 2, "{:?}", ran.flows);
    assert_eq!(ran.flows[0].state, "complete", "{:?}", ran.flows);
    assert_eq!(ran.flows[0].status, Some(302));
    assert!(ran.flows[1].refused_with("out-of-scope"), "{:?}", ran.flows);
}

// ---- edited relayed traffic -----------------------------------------------------------

#[test]
fn an_intercept_edit_to_an_out_of_scope_host_reaches_no_peer() {
    for (seed, edit) in [
        (11, Edit::Host(THIRD, Some(http(THIRD)))),
        // The Host alone, the destination left: still a name on the wire.
        (12, Edit::Host(THIRD, None)),
    ] {
        let (ran, net) = run(
            seed,
            Setup::unbound(scope(&[APP])).stage(StageSlot::Intercept, edit),
            |_cx, ctl| async move { send(ctl.client(), &get("/", APP)).await },
        );
        assert_refused(
            ran.out.as_ref(),
            "out-of-scope",
            "teapot scope add third.example.net",
        );
        assert_no_peer(&net);
        let flow = &ran.flows[0];
        assert!(flow.refused_with("out-of-scope"), "{flow:?}");
        assert_eq!(
            flow.provenance, "originated",
            "an edited request is teapot's"
        );
    }
}

#[test]
fn a_map_remote_rule_out_of_scope_reaches_no_peer() {
    for (seed, setup) in [
        (13, Setup::unbound(scope(&[APP]))),
        (14, Setup::bound(scope(&[APP]), RelayPolicy::Allow)),
    ] {
        let (ran, net) = run(
            seed,
            setup.stage(StageSlot::Rules, Edit::MapRemote(http(THIRD))),
            |_cx, ctl| async move { send(ctl.client(), &get("/", APP)).await },
        );
        assert_refused(
            ran.out.as_ref(),
            "out-of-scope",
            "teapot scope add third.example.net",
        );
        assert_no_peer(&net);
        assert!(
            ran.flows[0].has_tag(EDITED_DESTINATION_TAG),
            "{:?}",
            ran.flows
        );
    }
}

#[test]
fn an_unedited_resumed_intercept_is_relayed_and_follows_pass_relay() {
    // Out of scope, but relayed: scope does not bind it.
    let (ran, net) = run(
        15,
        Setup::unbound(scope(&[APP])).stage(StageSlot::Intercept, Edit::Nothing),
        |_cx, ctl| async move { send(ctl.client(), &get("/", THIRD)).await },
    );
    assert_eq!(ran.out.expect("reply").status, 200);
    assert_eq!(dials(&net), [sock(THIRD_IP, 80)]);
    assert_eq!(ran.flows[0].provenance, "relayed");
    assert_eq!(ran.flows[0].tags, ["unbound"]);

    // `pass.relay = "allow"`: sent off-pass.
    let (ran, net) = run(
        16,
        Setup::bound(Scope::default(), RelayPolicy::Allow)
            .stage(StageSlot::Intercept, Edit::Nothing),
        |_cx, ctl| async move { send(ctl.client(), &get("/", THIRD)).await },
    );
    assert_eq!(ran.out.expect("reply").status, 200);
    assert_eq!(dials(&net), [sock(THIRD_IP, 80)]);
    assert_eq!(ran.flows[0].provenance, "relayed");
    assert!(ran.flows[0].has_tag("off-pass"), "{:?}", ran.flows);

    // `pass.relay = "block"`: refused by the pass, not by scope.
    let (ran, net) = run(
        17,
        Setup::bound(scope(&[APP, THIRD]), RelayPolicy::Block)
            .stage(StageSlot::Intercept, Edit::Nothing),
        |_cx, ctl| async move { send(ctl.client(), &get("/", THIRD)).await },
    );
    let reply = ran.out.expect("reply");
    assert_eq!(reply.status, 403);
    assert_eq!(reply.code().as_deref(), Some("address-not-listed"));
    assert_no_peer(&net);
}

#[test]
fn a_content_edit_is_checked_for_scope_and_pass_and_spends_no_unit() {
    // Scope: an edited request to a host out of scope is refused.
    let (ran, net) = run(
        18,
        Setup::bound(Scope::default(), RelayPolicy::Allow).stage(StageSlot::Rules, Edit::AddHeader),
        |_cx, ctl| async move { send(ctl.client(), &get("/", APP)).await },
    );
    assert_refused(
        ran.out.as_ref(),
        "out-of-scope",
        "teapot scope add app.example.test",
    );
    assert_no_peer(&net);

    // Pass: in scope, but the address is unlisted; relayed it would go
    // off-pass under `relay = "allow"`, edited it is originated and refused.
    let (ran, net) = run(
        19,
        Setup::bound(scope(&[THIRD]), RelayPolicy::Allow).stage(StageSlot::Rules, Edit::AddHeader),
        |_cx, ctl| async move { send(ctl.client(), &get("/", THIRD)).await },
    );
    let reply = ran.out.expect("reply");
    assert_eq!(
        reply.code().as_deref(),
        Some("address-not-listed"),
        "{reply:?}"
    );
    assert_no_peer(&net);

    // Both allow: sent, originated, tagged a content edit (no unit: the
    // allocator reads `FlowProvenance::spends_unit`, false for it).
    let (ran, net) = run(
        20,
        Setup::bound(scope(&[APP]), RelayPolicy::Block).stage(StageSlot::Rules, Edit::AddHeader),
        |_cx, ctl| async move { send(ctl.client(), &get("/", APP)).await },
    );
    assert_eq!(ran.out.expect("reply").status, 200);
    assert_eq!(dials(&net), [sock(APP_IP, 80)]);
    let flow = &ran.flows[0];
    assert_eq!(flow.provenance, "originated");
    assert!(flow.has_tag(EDITED_CONTENT_TAG), "{flow:?}");
    assert!(!flow.has_tag(EDITED_DESTINATION_TAG), "{flow:?}");
    assert_eq!(flow.host.as_deref(), Some(APP));
}

// ---- raw sends --------------------------------------------------------------------------

#[test]
fn a_raw_send_is_checked_on_every_host_its_bytes_carry() {
    let dir = tempfile::tempdir().expect("tempdir");
    let gate = gate_for(&Setup::bound(scope(&[APP]), RelayPolicy::Block), dir.path());
    let facts = ConnectionFacts::default();
    let app = http(APP);
    let ok = b"GET / HTTP/1.1\r\nHost: app.example.test\r\n\r\nGET /b HTTP/1.1\r\nHost: APP.example.test\r\n\r\n";
    let permit = gate.permit_raw(ok, &app, &facts).expect("in scope");
    assert_eq!(
        permit
            .names()
            .iter()
            .map(teapot_core::names::canonical::CanonicalName::as_str)
            .collect::<Vec<_>>(),
        [APP]
    );
    // A second request smuggled behind the first, to a third party.
    let smuggled = b"POST / HTTP/1.1\r\nHost: app.example.test\r\nContent-Length: 44\r\n\r\n\
                     GET / HTTP/1.1\r\nHost: third.example.net\r\n\r\n";
    let refusal = gate
        .permit_raw(smuggled, &app, &facts)
        .expect_err("smuggled");
    assert_eq!(refusal.code(), "out-of-scope");
    assert_eq!(
        refusal.fix.as_deref(),
        Some("teapot scope add third.example.net")
    );
    // An absolute-form target is a name too, and so is the named target.
    let absolute = b"GET http://third.example.net/ HTTP/1.1\r\nHost: app.example.test\r\n\r\n";
    assert!(gate.permit_raw(absolute, &app, &facts).is_err());
    assert!(gate.permit_raw(ok, &http(THIRD), &facts).is_err());
    // Both in scope: the permit names both, for the pass to ask about.
    gate.scope().replace(scope(&[APP, THIRD]));
    let permit = gate
        .permit_raw(smuggled, &app, &facts)
        .expect("both in scope");
    assert_eq!(permit.names().len(), 2);
    assert_eq!(gate.status().refusals.get("out-of-scope"), Some(&3));
}
