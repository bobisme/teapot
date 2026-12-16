//! Lab tests of the replay client (bn-2gv): order of checks, unknown outcome,
//! no retry.
//!
//! The client runs as the engine builds it (`replay::ReplayClient` over the
//! gate loaded from a real pass file, the stop path, the window, the
//! allocator spending a real ledger, the connector with the loop guard and a
//! real store), on the lab runtime, the lab clock and the virtual network.
//! Every claim about what reached a server is read at the peer (the virtual
//! network's dial log, byte counts and parsed requests); every claim about
//! what was recorded is read back from the store.

use std::fmt::Write as _;
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use asupersync::Cx;
use asupersync::io::{AsyncReadExt, AsyncWriteExt};
use asupersync::time::sleep;
use hallpass::StateDir;
use teapot_api::registry::{CommandError, Exit};
use teapot_core::codec::raw::exact_request;
use teapot_core::flow::{
    Body, BodyRef, Completeness, Delivery, Destination, Flow, FlowHttpVersion, FlowId, FlowState,
    Headers, HttpVersion, Origin, Provenance, Request, RequestLine, Response, Scheme, Timing,
    WireBytes,
};
use teapot_core::scope::{Scope, ScopeEntry};
use teapot_engine::allocator::{
    Allocator, COUNTER, ChargeLog, Dedicated, DedicatedCharge, SpendOn, Spender, StateDirSpender,
    UnitSource,
};
use teapot_engine::capture::bus::{BusConfig, EventBus};
use teapot_engine::dispatch::ConnSettings;
use teapot_engine::gate::load::{self, PassLocation, PassSource};
use teapot_engine::gate::window::{RequestTime, Window};
use teapot_engine::gate::{Gate, GateSettings, RelayPolicy};
use teapot_engine::lua::ops::check;
use teapot_engine::obs::counters::Counters;
use teapot_engine::oob_blind;
use teapot_engine::relay::http1::RelayParts;
use teapot_engine::relay::loop_guard::OwnListeners;
use teapot_engine::replay::raw::record_of;
use teapot_engine::replay::{
    HOST_NONCANONICAL_TAG, Message, OUTCOME_UNKNOWN_TAG, Outcome, ReplayClient, ReplayParts,
    ReplaySettings, Send as Replay, SendError, WriteClock,
};
use teapot_engine::scan::timing::GRACE;
use teapot_engine::sessions::{SessionRequest, SessionSend, Sessions};
use teapot_engine::stop::{DEADLINE_TAG, StopController, StopReason};
use teapot_lab::clock::{DEFAULT_BASE, LabClock};
use teapot_lab::driver::Lab;
use teapot_lab::fault::{DirPlan, FaultPlan};
use teapot_lab::peer::{HttpPeer, Peer};
use teapot_lab::resolver::{ScriptedResolver, Step};
use teapot_lab::vnet::{ConnSel, End, VirtualNet};
use teapot_store::backup::GcGate;
use teapot_store::blob::BlobConfig;
use teapot_store::budget::{CaptureHandle, CaptureSupervisor, SupervisorParts, SystemProbes};
use teapot_store::config::budget::BudgetConfig;
use teapot_store::oob::{InteractionRow, LabelRow, SendRow};
use teapot_store::open::open_read;
use teapot_store::project::{Acquired, ProjectDir};
use teapot_store::query::{BodyRead, FlowReader};
use teapot_store::record::MessageKind;
use teapot_store::writer::WriterConfig;
use time::OffsetDateTime;

const LISTENER: &str = "127.0.0.1:8080";

const APP: &str = "app.example.test";
const REDIR: &str = "redir.example.test";
const HOP: &str = "hop.example.test";
const FOLLOW: &str = "follow.example.test";
const DROP: &str = "drop.example.test";
const SILENT: &str = "silent.example.test";
const DRIP: &str = "drip.example.test";
const NAMED: &str = "named.example.test";
const THIRD: &str = "third.example.net";
const APP_IP: &str = "192.0.2.10";
const REDIR_IP: &str = "192.0.2.30";
const HOP_IP: &str = "192.0.2.31";
const FOLLOW_IP: &str = "192.0.2.32";
const DROP_IP: &str = "192.0.2.40";
const SILENT_IP: &str = "192.0.2.41";
const DRIP_IP: &str = "192.0.2.42";
const NAMED_IP: &str = "192.0.2.50";
const THIRD_IP: &str = "198.51.100.9";

const UNTIL: &str = "2030-01-01T01:00:00Z";
/// Twenty seconds after the lab clock's base date: less than one request's
/// time ([`TIME`]) before the self-stop.
const UNTIL_SOON: &str = "2030-01-01T00:00:20Z";

const MAX_STEPS: u64 = 2_000_000;

const OK: &[u8] = b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok";
const TO_THIRD: &[u8] =
    b"HTTP/1.1 302 Found\r\nlocation: http://third.example.net/next\r\ncontent-length: 0\r\n\r\n";
const TO_HOP: &[u8] =
    b"HTTP/1.1 307 Temporary Redirect\r\nlocation: http://hop.example.test:80/next?n=1\r\ncontent-length: 0\r\n\r\n";

/// One request's time: 5 s connect, 10 s head, 10 s body idle (25 s).
const TIME: RequestTime = RequestTime {
    connect: Duration::from_secs(5),
    head: Duration::from_secs(10),
    body_idle: Duration::from_secs(10),
};

fn sock(ip: &str, port: u16) -> SocketAddr {
    SocketAddr::new(ip.parse::<IpAddr>().expect("ip"), port)
}

fn scope(entries: &[&str]) -> Scope {
    let mut s = Scope::default();
    for text in entries {
        let entry = ScopeEntry::parse(text).unwrap_or_else(|e| panic!("{text}: {e}"));
        assert_eq!(s.add(entry), Ok(true));
    }
    s
}

fn http(host: &str) -> Destination {
    Destination {
        scheme: Scheme::Http,
        host: host.to_owned(),
        port: 80,
    }
}

// ---- the world --------------------------------------------------------------------

/// Counts the request heads a peer read before it dropped the connection.
#[derive(Clone, Default)]
struct Heads(Arc<AtomicUsize>);

impl Heads {
    fn get(&self) -> usize {
        self.0.load(Ordering::SeqCst)
    }
}

/// A peer that reads one request head, counts it and drops the connection
/// without answering: the server acted, the client never learns.
fn dropping(heads: Heads) -> Peer {
    Peer::handler(move |_cx, conn| {
        let heads = heads.clone();
        async move {
            let mut stream = conn.stream;
            let mut got = Vec::new();
            let mut buf = [0_u8; 512];
            loop {
                match stream.read(&mut buf).await {
                    Ok(0) | Err(_) => return,
                    Ok(n) => got.extend_from_slice(&buf[..n]),
                }
                if got.windows(4).any(|w| w == b"\r\n\r\n") {
                    heads.0.fetch_add(1, Ordering::SeqCst);
                    return;
                }
            }
        }
    })
}

/// What [`dripping`] answers, one byte every [`DRIP_GAP`].
const DRIPPED: &[u8] = b"HTTP/1.1 200 OK\r\ncontent-length: 26\r\n\r\nabcdefghijklmnopqrstuvwxyz";
const DRIP_GAP: Duration = Duration::from_millis(100);

/// A peer that reads one request head, then writes [`DRIPPED`] a byte at a
/// time, [`DRIP_GAP`] apart: never silent for long, never done soon.
fn dripping() -> Peer {
    Peer::handler(|cx, conn| async move {
        let mut stream = conn.stream;
        let mut got = Vec::new();
        let mut buf = [0_u8; 512];
        while !got.windows(4).any(|w| w == b"\r\n\r\n") {
            match stream.read(&mut buf).await {
                Ok(0) | Err(_) => return,
                Ok(n) => got.extend_from_slice(&buf[..n]),
            }
        }
        for byte in DRIPPED {
            if stream.write_all(std::slice::from_ref(byte)).await.is_err() {
                return;
            }
            sleep(cx.now(), DRIP_GAP).await;
        }
    })
}

/// A peer on every address a case could reach, so a wrong dial shows.
fn world(heads: &Heads) -> (VirtualNet, ScriptedResolver) {
    let net = VirtualNet::new();
    net.peer(sock(APP_IP, 80), Peer::http(HttpPeer::new().respond(OK)));
    net.peer(
        sock(REDIR_IP, 80),
        Peer::http(HttpPeer::new().respond(TO_THIRD)),
    );
    net.peer(sock(HOP_IP, 80), Peer::http(HttpPeer::new().respond(OK)));
    net.peer(
        sock(FOLLOW_IP, 80),
        Peer::http(HttpPeer::new().respond(TO_HOP)),
    );
    net.peer(sock(DROP_IP, 80), dropping(heads.clone()));
    net.peer(sock(SILENT_IP, 80), Peer::silent());
    net.peer(sock(DRIP_IP, 80), dripping());
    net.peer(sock(NAMED_IP, 80), Peer::http(HttpPeer::new().respond(OK)));
    net.peer(sock(THIRD_IP, 80), Peer::http(HttpPeer::new().respond(OK)));
    let ip = |s: &str| [s.parse::<IpAddr>().expect("ip")];
    let resolver = ScriptedResolver::new()
        .script(APP, [Step::answer(ip(APP_IP))])
        .script(REDIR, [Step::answer(ip(REDIR_IP))])
        .script(HOP, [Step::answer(ip(HOP_IP))])
        .script(FOLLOW, [Step::answer(ip(FOLLOW_IP))])
        .script(DROP, [Step::answer(ip(DROP_IP))])
        .script(SILENT, [Step::answer(ip(SILENT_IP))])
        .script(DRIP, [Step::answer(ip(DRIP_IP))])
        .script(NAMED, [Step::answer(ip(NAMED_IP))])
        .script(THIRD, [Step::answer(ip(THIRD_IP))]);
    (net, resolver)
}

/// The pass: every lab address but the third party's, the named one with
/// its name listed; `ceiling` as its `requests` ceiling.
fn pass_text(until: &str, revoked: bool, ceiling: Option<u64>) -> String {
    let mut text = format!(
        r#"format = 1
id = "replay-lab"
name = "replay lab"

[approval]
owner = "Owner"
reference = "lab"
operator = "tester"
valid_from = "2029-12-31T00:00:00Z"
valid_until = "{until}"
revoked = {revoked}
"#
    );
    for (label, ip) in [
        ("app", APP_IP),
        ("redirector", REDIR_IP),
        ("hop", HOP_IP),
        ("follow", FOLLOW_IP),
        ("drop", DROP_IP),
        ("silent", SILENT_IP),
        ("drip", DRIP_IP),
    ] {
        let _ = write!(
            text,
            "\n[[destination]]\nlabel = \"{label}\"\naddress = \"{ip}\"\nprotocol = \"tcp\"\nports = 80\n"
        );
    }
    let _ = write!(
        text,
        "\n[[destination]]\nlabel = \"named\"\naddress = \"{NAMED_IP}\"\nprotocol = \"tcp\"\nports = 80\nnames = [\"{NAMED}\"]\n"
    );
    if let Some(n) = ceiling {
        let _ = write!(text, "\n[ceilings]\n{COUNTER} = {n}\n");
    }
    text
}

fn write_pass(path: &Path, text: &str) {
    std::fs::write(path, text).expect("write pass");
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).expect("chmod");
}

// ---- the store ----------------------------------------------------------------------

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
        let acquired = dir.acquire("replay-test").expect("acquire");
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

    /// Stops the writer (every record committed) and reads every flow back.
    fn flows(mut self) -> Stored {
        if let Some(supervisor) = self.supervisor.take() {
            supervisor.shutdown().expect("writer");
        }
        let conn = open_read(&self.dir).expect("reader");
        let ids: Vec<i64> = conn
            .prepare("SELECT id FROM flows ORDER BY id")
            .expect("prepare")
            .query_map((), |r| r.get(0))
            .expect("query")
            .collect::<Result<_, _>>()
            .expect("rows");
        let reader = FlowReader::open(&self.dir).expect("flow reader");
        let flows = ids
            .into_iter()
            .map(|id| {
                let id = FlowId::from_rowid(id).expect("id");
                let flow = reader.get(id).expect("get").expect("flow");
                let bodies = [
                    MessageKind::Request,
                    MessageKind::RequestSent,
                    MessageKind::Response,
                ]
                .map(|kind| {
                    reader
                        .read_body(id, kind, BodyRead::default())
                        .expect("body")
                        .map(|b| b.bytes)
                });
                (flow, bodies)
            })
            .collect();
        Stored { flows }
    }
}

/// The flows read back, each with its request, request-as-sent and
/// response bodies.
struct Stored {
    flows: Vec<(Flow, [Option<Vec<u8>>; 3])>,
}

impl Stored {
    fn flow(&self, i: usize) -> &Flow {
        &self.flows[i].0
    }

    fn body(&self, i: usize, kind: MessageKind) -> Option<&[u8]> {
        let at = match kind {
            MessageKind::Request => 0,
            MessageKind::RequestSent => 1,
            _ => 2,
        };
        self.flows[i].1[at].as_deref()
    }

    const fn len(&self) -> usize {
        self.flows.len()
    }
}

fn has_tag(flow: &Flow, tag: &str) -> bool {
    flow.annotations.tags.contains(tag)
}

// ---- the engine's side ---------------------------------------------------------------

type Client = ReplayClient<ScriptedResolver, VirtualNet>;

struct Setup {
    /// `(valid_until, revoked, requests ceiling)`; `None`: no pass.
    pass: Option<(&'static str, bool, Option<u64>)>,
    scope: Scope,
    /// `requests` units spent before the engine starts.
    prespent: u64,
}

impl Setup {
    const fn bound(scope: Scope) -> Self {
        Self {
            pass: Some((UNTIL, false, None)),
            scope,
            prespent: 0,
        }
    }
}

/// What a scenario can reach.
#[derive(Clone)]
struct Ctl {
    client: Client,
    gate: Gate,
    stop: StopController,
    net: VirtualNet,
    pass: Option<PathBuf>,
    /// teapot's own listeners, shared with the connector's loop guard.
    listeners: OwnListeners,
}

struct Ran<T> {
    out: T,
    stored: Stored,
    net: VirtualNet,
    /// The ledger's own tally of `requests` after the run.
    ledger: u64,
}

fn ledger(pass: Option<&Path>) -> u64 {
    pass.and_then(|p| teapot_lab::ledger::spent(p, COUNTER))
        .unwrap_or(0)
}

/// Runs the replay client on a fresh world with `setup`, then `scenario`.
#[allow(
    clippy::too_many_lines,
    reason = "the whole engine side is built here in start-up order, as engine.rs does"
)]
fn run<T, F, Fut>(seed: u64, heads: &Heads, setup: Setup, scenario: F) -> Ran<T>
where
    T: std::marker::Send + 'static,
    F: FnOnce(Cx, Ctl) -> Fut + std::marker::Send + 'static,
    Fut: Future<Output = T> + std::marker::Send + 'static,
{
    let (net, resolver) = world(heads);
    let store = Store::start();
    let capture = store.handle();
    let dir = tempfile::tempdir().expect("tempdir");
    let clock = LabClock::default().shared();
    let state = StateDir::new(dir.path().join("state").join("hallpass"));
    let location = setup.pass.map(|(until, revoked, ceiling)| {
        let path = dir.path().join("engagement.pass.toml");
        write_pass(&path, &pass_text(until, revoked, ceiling));
        PassLocation {
            path,
            source: PassSource::Flag,
        }
    });
    if setup.prespent > 0 {
        let path = &location.as_ref().expect("a pass").path;
        let outcome = StateDirSpender(state.clone())
            .spend(
                path,
                &hallpass::SpendRequest::new(hallpass::Charge::new(COUNTER, setup.prespent))
                    .note("an earlier run"),
                clock.now_utc(),
            )
            .expect("spend");
        assert!(outcome.refusal.is_none(), "{outcome:?}");
    }
    let gate = load::open(
        location.as_ref(),
        GateSettings {
            relay: RelayPolicy::Block,
            required: false,
        },
        clock.clone(),
    );
    gate.scope().replace(setup.scope);
    let pass_path = location.map(|l| l.path);
    let lab_net = net.clone();
    let lab = Lab::new("replay")
        .workers(2)
        .max_steps(MAX_STEPS)
        .run(seed, move |cx| async move {
            let net = lab_net;
            let peers = net.start(&cx).expect("peers");
            let stop = StopController::new(gate.clone(), clock.clone());
            let window = Window::new(gate.clone(), stop.clone(), clock.clone(), TIME);
            let allocator = Allocator::with(
                &gate,
                &stop,
                &clock,
                Arc::new(StateDirSpender(state)),
                SpendOn::Caller,
            );
            let listeners = OwnListeners::new(vec![LISTENER.parse().expect("addr")]);
            let connector = RelayParts {
                shared: Some(listeners.clone()),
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
            let client = ReplayClient::new(ReplayParts {
                connector: Arc::new(connector),
                gate: gate.clone(),
                window,
                allocator,
                capture: Some(capture),
                bus: EventBus::new(BusConfig::default(), Counters::shared()),
                clock: clock.clone(),
                settings: ReplaySettings::new(TIME),
            });
            let ctl = Ctl {
                client,
                gate,
                stop,
                net: net.clone(),
                pass: pass_path,
                listeners,
            };
            let pass = ctl.pass.clone();
            let out = scenario(cx.clone(), ctl).await;
            peers.stop(&cx).await;
            (out, pass)
        });
    let (out, pass) = lab.output;
    let ledger = ledger(pass.as_deref());
    let stored = store.flows();
    drop(dir);
    Ran {
        out,
        stored,
        net,
        ledger,
    }
}

// ---- requests ---------------------------------------------------------------------------

fn request(method: &str, target: &str, host: &str, body: Option<&[u8]>) -> Request {
    let mut headers = Headers::default();
    headers.push("Host", host);
    if let Some(body) = body {
        headers.push("Content-Length", body.len().to_string());
    }
    let mut raw = format!("{method} {target} HTTP/1.1\r\nHost: {host}\r\n");
    if let Some(body) = body {
        let _ = write!(raw, "Content-Length: {}\r\n", body.len());
    }
    raw.push_str("\r\n");
    Request {
        line: Some(RequestLine {
            method: WireBytes::from(method),
            target: WireBytes::from(target),
            version: HttpVersion::Http11,
        }),
        headers,
        body: body.map(|b| Body::complete_bytes(b.to_vec())),
        trailers: None,
        raw_head: WireBytes(raw.into_bytes()),
        anomalies: Vec::new(),
        timing: Timing::starting(OffsetDateTime::UNIX_EPOCH),
    }
}

fn replay_of(req: Request, body: Option<&[u8]>, to: &str, parent: Option<FlowId>) -> Replay {
    Replay::replay(
        Message::Request {
            request: Box::new(req),
            body: body.map(<[u8]>::to_vec),
        },
        http(to),
        parent,
    )
}

fn get(host: &str) -> Replay {
    replay_of(request("GET", "/", host, None), None, host, None)
}

fn raw(bytes: &[u8], to: &str) -> Replay {
    Replay::replay(Message::Raw(bytes.to_vec()), http(to), None)
}

/// The exit-4 command error of a refusal.
#[track_caller]
fn refused(error: &SendError, reason: &str) -> CommandError {
    let command = CommandError::from(error);
    assert_eq!(command.exit(), Exit::Refused, "{error}");
    assert_eq!(command.reason(), reason, "{error}");
    command
}

// ---- the tests ----------------------------------------------------------------------------

#[test]
fn a_replay_is_recorded_with_origin_parent_provenance_and_both_request_forms() {
    let heads = Heads::default();
    let ran = run(
        1,
        &heads,
        Setup::bound(scope(&[APP])),
        |cx, ctl| async move {
            let first = ctl.client.send(&cx, &get(APP)).await.expect("first");
            let parent = first.hops[0].flow.expect("captured");
            // A proxy-form target and a proxy credential: the request as given
            // keeps them, the request as written does not.
            let mut req = request("POST", "http://app.example.test/api?x=1", APP, Some(b"a=1"));
            req.headers.push("Proxy-Authorization", "Basic c2VjcmV0");
            let replay = replay_of(req, Some(b"a=1"), APP, Some(parent));
            let second = ctl.client.send(&cx, &replay).await.expect("replay");
            (parent, second)
        },
    );
    let (parent, second) = ran.out;
    let hop = &second.hops[0];
    assert_eq!(hop.outcome, Outcome::Complete);
    assert_eq!((hop.status, hop.length), (Some(200), Some(2)));
    assert!(second.follow_refused.is_none());

    let seen = ran.net.handle(sock(APP_IP, 80)).requests();
    assert_eq!(seen.len(), 2);
    let flow = ran.stored.flow(1);
    assert_eq!(Some(flow.id), hop.flow);
    assert_eq!(flow.origin, Origin::Replay);
    assert_eq!(flow.parent, Some(parent));
    assert_eq!(flow.provenance, Provenance::Originated);
    assert_eq!(flow.state, FlowState::Complete);
    // As given: the proxy-form target, the credential.
    let given = &flow.request;
    assert_eq!(
        given.line.as_ref().map(|l| l.target.0.as_slice()),
        Some(&b"http://app.example.test/api?x=1"[..])
    );
    assert!(given.headers.get(b"proxy-authorization").is_some());
    // As written: exactly what the peer read.
    let sent = flow.request_sent.as_ref().expect("request as sent");
    assert_eq!(sent.raw_head.0, seen[1].head);
    assert!(seen[1].head.starts_with(b"POST /api?x=1 HTTP/1.1\r\n"));
    assert!(sent.headers.get(b"proxy-authorization").is_none());
    assert_eq!(ran.stored.body(1, MessageKind::Request), Some(&b"a=1"[..]));
    assert_eq!(
        ran.stored.body(1, MessageKind::RequestSent),
        Some(&b"a=1"[..])
    );
    assert_eq!(seen[1].body, b"a=1");
    assert_eq!(ran.stored.body(1, MessageKind::Response), Some(&b"ok"[..]));
    assert_eq!(flow.response.as_ref().and_then(Response::status), Some(200));
    assert_eq!(
        flow.connection.server_addr,
        Some(sock(APP_IP, 80)),
        "the address the gate allowed"
    );
}

#[test]
fn a_replay_of_a_truncated_body_is_refused_with_the_reason_and_sends_nothing() {
    let heads = Heads::default();
    let ran = run(
        2,
        &heads,
        Setup::bound(scope(&[APP])),
        |cx, ctl| async move {
            let mut req = request("POST", "/upload", APP, Some(b"abc"));
            req.body = Some(Body {
                content: BodyRef::Bytes(WireBytes::from("abc")),
                captured_len: 3,
                observed_len: Some(30_000_000),
                completeness: Completeness::Truncated,
                delivery: Delivery::Streamed { from: 0 },
            });
            let truncated = ctl
                .client
                .send(&cx, &replay_of(req, Some(b"abc"), APP, None))
                .await
                .expect_err("truncated");
            let mut interrupted = raw(b"POST / HTTP/1.1\r\nHost: app.example.test\r\n\r\n", APP);
            interrupted.source_body = Some(Completeness::Interrupted);
            let interrupted = ctl
                .client
                .send(&cx, &interrupted)
                .await
                .expect_err("interrupted");
            (truncated, interrupted)
        },
    );
    let (truncated, interrupted) = ran.out;
    for (error, word) in [(&truncated, "truncated"), (&interrupted, "interrupted")] {
        assert!(matches!(error, SendError::BodyIncomplete(_)), "{error:?}");
        let command = refused(error, "body-incomplete");
        assert!(command.message().contains(word), "{command:?}");
        assert!(
            command.message().contains("nothing was sent"),
            "{command:?}"
        );
    }
    ran.net.assert_no_peer_reached();
    assert_eq!(ran.stored.len(), 0);
}

#[test]
fn a_connection_dropped_after_writing_is_an_unknown_outcome_and_never_retried() {
    let heads = Heads::default();
    let ran = run(
        3,
        &heads,
        Setup::bound(scope(&[DROP, SILENT])),
        |cx, ctl| async move {
            let dropped = ctl.client.send(&cx, &get(DROP)).await.expect("written");
            let start = cx.now();
            let silent = ctl.client.send(&cx, &get(SILENT)).await.expect("written");
            let waited = Duration::from_nanos(cx.now().as_nanos() - start.as_nanos());
            (dropped, silent, waited)
        },
    );
    let (dropped, silent, waited) = ran.out;
    assert_eq!(heads.get(), 1, "the server saw the request exactly once");
    assert_eq!(
        ran.net.dials_to(sock(DROP_IP, 80)).len(),
        1,
        "no second dial"
    );
    assert_eq!(
        ran.net.dials_to(sock(SILENT_IP, 80)).len(),
        1,
        "no second dial"
    );
    for (replayed, i) in [(&dropped, 0), (&silent, 1)] {
        let hop = &replayed.hops[0];
        assert!(
            matches!(&hop.outcome, Outcome::Unknown { .. }),
            "{:?}",
            hop.outcome
        );
        assert!(hop.sent_bytes > 0);
        assert!(hop.tags.iter().any(|t| t == OUTCOME_UNKNOWN_TAG));
        let flow = ran.stored.flow(i);
        assert_eq!(flow.state, FlowState::Interrupted, "{flow:?}");
        assert!(has_tag(flow, OUTCOME_UNKNOWN_TAG), "{flow:?}");
        let error = flow.error.as_deref().unwrap_or_default();
        assert!(error.contains("not sent again"), "{error}");
        assert!(flow.request_sent.is_some(), "what was written is kept");
    }
    // The silent server: the head timeout, in virtual time.
    assert!(waited >= TIME.head, "{waited:?}");
    assert!(
        ran.stored
            .flow(1)
            .error
            .as_deref()
            .unwrap_or_default()
            .contains("no response head within 10 s"),
        "{:?}",
        ran.stored.flow(1).error
    );
}

/// bn-1968: `doctor --target`'s absolute deadline
/// ([`ReplayClient::send_by`]) cuts a peer that drips its response a byte at
/// a time at the deadline, on virtual time, whatever the peer's progress.
/// The cut is in band: the connection is closed and the flow, already
/// started, ends `interrupted` with the deadline, an unknown outcome and the
/// request as written, before any restart could recover it. The response
/// timeout alone (head and body idle, as `doctor` sets them) starts again
/// with every byte, so it lets the same peer run to the end. A deadline
/// already passed sends nothing.
#[test]
fn an_absolute_deadline_cuts_a_dripping_peer_the_response_timeout_lets_run() {
    const WAIT: Duration = Duration::from_secs(1);
    const WHY: &str = "the absolute test deadline of 1 s passed";
    let since = |from: asupersync::types::Time, to: asupersync::types::Time| {
        Duration::from_nanos(to.as_nanos() - from.as_nanos())
    };
    let heads = Heads::default();
    let ran = run(
        23,
        &heads,
        Setup::bound(scope(&[DRIP])),
        move |cx, ctl| async move {
            let client = ctl.client.with_response_timeout(WAIT);
            let start = cx.now();
            let cut = client.send_by(&cx, start + WAIT, WHY, &get(DRIP)).await;
            let cut_at = cx.now();
            let again = cx.now();
            let whole = client.send(&cx, &get(DRIP)).await;
            let whole_at = cx.now();
            let late = client.send_by(&cx, cx.now(), WHY, &get(DRIP)).await;
            (start, cut, cut_at, again, whole, whole_at, late)
        },
    );
    let (start, cut, cut_at, again, whole, whole_at, late) = ran.out;
    let drip = ran.net.handle(sock(DRIP_IP, 80)).connections();
    assert_eq!(drip.len(), 2, "one connection per sent request: {drip:?}");

    // With the deadline: cut at it, mid-drip, and the connection closed.
    let took = since(start, cut_at);
    assert!(took >= WAIT && took < WAIT + DRIP_GAP, "cut after {took:?}");
    let first = &drip[0];
    let closed = first.near.closed_at().expect("teapot closed its end");
    assert!(
        since(start, closed) < WAIT + DRIP_GAP,
        "teapot let go after {:?}",
        since(start, closed)
    );
    let per_wait = u64::try_from(WAIT.as_nanos() / DRIP_GAP.as_nanos()).expect("small") + 1;
    assert!(
        first.near.bytes_in <= per_wait,
        "teapot read {} bytes: the drip went on past the deadline",
        first.near.bytes_in
    );
    // The hop says so: written, the answer unknown, not retried.
    let cut = cut.expect("written before the deadline");
    let hop = &cut.hops[0];
    match &hop.outcome {
        Outcome::Unknown { reason } => assert!(reason.contains(WHY), "{reason}"),
        other => panic!("{other:?}"),
    }
    assert_eq!(hop.state, FlowState::Interrupted);
    assert!(hop.sent_bytes > 0 && hop.sent_bytes_known);
    assert_eq!(hop.sent_bytes, first.far.bytes_in, "what the peer read");
    // And so does the stored flow: ended, not left live.
    let flow = ran.stored.flow(0);
    assert_eq!(flow.state, FlowState::Interrupted, "{flow:?}");
    assert!(has_tag(flow, DEADLINE_TAG), "{flow:?}");
    assert!(has_tag(flow, OUTCOME_UNKNOWN_TAG), "{flow:?}");
    let error = flow.error.as_deref().unwrap_or_default();
    assert!(error.contains(WHY), "{error}");
    assert!(
        error.contains(&format!("{} bytes written", hop.sent_bytes)),
        "{error}"
    );
    let sent = flow.request_sent.as_ref().expect("the request as written");
    assert!(sent.raw_head.0.starts_with(b"GET / HTTP/1.1"), "{sent:?}");
    assert_eq!(
        ran.stored.body(0, MessageKind::Response),
        None,
        "no answer recorded"
    );

    // Without it: every gap is under the response timeout, so it all came.
    let whole = whole.expect("written");
    assert!(
        whole.hops[0].outcome.is_complete(),
        "{:?}",
        whole.hops[0].outcome
    );
    assert_eq!(whole.hops[0].status, Some(200));
    let all = u64::try_from(DRIPPED.len()).expect("small");
    assert_eq!(drip[1].near.bytes_in, all);
    let gaps = u32::try_from(DRIPPED.len() - 1).expect("small");
    assert!(
        since(again, whole_at) >= DRIP_GAP * gaps,
        "the whole drip took {:?}",
        since(again, whole_at)
    );
    assert!(since(again, whole_at) > WAIT * 5);
    assert_eq!(ran.stored.flow(1).state, FlowState::Complete);

    // A deadline already passed: refused before a dial, no flow.
    match late {
        Err(SendError::Stopped(interruption)) => {
            assert_eq!(interruption.reason, StopReason::Deadline);
            assert_eq!(interruption.sent_before_stop, 0);
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(ran.net.dials_to(sock(DRIP_IP, 80)).len(), 2);
    assert_eq!(ran.stored.len(), 2);
}

/// bn-2xo4j: a send's write interval ([`WriteClock`]) begins before its
/// first byte is written and finishes after its last. The engine's end
/// stalls a second in the middle of the request: the peer holds its first
/// bytes (the method and target, where a blind label goes) that long before
/// the write ends, and a target can act on what it has read before the
/// writing task runs again. The begin time is no later than the peer's
/// first byte, so a callback the target makes then is never before the
/// send; the finish time is no earlier than the request was whole at the
/// peer, so the window that opens there is not used up by the write.
/// bn-bpe4 had only the finish time, so on a loaded machine the CLI's blind
/// tests judged genuine callbacks `before-send`.
#[test]
fn a_sends_write_time_is_read_before_its_first_byte_not_after_its_last() {
    const STALL: Duration = Duration::from_secs(1);
    let heads = Heads::default();
    let ran = run(
        29,
        &heads,
        Setup::bound(scope(&[APP])),
        |cx, ctl| async move {
            ctl.net.fault(
                sock(APP_IP, 80),
                End::Near,
                ConnSel::All,
                FaultPlan::new().write(DirPlan::new().stall_at(10, STALL)),
            );
            let clock = WriteClock::default();
            let mut replay = get(APP);
            replay.written = Some(clock.clone());
            let sent = ctl.client.send(&cx, &replay).await.expect("sent");
            (sent, clock.whole())
        },
    );
    let (sent, whole) = ran.out;
    assert_eq!(sent.hops[0].outcome, Outcome::Complete);
    let conns = ran.net.handle(sock(APP_IP, 80)).connections();
    assert_eq!(conns.len(), 1, "{conns:?}");
    let first_byte = conns[0]
        .far
        .first_byte_at
        .expect("the peer read the request");
    let head_done = conns[0].requests[0].at;
    // The stall is between the two: the peer had bytes a second before the
    // request was whole.
    assert!(
        head_done.as_nanos() >= first_byte.as_nanos() + nanos(STALL),
        "first byte {first_byte:?}, head {head_done:?}"
    );
    let whole = whole.expect("written whole");
    let began = lab_nanos(whole.began);
    assert!(
        began <= first_byte.as_nanos(),
        "the write began at {began} ns, after the peer's first byte at {} ns",
        first_byte.as_nanos()
    );
    let finished = lab_nanos(whole.finished);
    assert!(
        finished >= head_done.as_nanos(),
        "the write finished at {finished} ns, before the peer had the request at {} ns",
        head_done.as_nanos()
    );
}

/// bn-2xo4j, review th-fgv1yb: a slow write does not use up a blind
/// check's window. The engine's end stalls 2 s in the middle of the
/// request, and the target calls back 50 ms after it has the whole
/// request, from another address, on the same clock (a mint with no clock
/// spread). With `--oob-window 1` that callback is the finding: the
/// window opens when the write finished. A callback before the first byte
/// is still before the send. With the write's start for both (the first
/// round of this bone) the window closed 1 s after the first byte, and the
/// callback was `after-window`.
#[test]
fn a_callback_right_after_a_slow_write_is_within_a_one_second_window() {
    const STALL: Duration = Duration::from_secs(2);
    const SECOND: i64 = 1_000_000_000;
    const MS: i64 = 1_000_000;
    let heads = Heads::default();
    let ran = run(
        31,
        &heads,
        Setup::bound(scope(&[APP])),
        |cx, ctl| async move {
            ctl.net.fault(
                sock(APP_IP, 80),
                End::Near,
                ConnSel::All,
                FaultPlan::new().write(DirPlan::new().stall_at(10, STALL)),
            );
            let clock = WriteClock::default();
            let mut replay = get(APP);
            replay.written = Some(clock.clone());
            let sent = ctl.client.send(&cx, &replay).await.expect("sent");
            (sent, clock.whole())
        },
    );
    let (sent, whole) = ran.out;
    assert_eq!(sent.hops[0].outcome, Outcome::Complete);
    let conn = &ran.net.handle(sock(APP_IP, 80)).connections()[0];
    let first_byte = conn.far.first_byte_at.expect("the peer read the request");
    let whole_at_peer = conn.requests[0].at;
    // What the send records, as a blind check records it.
    let span = oob_blind::WriteSpan::of(&whole.expect("written whole"));
    let sends = [SendRow {
        flow: 1,
        began_ns: Some(span.began),
        written_ns: Some(span.finished),
    }];
    // Engine nanos of a virtual time.
    let base = i64::try_from(DEFAULT_BASE.unix_timestamp_nanos()).expect("ns");
    let at = |t: asupersync::types::Time| base + i64::try_from(t.as_nanos()).expect("ns");
    let label = no_spread_label(base);
    let judge = |received_ns| {
        oob_blind::verdict(
            &label,
            &sends,
            oob_blind::ControlState::Quiet,
            Some(SECOND),
            &[],
            &callback(received_ns),
        )
    };
    let after_body = at(whole_at_peer) + 50 * MS;
    assert!(
        after_body > at(first_byte) + 2 * SECOND,
        "the write took its 2 s"
    );
    assert_eq!(judge(after_body), oob_blind::Verdict::Finding, "{span:?}");
    assert_eq!(
        judge(at(first_byte) - 10 * MS),
        oob_blind::Verdict::BeforeSend,
        "{span:?}"
    );
}

/// A label minted at `at` (engine nanos) by a server on the engine's
/// clock: no spread between the least and the most it runs ahead.
fn no_spread_label(at: i64) -> LabelRow {
    LabelRow {
        label: "a".repeat(26),
        server: "https://oob.test:8443".to_owned(),
        pin: "sha256:00".to_owned(),
        purpose: None,
        job: Some(1),
        check: Some("ssrf.oob".to_owned()),
        flow: Some(1),
        point: Some("q:url".to_owned()),
        callback_http: "http://oob.test/a/".to_owned(),
        minted_at: String::new(),
        created_at: 0,
        egress: Some("10.0.0.1".to_owned()),
        asked_ns: Some(at),
        server_ns: Some(at),
        arrived_ns: Some(at),
        replied_ns: Some(at),
        answered_ns: Some(at),
        blind: None,
        callback_host: None,
        callback_https: None,
        callback_dns: None,
    }
}

/// A verified HTTP callback from another address, received at
/// `received_ns` (server nanos).
fn callback(received_ns: i64) -> InteractionRow {
    InteractionRow {
        id: "01".to_owned(),
        label: "a".repeat(26),
        received_at: String::new(),
        received_ns,
        protocol: "http".to_owned(),
        source: "10.0.0.9:4000".to_owned(),
        local: String::new(),
        method: "GET".to_owned(),
        target: "/".to_owned(),
        host: None,
        head: Vec::new(),
        head_truncated: false,
        body: Vec::new(),
        body_truncated: false,
        raw: Vec::new(),
        raw_len: 0,
        raw_sha256: String::new(),
        polled_at: 0,
        sni: None,
        dns: None,
        note: None,
        no_request: false,
        request_unmatched: false,
        source_verified: Some(true),
        cut: Vec::new(),
    }
}

/// A time on the lab clock, as virtual nanoseconds.
fn lab_nanos(at: OffsetDateTime) -> u64 {
    u64::try_from((at - DEFAULT_BASE).whole_nanoseconds()).expect("after the base")
}

fn nanos(d: Duration) -> u64 {
    u64::try_from(d.as_nanos()).expect("small")
}

/// A charge log whose durable record never completes: a stalled write of
/// a referenced send's charge.
struct StalledChargeLog;

impl ChargeLog for StalledChargeLog {
    fn charged<'a>(
        &'a self,
        _cx: &'a Cx,
        _charge: DedicatedCharge,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + std::marker::Send + 'a>> {
        Box::pin(std::future::pending())
    }
}

/// bn-1968 (review cr-1lwqs9): the deadline also bounds the wait for
/// request units. A referenced send's charge log stalls after Hallpass
/// debited its unit; at the deadline the send ends, on virtual time, with
/// the reason `deadline`, nothing dialled and no flow. The debit stays in
/// the ledger and its ordinal is never reused (the allocator's
/// cancellation path).
#[test]
fn an_absolute_deadline_cuts_a_stalled_unit_wait_before_any_dial() {
    const WAIT: Duration = Duration::from_secs(1);
    let heads = Heads::default();
    let ran = run(
        24,
        &heads,
        Setup {
            pass: Some((UNTIL, false, Some(100))),
            scope: scope(&[DRIP]),
            prespent: 0,
        },
        move |cx, ctl| async move {
            let mut send = get(DRIP);
            send.units = UnitSource::Dedicated(Dedicated::new(
                "replay-lab",
                "stalled-log",
                Box::new(StalledChargeLog),
            ));
            let start = cx.now();
            let result = ctl
                .client
                .send_by(
                    &cx,
                    start + WAIT,
                    "the absolute test deadline passed",
                    &send,
                )
                .await;
            let took = Duration::from_nanos(cx.now().as_nanos() - start.as_nanos());
            (took, result)
        },
    );
    let (took, result) = ran.out;
    assert!(
        took >= WAIT && took < WAIT + DRIP_GAP,
        "returned after {took:?}"
    );
    match result {
        Err(SendError::Stopped(interruption)) => {
            assert_eq!(interruption.reason, StopReason::Deadline);
            assert_eq!(interruption.sent_before_stop, 0);
            assert!(
                interruption.message.contains("the absolute test deadline"),
                "{interruption:?}"
            );
        }
        other => panic!("{other:?}"),
    }
    assert!(ran.net.dials_to(sock(DRIP_IP, 80)).is_empty(), "no dial");
    ran.net.assert_no_peer_reached();
    assert_eq!(ran.stored.len(), 0, "no flow");
    assert_eq!(ran.ledger, 1, "the debit Hallpass made stays");
}

/// bn-tte3: a check's timing probe goes through
/// [`check::send_on_lane`], the send `ctx:timing` makes on its lane. It
/// waits `WAIT` for its head and between body reads, and a peer that drips
/// its answer a byte at a time never trips that; the probe is cut at its
/// wait plus [`GRACE`], on virtual time, in band: the connection is closed
/// and the flow, already started, ends `interrupted` with the deadline and
/// an unknown outcome before any restart could recover it. Before bn-tte3
/// an outer timeout dropped the send there and the flow stayed `live`.
///
/// A peer that accepts and never answers is cut by the same deadline when
/// it comes before the head wait (`SessionSend::with_deadline` alone, the
/// head wait 10 s); under `send_on_lane` the head wait comes first and
/// ends that flow as before (unknown, no deadline tag).
#[test]
fn a_timing_probe_is_cut_in_band_at_its_wait_and_grace_and_its_flow_ends() {
    const WAIT: Duration = Duration::from_secs(1);
    const WHY: &str = "the lab deadline of 1 s passed";
    let since = |from: asupersync::types::Time, to: asupersync::types::Time| {
        Duration::from_nanos(to.as_nanos() - from.as_nanos())
    };
    let heads = Heads::default();
    let ran = run(
        31,
        &heads,
        Setup::bound(scope(&[DRIP, SILENT])),
        move |cx, ctl| async move {
            let sender = SessionSend::new(
                ctl.client.clone(),
                Sessions::new(ctl.client.clock().clone()),
            );
            let probe = |host| SessionRequest::new(get(host), None);
            let start = cx.now();
            let drip = check::send_on_lane(&cx, &sender, probe(DRIP), WAIT).await;
            let drip_at = cx.now();
            let silent = check::send_on_lane(&cx, &sender, probe(SILENT), WAIT).await;
            let silent_at = cx.now();
            let only = sender.with_deadline(silent_at + WAIT, WHY);
            let cut = only.send(&cx, probe(SILENT)).await;
            let cut_at = cx.now();
            let took = [(start, drip_at), (drip_at, silent_at), (silent_at, cut_at)];
            (took.map(|(a, b)| since(a, b)), drip, silent, cut)
        },
    );
    let ([drip_took, silent_took, cut_took], drip, silent, cut) = ran.out;
    assert_eq!(ran.stored.len(), 3, "one flow per probe");

    // The dripping peer: cut at the wait plus the grace, mid-drip.
    let edge = WAIT + GRACE;
    assert!(
        drip_took >= edge && drip_took < edge + DRIP_GAP,
        "cut after {drip_took:?}"
    );
    let conns = ran.net.handle(sock(DRIP_IP, 80)).connections();
    assert_eq!(conns.len(), 1, "sent once: {conns:?}");
    let per_edge = u64::try_from(edge.as_nanos() / DRIP_GAP.as_nanos()).expect("small") + 1;
    assert!(
        conns[0].near.bytes_in <= per_edge,
        "teapot read {} bytes: the drip went on past the cut",
        conns[0].near.bytes_in
    );
    assert!(conns[0].near.closed_at().is_some(), "teapot closed its end");
    // The stored flow first: ended, not left `live`.
    let flow = ran.stored.flow(0);
    assert_eq!(flow.state, FlowState::Interrupted, "{flow:?}");
    assert!(has_tag(flow, DEADLINE_TAG), "{flow:?}");
    assert!(has_tag(flow, OUTCOME_UNKNOWN_TAG), "{flow:?}");
    let error = flow.error.as_deref().unwrap_or_default();
    assert!(error.contains("the timing probe was cut"), "{error}");
    let drip = drip.expect("written before the cut");
    let hop = &drip.replayed.hops[0];
    match &hop.outcome {
        Outcome::Unknown { reason } => {
            assert!(reason.contains("the timing probe was cut"), "{reason}");
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(hop.state, FlowState::Interrupted);
    assert!(hop.sent_bytes > 0 && hop.sent_bytes_known);
    assert!(
        error.contains(&format!("{} bytes written", hop.sent_bytes)),
        "{error}"
    );

    // The silent peer under the probe's own wait: the head wait ends it.
    assert!(
        silent_took >= WAIT && silent_took < edge,
        "ended after {silent_took:?}"
    );
    let silent = silent.expect("written");
    assert!(matches!(
        silent.replayed.hops[0].outcome,
        Outcome::Unknown { .. }
    ));
    let flow = ran.stored.flow(1);
    assert_eq!(flow.state, FlowState::Interrupted, "{flow:?}");
    assert!(has_tag(flow, OUTCOME_UNKNOWN_TAG), "{flow:?}");
    assert!(!has_tag(flow, DEADLINE_TAG), "{flow:?}");

    // The silent peer with only the deadline: cut at it, in band.
    assert!(
        cut_took >= WAIT && cut_took < WAIT + DRIP_GAP,
        "cut after {cut_took:?}"
    );
    let cut = cut.expect("written before the deadline");
    match &cut.replayed.hops[0].outcome {
        Outcome::Unknown { reason } => assert!(reason.contains(WHY), "{reason}"),
        other => panic!("{other:?}"),
    }
    let flow = ran.stored.flow(2);
    assert_eq!(flow.state, FlowState::Interrupted, "{flow:?}");
    assert!(has_tag(flow, DEADLINE_TAG), "{flow:?}");
    assert!(has_tag(flow, OUTCOME_UNKNOWN_TAG), "{flow:?}");
    assert_eq!(ran.net.dials_to(sock(SILENT_IP, 80)).len(), 2);
}

/// One case of the check order: what fails, and the refusal expected.
struct Order {
    revoked: bool,
    until: &'static str,
    scope: Scope,
    /// `(ceiling, prespent)`.
    units: (u64, u64),
    to: &'static str,
    reason: &'static str,
}

#[test]
fn every_check_refuses_in_order_and_no_refusal_reaches_a_peer() {
    // Each case fixes the check the case before it failed on, so the
    // refusal moves one step on: stop, window, scope, units, pass address.
    let cases = [
        Order {
            revoked: true,
            until: UNTIL_SOON,
            scope: Scope::default(),
            units: (5, 0),
            to: THIRD,
            reason: "pass-revoked",
        },
        Order {
            revoked: false,
            until: UNTIL_SOON,
            scope: Scope::default(),
            units: (5, 5),
            to: THIRD,
            reason: "window-too-short",
        },
        Order {
            revoked: false,
            until: UNTIL,
            scope: Scope::default(),
            units: (5, 5),
            to: THIRD,
            reason: "out-of-scope",
        },
        Order {
            revoked: false,
            until: UNTIL,
            scope: scope(&[THIRD]),
            units: (5, 5),
            to: THIRD,
            reason: "ceiling-reached",
        },
        Order {
            revoked: false,
            until: UNTIL,
            scope: scope(&[THIRD]),
            units: (5, 0),
            to: THIRD,
            reason: "address-not-listed",
        },
    ];
    for (i, case) in cases.into_iter().enumerate() {
        let heads = Heads::default();
        let reason = case.reason;
        let setup = Setup {
            pass: Some((case.until, case.revoked, Some(case.units.0))),
            scope: case.scope,
            prespent: case.units.1,
        };
        let revoked = case.revoked;
        let to = case.to;
        let ran = run(10 + i as u64, &heads, setup, move |cx, ctl| async move {
            if revoked {
                // The gate latches what the watch would see.
                let _ = ctl.gate.recheck();
            }
            ctl.client.send(&cx, &get(to)).await.expect_err("refused")
        });
        let error = &ran.out;
        refused(error, reason);
        ran.net.assert_no_peer_reached();
        assert_eq!(
            ran.stored.len(),
            0,
            "{reason}: no flow without a byte written"
        );
        // Units are drawn only once scope and pass allowed the request.
        let drew = reason == "address-not-listed";
        assert_eq!(ran.ledger, if drew { 1 } else { case.units.1 }, "{reason}");
    }
}

#[test]
fn a_replay_to_a_listener_added_after_start_is_refused_as_a_loop_and_never_dialled() {
    // bn-3uzz: the browser's listener joins the shared set after the replay
    // client was built; a send to it is refused before the gate, no dial.
    let browser: SocketAddr = sock("127.0.0.1", 9191);
    let heads = Heads::default();
    let ran = run(
        90,
        &heads,
        Setup::bound(scope(&["127.0.0.1"])),
        move |cx, ctl| async move {
            let to = Destination {
                scheme: Scheme::Http,
                host: browser.ip().to_string(),
                port: browser.port(),
            };
            let mut send = get("127.0.0.1");
            send.destination = to;
            let joined = ctl.listeners.join(browser);
            let during = ctl.client.send(&cx, &send).await.expect_err("refused");
            drop(joined);
            (during, ctl.listeners.snapshot())
        },
    );
    let (error, after) = &ran.out;
    refused(error, "loop-detected");
    assert_eq!(after.len(), 1, "the browser listener left the set");
    ran.net.assert_no_peer_reached();
    assert_eq!(ran.stored.len(), 0, "no flow without a byte written");
}

#[test]
fn with_an_empty_scope_a_send_exits_4_with_the_scope_add_command() {
    let heads = Heads::default();
    let ran = run(
        20,
        &heads,
        Setup::bound(Scope::default()),
        |cx, ctl| async move {
            ctl.client
                .send(&cx, &get(APP))
                .await
                .expect_err("empty scope")
        },
    );
    let command = refused(&ran.out, "out-of-scope");
    assert_eq!(command.fix(), Some("teapot scope add app.example.test"));
    assert!(
        command.message().contains("the scope is empty"),
        "{command:?}"
    );
    let json = serde_json::to_value(command.to_envelope()).expect("json");
    assert_eq!(json["error"]["code"], 4);
    assert_eq!(json["error"]["fix"], "teapot scope add app.example.test");
    assert_eq!(json["advice"][0]["type"], "next");
    assert_eq!(
        json["advice"][0]["command"],
        "teapot scope add app.example.test"
    );
    ran.net.assert_no_peer_reached();
}

#[test]
fn after_an_operator_stop_a_new_replay_is_admitted_at_once() {
    let heads = Heads::default();
    let ran = run(
        21,
        &heads,
        Setup::bound(scope(&[APP, SILENT])),
        |cx, ctl| async move {
            // A replay waiting on a server that never answers, cut by the stop.
            let waiting = {
                let client = ctl.client.clone();
                cx.spawn(move |scx| async move { client.send(&scx, &get(SILENT)).await })
                    .expect("spawn")
            };
            sleep(cx.now(), Duration::from_secs(1)).await;
            let record = ctl.stop.stop(StopReason::Operator, "operator stop");
            let mut waiting = waiting;
            let cut = waiting.join(&cx).await.expect("join");
            // At once, no resume: admitted and sent.
            let after = ctl.client.send(&cx, &get(APP)).await;
            (record.cancelled.len(), cut, after)
        },
    );
    let (cancelled, cut, after) = ran.out;
    assert_eq!(cancelled, 1);
    let cut = cut.expect("written before the stop");
    match &cut.hops[0].outcome {
        Outcome::Stopped { interruption } => assert_eq!(interruption.reason, StopReason::Operator),
        other => panic!("{other:?}"),
    }
    let after = after.expect("admitted at once");
    assert_eq!(after.hops[0].status, Some(200));
    assert_eq!(ran.net.handle(sock(APP_IP, 80)).requests().len(), 1);
    let flow = ran.stored.flow(0);
    assert_eq!(flow.state, FlowState::Interrupted);
    assert!(has_tag(flow, "operator-stopped"), "{flow:?}");
    assert_eq!(ran.stored.flow(1).state, FlowState::Complete);
}

#[test]
fn during_a_latched_pass_stop_a_replay_is_refused_with_exit_4_until_resume() {
    let heads = Heads::default();
    let ran = run(
        22,
        &heads,
        Setup::bound(scope(&[APP])),
        |cx, ctl| async move {
            let pass = ctl.pass.clone().expect("pass");
            write_pass(&pass, &pass_text(UNTIL, true, None));
            let _ = ctl.gate.recheck();
            let during = ctl.client.send(&cx, &get(APP)).await.expect_err("latched");
            // Revoked twice over: an operator stop lifts nothing.
            ctl.stop.stop(StopReason::Operator, "operator stop");
            let still = ctl
                .client
                .send(&cx, &get(APP))
                .await
                .expect_err("still latched");
            write_pass(&pass, &pass_text(UNTIL, false, None));
            ctl.stop.resume().expect("resume");
            let resumed = ctl.client.send(&cx, &get(APP)).await;
            (during, still, resumed)
        },
    );
    let (during, still, resumed) = ran.out;
    for error in [&during, &still] {
        let command = refused(error, "pass-revoked");
        assert!(
            command.fix().is_some_and(|f| f.contains("teapot resume")),
            "{command:?}"
        );
    }
    assert_eq!(resumed.expect("resumed").hops[0].status, Some(200));
    assert_eq!(
        ran.net.handle(sock(APP_IP, 80)).requests().len(),
        1,
        "only after resume"
    );
}

#[test]
fn a_host_only_replay_keeps_the_connection_peer() {
    let heads = Heads::default();
    let ran = run(
        90,
        &heads,
        Setup::bound(scope(&[APP, HOP])),
        |cx, ctl| async move {
            let send = replay_of(request("GET", "/", HOP, None), None, APP, None);
            ctl.client.send(&cx, &send).await
        },
    );
    assert_eq!(ran.out.expect("sent").hops[0].status, Some(200));
    let requests = ran.net.handle(sock(APP_IP, 80)).requests();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].host.as_deref(), Some(HOP));
    assert_eq!(ran.net.handle(sock(HOP_IP, 80)).requests().len(), 0);
}

#[test]
fn a_host_only_replay_is_checked_against_the_peers_pass_names() {
    let heads = Heads::default();
    let ran = run(
        92,
        &heads,
        Setup::bound(scope(&[NAMED, HOP])),
        |cx, ctl| async move {
            let send = replay_of(request("GET", "/", HOP, None), None, NAMED, None);
            ctl.client.send(&cx, &send).await
        },
    );
    refused(&ran.out.expect_err("foreign Host"), "name-not-listed");
    ran.net.assert_untouched(sock(NAMED_IP, 80));
    ran.net.assert_untouched(sock(HOP_IP, 80));
}

#[test]
fn a_tls_replay_refuses_a_host_other_than_its_destination() {
    for http2 in [false, true] {
        let heads = Heads::default();
        let ran = run(
            91,
            &heads,
            Setup::bound(scope(&[APP, HOP])),
            move |cx, ctl| async move {
                let mut send = replay_of(request("GET", "/", HOP, None), None, APP, None);
                send.destination.scheme = Scheme::Https;
                send.destination.port = 443;
                send.http2 = http2;
                ctl.client.send(&cx, &send).await
            },
        );
        refused(
            &ran.out.expect_err("TLS name mismatch"),
            "destination-disagrees",
        );
        ran.net.assert_no_peer_reached();
    }
}

#[test]
fn a_redirect_off_scope_during_a_replay_is_refused_and_the_redirect_kept() {
    let heads = Heads::default();
    let ran = run(
        23,
        &heads,
        Setup::bound(scope(&[REDIR])),
        |cx, ctl| async move {
            let mut send = get(REDIR);
            send.follow = 3;
            ctl.client
                .send(&cx, &send)
                .await
                .expect("the redirect itself")
        },
    );
    let replayed = ran.out;
    assert_eq!(replayed.hops.len(), 1);
    assert_eq!(replayed.hops[0].status, Some(302));
    let refusal = replayed.follow_refused.as_ref().expect("hop refused");
    let command = refused(refusal, "out-of-scope");
    assert_eq!(command.fix(), Some("teapot scope add third.example.net"));
    ran.net.assert_untouched(sock(THIRD_IP, 80));
    assert_eq!(
        ran.stored.len(),
        1,
        "the redirect's flow, nothing for the hop"
    );
    let flow = ran.stored.flow(0);
    assert_eq!(flow.state, FlowState::Complete);
    assert_eq!(flow.response.as_ref().and_then(Response::status), Some(302));
}

#[test]
fn a_followed_redirect_is_a_new_checked_flow_whose_parent_is_the_redirect() {
    let heads = Heads::default();
    let ran = run(
        24,
        &heads,
        Setup {
            pass: Some((UNTIL, false, Some(10))),
            scope: scope(&[FOLLOW, HOP]),
            prespent: 0,
        },
        |cx, ctl| async move {
            let mut req = request("POST", "/start", FOLLOW, Some(b"x=1"));
            req.headers.push("Authorization", "Bearer t");
            req.headers.push("Cookie", "s=1");
            let mut send = replay_of(req, Some(b"x=1"), FOLLOW, None);
            send.follow = 2;
            ctl.client.send(&cx, &send).await.expect("sent")
        },
    );
    let replayed = ran.out;
    assert_eq!(replayed.hops.len(), 2, "{replayed:?}");
    assert!(replayed.follow_refused.is_none());
    assert_eq!(replayed.hops[0].status, Some(307));
    assert_eq!(replayed.hops[1].status, Some(200));
    assert_eq!(replayed.hops[1].destination, http(HOP));
    assert_eq!(ran.ledger, 2, "one unit for each request");
    // A 307 keeps the method and the body; another origin loses the
    // credentials.
    let seen = ran.net.handle(sock(HOP_IP, 80)).requests();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].method, "POST");
    assert_eq!(seen[0].target, "/next?n=1");
    assert_eq!(seen[0].host.as_deref(), Some(HOP));
    assert_eq!(seen[0].body, b"x=1");
    let head = String::from_utf8_lossy(&seen[0].head).to_ascii_lowercase();
    assert!(!head.contains("authorization"), "{head}");
    assert!(!head.contains("cookie"), "{head}");
    let first = ran.stored.flow(0);
    let second = ran.stored.flow(1);
    assert_eq!(second.parent, Some(first.id));
    assert_eq!(second.origin, Origin::Replay);
    assert_eq!(second.provenance, Provenance::Originated);
}

#[test]
fn parsed_replay_serializes_original_and_edited_headers() {
    let captured = b"POST /replay HTTP/1.1\r\nHost: app.example.test\r\n\
        x-Odd: \tfirst \t\r\nX-Empty:\r\nX-Blank: \t \r\nX-Odd: \xff\t second \t\r\n\
        Content-Length: 2\r\n\r\n";
    let ran = run(
        27,
        &Heads::default(),
        Setup::bound(scope(&[APP])),
        move |cx, ctl| async move {
            let request = record_of(captured, OffsetDateTime::UNIX_EPOCH).request;
            let replay = replay_of(request.clone(), Some(b"ok"), APP, None);
            let original = ctl.client.send(&cx, &replay).await.expect("original");

            let mut edited = request;
            edited.headers.set(b"X-Empty", b" \tnew \t".to_vec());
            let replay = replay_of(edited, Some(b"longer"), APP, original.hops[0].flow);
            ctl.client.send(&cx, &replay).await.expect("edited");

            let folded = record_of(
                b"GET / HTTP/1.1\r\nHost: app.example.test\r\nX-Fold: one\r\n two\r\n\r\n",
                OffsetDateTime::UNIX_EPOCH,
            )
            .request;
            let replay = replay_of(folded, None, APP, None);
            ctl.client
                .send(&cx, &replay)
                .await
                .expect_err("folded request")
        },
    );
    assert!(matches!(ran.out, SendError::Unsendable(_)));
    let seen = ran.net.handle(sock(APP_IP, 80)).requests();
    assert_eq!(seen.len(), 2);
    assert_eq!(ran.stored.len(), 2);
    assert_eq!(
        seen[0].head,
        b"POST /replay HTTP/1.1\r\nHost: app.example.test\r\n\
          x-Odd: first\r\nX-Empty: \r\nX-Blank: \r\nX-Odd: \xff\t second\r\nContent-Length: 2\r\n\r\n"
    );
    assert_eq!(
        seen[1].head,
        b"POST /replay HTTP/1.1\r\nHost: app.example.test\r\n\
          x-Odd: first\r\nX-Empty: new\r\nX-Blank: \r\nX-Odd: \xff\t second\r\nContent-Length: 6\r\n\r\n"
    );
    assert_eq!(seen[0].body, b"ok");
    assert_eq!(seen[1].body, b"longer");
    for (index, wire) in seen.iter().enumerate() {
        let flow = ran.stored.flow(index);
        assert_eq!(
            flow.http_version,
            Some(FlowHttpVersion::Http1_1),
            "originated flows record the protocol actually used"
        );
        assert_eq!(flow.request.raw_head.0, captured);
        let sent = flow.request_sent.as_ref().expect("sent head");
        assert_eq!(sent.raw_head.0, wire.head);
        let exact = exact_request(sent, ran.stored.body(index, MessageKind::RequestSent))
            .expect("the sent head and body can be replayed exactly");
        assert_eq!(exact, [wire.head.as_slice(), wire.body.as_slice()].concat());
    }
}

#[test]
fn raw_bytes_are_written_exactly_and_a_noncanonical_host_is_tagged() {
    let heads = Heads::default();
    let exact: &[u8] = b"GET /raw HTTP/1.1\r\nHost: APP.example.test.\r\n\
        X-Odd :  spaced \t\r\nX-Empty:\r\nx-odd: \xff\t \r\nX-Fold: one\r\n two\r\n\r\n";
    let ran = run(
        25,
        &heads,
        Setup::bound(scope(&[APP, NAMED])),
        move |cx, ctl| async move {
            let sent = ctl.client.send(&cx, &raw(exact, APP)).await;
            // The pass lists names for this destination: its own rule refuses
            // the spelling at the address check.
            let named = ctl
                .client
                .send(
                    &cx,
                    &raw(
                        b"GET / HTTP/1.1\r\nHost: named.example.test.\r\n\r\n",
                        NAMED,
                    ),
                )
                .await;
            // A second Host out of scope, anywhere in the bytes.
            let smuggled = ctl
                .client
                .send(
                    &cx,
                    &raw(
                        b"GET / HTTP/1.1\r\nHost: app.example.test\r\n\r\nGET / HTTP/1.1\r\nHost: third.example.net\r\n\r\n",
                        APP,
                    ),
                )
                .await;
            (sent, named, smuggled)
        },
    );
    let (sent, named, smuggled) = ran.out;
    let sent = sent.expect("in scope, canonical name in scope");
    assert_eq!(sent.hops[0].status, Some(200));
    assert!(sent.hops[0].tags.iter().any(|t| t == HOST_NONCANONICAL_TAG));
    let seen = ran.net.handle(sock(APP_IP, 80)).requests();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].head, exact, "written exactly, nothing fixed");
    let flow = ran.stored.flow(0);
    assert!(has_tag(flow, HOST_NONCANONICAL_TAG), "{flow:?}");
    assert_eq!(
        flow.request_sent.as_ref().map(|r| r.raw_head.0.as_slice()),
        Some(exact)
    );
    assert_eq!(flow.request.raw_head.0, exact);

    refused(&named.expect_err("named destination"), "name-not-canonical");
    ran.net.assert_untouched(sock(NAMED_IP, 80));
    let command = refused(&smuggled.expect_err("smuggled"), "out-of-scope");
    assert_eq!(command.fix(), Some("teapot scope add third.example.net"));
    ran.net.assert_untouched(sock(THIRD_IP, 80));
    assert_eq!(ran.stored.len(), 1);
}

#[test]
fn times_n_reserves_every_unit_before_the_first_dial() {
    let heads = Heads::default();
    let ran = run(
        26,
        &heads,
        Setup {
            pass: Some((UNTIL, false, Some(3))),
            scope: scope(&[APP]),
            prespent: 0,
        },
        |cx, ctl| async move {
            let too_many = ctl.client.send_times(&cx, &get(APP), 4).await;
            let dials_after_refusal = ctl.net.dials().len();
            let three = ctl.client.send_times(&cx, &get(APP), 3).await;
            (too_many, dials_after_refusal, three)
        },
    );
    let (too_many, dials_after_refusal, three) = ran.out;
    refused(&too_many.expect_err("4 of 3"), "ceiling-reached");
    assert_eq!(dials_after_refusal, 0, "all or none, before any dial");
    let three = three.expect("3 of 3");
    assert_eq!(three.sent.len(), 3);
    assert!(three.ended_by.is_none());
    assert_eq!(ran.net.handle(sock(APP_IP, 80)).requests().len(), 3);
    assert_eq!(ran.ledger, 3);
}
