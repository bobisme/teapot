//! Lab tests of bn-wef0 (M4, notes/m4-layout.md), at the peer: the jar's
//! cookies replace the parent flow's; a `Set-Cookie` updates the jar for
//! the next send; `anon` sends no Cookie or Authorization; pass and scope
//! run after the session edit; relayed traffic is byte-identical with
//! sessions defined.
//!
//! The sends go through `SessionSend` over the replay client as the engine
//! builds it (the gate from a real pass file, the stop path, the window,
//! the allocator spending a real ledger, the connector with the loop guard
//! and a real store), on the lab runtime, the lab clock and the virtual
//! network. Claims about what a server received are read at the peer (its
//! parsed requests and the dial log); claims about what was recorded are
//! read back from the store, through the filter language for `session:`.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use asupersync::Cx;
use asupersync::io::{AsyncReadExt, AsyncWriteExt};
use asupersync::signal::ShutdownController;
use asupersync::time::sleep;
use asupersync::tls::{TlsAcceptor, TlsConnector};
use hallpass::StateDir;
use teapot_api::registry::{CommandError, Exit};
use teapot_core::cookie::CookieRequest;
use teapot_core::flow::{
    Destination, FlowId, Headers, HttpVersion, Request, RequestLine, Response, Scheme, Timing,
    WireBytes,
};
use teapot_core::scope::{Scope, ScopeEntry};
use teapot_core::session::{
    ExtraHeader, OriginPattern, Secret, Session, SessionName, SessionRef, SessionState,
};
use teapot_engine::allocator::{Allocator, COUNTER, SpendOn, StateDirSpender};
use teapot_engine::approval::ApprovalStore;
use teapot_engine::capture::bus::{BusConfig, EventBus};
use teapot_engine::clock::SharedClock;
use teapot_engine::dispatch::{ConnContext, ConnSettings, Dispatcher, MinterSlot};
use teapot_engine::gate::load::{self, PassLocation, PassSource};
use teapot_engine::gate::window::{RequestTime, Window};
use teapot_engine::gate::{Gate, GateSettings, RelayPolicy};
use teapot_engine::intercept::{Intercept, InterceptSet};
use teapot_engine::listener::{self, ListenerStats, RegionMode, ServeConfig};
use teapot_engine::obs::counters::Counters;
use teapot_engine::pipeline::installed::{self, Installed};
use teapot_engine::relay::http1::RelayParts;
use teapot_engine::relay::loop_guard::OwnListeners;
use teapot_engine::replay::{
    HopSession, Message, ReplayClient, ReplayParts, ReplaySettings, Send as Replay, SendError,
    SessionHook,
};
use teapot_engine::rules::stage::RulesStage;
use teapot_engine::rules::{LoadContext, RuleSet, Rules};
use teapot_engine::sessions::stage::SessionStage;
use teapot_engine::sessions::{
    JarChange, ListenerUse, Persist, SessionRequest, SessionSend, SessionSendError, Sessions,
    WriterPersist, merge_jar,
};
use teapot_engine::stop::{JobId, StopController};
use teapot_engine::tls::client_config::{TrustSettings, UpstreamTls};
use teapot_engine::upstream::backend::BackendChoice;
use teapot_lab::clock::LabClock;
use teapot_lab::driver::{Lab, name_task};
use teapot_lab::peer::{HttpPeer, Peer, RequestRecord};
use teapot_lab::pki::{LabPki, Variant};
use teapot_lab::resolver::{ScriptedResolver, Step};
use teapot_lab::vnet::VirtualNet;
use teapot_store::backup::GcGate;
use teapot_store::blob::BlobConfig;
use teapot_store::budget::{CaptureHandle, CaptureSupervisor, SupervisorParts, SystemProbes};
use teapot_store::config::budget::BudgetConfig;
use teapot_store::config::rules::{Kind as RuleKind, Rule, Rules as RulesSection};
use teapot_store::open::open_read;
use teapot_store::project::{Acquired, ProjectDir};
use teapot_store::query::{FlowReader, ListOptions};
use teapot_store::writer::WriterConfig;
use time::OffsetDateTime;

const PROXY: &str = "127.0.0.1:8080";
/// A job listener (bn-241n's), bound to a session in the stage test.
const JOB_LISTENER: &str = "127.0.0.1:8081";

const APP: &str = "app.example.test";
const REDIR: &str = "redir.example.test";
const OTHER: &str = "other.example.net";
const OFF: &str = "off.example.net";
const APP_IP: &str = "192.0.2.10";
const REDIR_IP: &str = "192.0.2.30";
const OTHER_IP: &str = "198.51.100.9";
const OFF_IP: &str = "198.51.100.20";
/// Concurrent sends: this many hosts `c<i>.example.test`, each setting its
/// own cookie for the whole `example.test` domain.
const PARALLEL: usize = 8;

const UNTIL: &str = "2030-01-01T01:00:00Z";
/// The pass's `requests` ceiling.
const CEILING: u64 = 100;
const MAX_STEPS: u64 = 4_000_000;

/// The app answers every request with a new session cookie.
const APP_REPLY: &[u8] =
    b"HTTP/1.1 200 OK\r\nset-cookie: sid=jar2; Path=/\r\ncontent-length: 2\r\n\r\nok";
/// The redirector sends the client to another origin, setting its own
/// cookie on the way.
const TO_OTHER: &[u8] = b"HTTP/1.1 302 Found\r\nset-cookie: r=1; Path=/\r\nlocation: http://other.example.net/next\r\ncontent-length: 0\r\n\r\n";
const OK: &[u8] = b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok";

/// The marker in alice's `Authorization` value.
const TOKEN: &str = "Bearer tok-alice-7f3a";

const TIME: RequestTime = RequestTime {
    connect: Duration::from_secs(5),
    head: Duration::from_secs(10),
    body_idle: Duration::from_secs(10),
};

fn sock(ip: &str, port: u16) -> SocketAddr {
    SocketAddr::new(ip.parse::<IpAddr>().expect("ip"), port)
}

fn addr(text: &str) -> SocketAddr {
    text.parse().expect("addr")
}

fn parallel_host(i: usize) -> String {
    format!("c{i}.example.test")
}

fn parallel_ip(i: usize) -> String {
    format!("192.0.2.{}", 100 + i)
}

fn scope(entries: &[&str]) -> Scope {
    let mut s = Scope::default();
    for text in entries {
        let entry = ScopeEntry::parse(text).unwrap_or_else(|e| panic!("{text}: {e}"));
        assert_eq!(s.add(entry), Ok(true));
    }
    s
}

pub fn every_host() -> Scope {
    let mut hosts = vec![APP, REDIR, OTHER];
    let parallel: Vec<String> = (0..PARALLEL).map(parallel_host).collect();
    hosts.extend(parallel.iter().map(String::as_str));
    scope(&hosts)
}

fn http(host: &str) -> Destination {
    Destination {
        scheme: Scheme::Http,
        host: host.to_owned(),
        port: 80,
    }
}

// ---- the world -----------------------------------------------------------------

fn world(pki: Option<&LabPki>) -> (VirtualNet, ScriptedResolver) {
    world_with(pki, &|_, _| None)
}

/// [`world`], with `tls_peer(host, acceptor)` in place of the HTTPS peer of
/// a host where it gives one (bn-gg6g: an app that closes, or upgrades).
fn world_with(
    pki: Option<&LabPki>,
    tls_peer: &dyn Fn(&str, TlsAcceptor) -> Option<Peer>,
) -> (VirtualNet, ScriptedResolver) {
    let net = VirtualNet::new();
    net.peer(
        sock(APP_IP, 80),
        Peer::http(HttpPeer::new().respond(APP_REPLY)),
    );
    net.peer(
        sock(REDIR_IP, 80),
        Peer::http(HttpPeer::new().respond(TO_OTHER)),
    );
    net.peer(sock(OTHER_IP, 80), Peer::http(HttpPeer::new().respond(OK)));
    net.peer(sock(OFF_IP, 80), Peer::http(HttpPeer::new().respond(OK)));
    if let Some(pki) = pki {
        for (host, ip, reply) in [
            (APP, APP_IP, APP_REPLY),
            (REDIR, REDIR_IP, TO_OTHER),
            (OTHER, OTHER_IP, OK),
            (OFF, OFF_IP, OK),
        ] {
            let acceptor = pki.acceptor(host, Variant::Valid).expect("acceptor");
            let peer = tls_peer(host, acceptor.clone())
                .unwrap_or_else(|| Peer::http(HttpPeer::new().respond(reply).tls(acceptor)));
            net.peer(sock(ip, 443), peer);
        }
    }
    let ip = |s: &str| [s.parse::<IpAddr>().expect("ip")];
    let mut resolver = ScriptedResolver::new()
        .script(APP, [Step::answer(ip(APP_IP))])
        .script(REDIR, [Step::answer(ip(REDIR_IP))])
        .script(OTHER, [Step::answer(ip(OTHER_IP))])
        .script(OFF, [Step::answer(ip(OFF_IP))]);
    for i in 0..PARALLEL {
        let reply = format!(
            "HTTP/1.1 200 OK\r\nset-cookie: k{i}=v{i}; Domain=example.test; Path=/\r\ncontent-length: 2\r\n\r\nok"
        );
        net.peer(
            sock(&parallel_ip(i), 80),
            Peer::http(HttpPeer::new().respond(reply)),
        );
        resolver = resolver.script(&parallel_host(i), [Step::answer(ip(&parallel_ip(i)))]);
    }
    (net, resolver)
}

/// The pass: every lab address, so a refusal here is scope's.
fn pass_text() -> String {
    let mut text = format!(
        r#"format = 1
id = "session-lab"
name = "session lab"

[approval]
owner = "Owner"
reference = "lab"
operator = "tester"
valid_from = "2029-12-31T00:00:00Z"
valid_until = "{UNTIL}"
revoked = false
"#
    );
    let mut ips = vec![
        APP_IP.to_owned(),
        REDIR_IP.to_owned(),
        OTHER_IP.to_owned(),
        OFF_IP.to_owned(),
    ];
    ips.extend((0..PARALLEL).map(parallel_ip));
    for (i, ip) in ips.iter().enumerate() {
        let _ = write!(
            text,
            "\n[[destination]]\nlabel = \"d{i}\"\naddress = \"{ip}\"\nprotocol = \"tcp\"\nports = [80, 443]\n"
        );
    }
    // A ceiling, so units are metered and can be counted.
    let _ = write!(text, "\n[ceilings]\n{COUNTER} = {CEILING}\n");
    text
}

// ---- the store -------------------------------------------------------------------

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
        let acquired = dir.acquire("session-test").expect("acquire");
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

    /// Stops the writer and reads what was recorded.
    fn finish(mut self) -> Recorded {
        if let Some(supervisor) = self.supervisor.take() {
            supervisor.shutdown().expect("writer");
        }
        let conn = open_read(&self.dir).expect("reader");
        let rows: Vec<(i64, Option<String>, Option<i64>)> = conn
            .prepare("SELECT id, session, job FROM flows ORDER BY id")
            .expect("prepare")
            .query_map((), |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
            .expect("query")
            .collect::<Result<_, _>>()
            .expect("rows");
        let reader = FlowReader::open(&self.dir).expect("flow reader");
        let filter = |text: &str| -> Vec<i64> {
            let filter = teapot_core::filter::parse(text).expect("filter");
            let mut ids: Vec<i64> = reader
                .list(&filter, &ListOptions::default())
                .expect("list")
                .flows
                .iter()
                .map(|s| i64::try_from(s.id.0).expect("id"))
                .collect();
            ids.sort_unstable();
            ids
        };
        let alice = filter("session:alice");
        let anon = filter("session:anon");
        let flows: Vec<_> = rows
            .iter()
            .map(|(id, _, _)| {
                let id = FlowId::from_rowid(*id).expect("id");
                reader.get(id).expect("get").expect("flow")
            })
            .collect();
        let requests = flows.iter().map(|flow| flow.request.clone()).collect();
        let sessions = teapot_store::sessions::list(&conn)
            .expect("sessions")
            .iter()
            .filter_map(|s| teapot_store::sessions::load(&conn, &s.name).expect("session"))
            .collect();
        Recorded {
            rows,
            alice,
            anon,
            requests,
            flows,
            sessions,
        }
    }
}

/// What the store holds after a run.
pub struct Recorded {
    /// `(id, session, job)` of every flow, in order.
    rows: Vec<(i64, Option<String>, Option<i64>)>,
    /// The flows `session:alice` finds.
    alice: Vec<i64>,
    /// The flows `session:anon` finds.
    anon: Vec<i64>,
    /// Each flow's request as given (what the gate judged).
    requests: Vec<Request>,
    /// Full stored flows, in id order, for provenance boundary tests.
    pub flows: Vec<teapot_core::flow::Flow>,
    /// The session rows in `project.db`, by name.
    sessions: Vec<Session>,
}

// ---- sessions ---------------------------------------------------------------------

/// A [`Persist`] over rows in memory, with the store's rules: a learned
/// write merges into an existing row and never adds one; a command edits a
/// row directly ([`Saved::command`]). Writes fail while `failing` is set.
#[derive(Default)]
struct Saved {
    rows: Mutex<BTreeMap<SessionName, Session>>,
    writes: AtomicUsize,
    failing: AtomicBool,
}

impl Saved {
    fn row(&self, session: &str) -> Option<Session> {
        self.rows.lock().expect("rows").get(&name(session)).cloned()
    }

    fn writes(&self) -> usize {
        self.writes.load(Ordering::SeqCst)
    }

    /// What a command does: changes (or, with `None`, removes) the row
    /// directly.
    fn command(&self, session: &str, edit: Option<&dyn Fn(&mut Session)>) {
        let mut rows = self.rows.lock().expect("rows");
        match edit {
            Some(edit) => edit(rows.get_mut(&name(session)).expect("row")),
            None => drop(rows.remove(&name(session))),
        }
    }

    fn write(&self) -> Result<(), String> {
        if self.failing.load(Ordering::SeqCst) {
            return Err("the store is not writable".to_owned());
        }
        self.writes.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
}

impl Persist for Saved {
    fn save(&self, session: &Session, create: bool) -> Result<bool, String> {
        self.write()?;
        let mut rows = self.rows.lock().expect("rows");
        if !create && !rows.contains_key(&session.name) {
            return Ok(false);
        }
        rows.insert(session.name.clone(), session.clone());
        drop(rows);
        Ok(true)
    }

    fn learned(
        &self,
        session: &SessionName,
        changes: &[JarChange],
        last_used: Option<OffsetDateTime>,
    ) -> Result<bool, String> {
        self.write()?;
        let mut rows = self.rows.lock().expect("rows");
        let Some(row) = rows.get_mut(session) else {
            return Ok(false);
        };
        row.jar = merge_jar(&row.jar, changes);
        if last_used > row.last_used_at {
            row.last_used_at = last_used;
        }
        drop(rows);
        Ok(true)
    }

    fn remove(&self, session: &SessionName) -> Result<(), String> {
        self.write()?;
        self.rows.lock().expect("rows").remove(session);
        Ok(())
    }

    fn load(&self, session: &SessionName) -> Result<Option<Session>, String> {
        Ok(self.rows.lock().expect("rows").get(session).cloned())
    }

    fn default_session(&self) -> Result<Option<SessionRef>, String> {
        Ok(None)
    }
}

fn name(text: &str) -> SessionName {
    SessionName::new(text).expect("name")
}

/// alice: `sid=jar1` for the app, an `Authorization` header, origins the
/// app and the redirector (not `other.example.net`).
fn alice(clock: &SharedClock) -> Session {
    let now = clock.now_utc();
    let mut s = Session::new(name("alice"), now);
    let at = CookieRequest::new("http", APP.as_bytes(), b"/").expect("request");
    s.jar
        .set_cookie(b"sid=jar1; Path=/", &at, now)
        .expect("cookie");
    s.set_header(ExtraHeader::new("Authorization", Secret::new(TOKEN)).expect("header"))
        .expect("set");
    s.set_header(ExtraHeader::new("X-Forwarded-Host", Secret::new(OFF)).expect("header"))
        .expect("set");
    s.set_origins(vec![
        OriginPattern::parse("http://app.example.test").expect("origin"),
        OriginPattern::parse("http://redir.example.test").expect("origin"),
    ])
    .expect("origins");
    s
}

/// The registry over `sessions`, each also a row of the returned store.
fn registry(clock: &SharedClock, sessions: Vec<Session>) -> (Sessions, Arc<Saved>) {
    let registry = Sessions::new(clock.clone());
    let saved = Arc::new(Saved::default());
    saved
        .rows
        .lock()
        .expect("rows")
        .extend(sessions.iter().map(|s| (s.name.clone(), s.clone())));
    registry.load(sessions);
    registry.persist_with(Arc::clone(&saved) as Arc<dyn Persist>);
    (registry, saved)
}

fn cookie_names(session: &Session) -> Vec<String> {
    let mut names: Vec<String> = session.jar.iter().map(|c| c.name.clone()).collect();
    names.sort();
    names
}

// ---- the engine's side --------------------------------------------------------------

type Sender = SessionSend<ScriptedResolver, VirtualNet>;

#[derive(Clone)]
pub struct Ctl {
    pub sender: Sender,
    pub client: ReplayClient<ScriptedResolver, VirtualNet>,
    /// The exact backend selector shared with replay dispatch.
    pub backends: Arc<BackendChoice>,
    /// The real store's writer, for a test that persists through it.
    pub capture: CaptureHandle,
    /// The real project backing `capture`.
    pub project: ProjectDir,
    /// The deterministic clock shared by gate, replay and clearances.
    pub clock: SharedClock,
    /// Where `config.toml` would be (there is none).
    config: PathBuf,
}

pub struct Ran<T> {
    pub out: T,
    pub recorded: Recorded,
    pub net: VirtualNet,
    /// Units used: the ceiling less what the allocator can still send (the
    /// ledger itself is drawn in blocks ahead of use).
    units: u64,
}

fn gate(dir: &Path, clock: &SharedClock, scope: Scope) -> (Gate, std::path::PathBuf) {
    let path = dir.join("engagement.pass.toml");
    std::fs::write(&path, pass_text()).expect("write pass");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).expect("chmod");
    let gate = load::open(
        Some(&PassLocation {
            path: path.clone(),
            source: PassSource::Flag,
        }),
        GateSettings {
            relay: RelayPolicy::Block,
            required: false,
        },
        clock.clone(),
    );
    gate.scope().replace(scope);
    (gate, path)
}

/// Runs `scenario` with a `SessionSend` over `sessions` (built from the lab
/// clock) on a fresh world.
pub fn run<T, F, Fut>(
    seed: u64,
    scope: Scope,
    sessions: impl FnOnce(&SharedClock) -> Sessions,
    scenario: F,
) -> Ran<T>
where
    T: std::marker::Send + 'static,
    F: FnOnce(Cx, Ctl) -> Fut + std::marker::Send + 'static,
    Fut: Future<Output = T> + std::marker::Send + 'static,
{
    let clock = LabClock::default().shared();
    let origin_pki = LabPki::new(seed.wrapping_add(10_000), clock.clone()).expect("origin pki");
    let origin_root = origin_pki.root().cert_der().to_vec();
    let (net, resolver) = world(Some(&origin_pki));
    let store = Store::start();
    let capture = store.handle();
    let project = store.dir.clone();
    let dir = tempfile::tempdir().expect("tempdir");
    let (gate, _pass) = gate(dir.path(), &clock, scope);
    let state = StateDir::new(dir.path().join("state").join("hallpass"));
    let sessions = sessions(&clock);
    let backends = Arc::new(BackendChoice::default());
    let config = dir.path().join("config.toml");
    let lab_net = net.clone();
    let lab =
        Lab::new("sessions")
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
                let connector = RelayParts {
                    shared: Some(OwnListeners::new(vec![addr(PROXY)])),
                    backends: Arc::clone(&backends),
                    tls: Some(
                        UpstreamTls::new(clock.clone(), &TrustSettings::only(vec![origin_root]))
                            .expect("upstream tls"),
                    ),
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
                let units = allocator.clone();
                let client = ReplayClient::new(ReplayParts {
                    connector: Arc::new(connector),
                    gate: gate.clone(),
                    window,
                    allocator,
                    capture: Some(capture.clone()),
                    bus: EventBus::new(BusConfig::default(), Counters::shared()),
                    clock: clock.clone(),
                    settings: ReplaySettings::new(TIME),
                });
                let ctl = Ctl {
                    sender: SessionSend::new(client.clone(), sessions),
                    client,
                    backends,
                    capture,
                    project,
                    clock,
                    config,
                };
                let out = scenario(cx.clone(), ctl).await;
                peers.stop(&cx).await;
                (out, CEILING - units.left().expect("metered"))
            });
    let (out, units) = lab.output;
    let recorded = store.finish();
    drop(dir);
    Ran {
        out,
        recorded,
        net,
        units,
    }
}

// ---- requests ------------------------------------------------------------------------

/// A GET of `target` on `host` carrying the parent flow's credentials.
fn request(target: &str, host: &str) -> Request {
    let mut headers = Headers::default();
    headers.push("Host", host);
    headers.push("Cookie", "sid=parent; theirs=1");
    headers.push("Authorization", "Bearer parent-token");
    headers.push("X-Forwarded-Host", "parent.example");
    headers.push("Accept", "*/*");
    let raw = format!("GET {target} HTTP/1.1\r\nHost: {host}\r\n\r\n");
    Request {
        line: Some(RequestLine {
            method: WireBytes::from("GET"),
            target: WireBytes::from(target),
            version: HttpVersion::Http11,
        }),
        headers,
        body: None,
        trailers: None,
        raw_head: WireBytes(raw.into_bytes()),
        anomalies: Vec::new(),
        timing: Timing::starting(OffsetDateTime::UNIX_EPOCH),
    }
}

pub fn get(host: &str) -> Replay {
    Replay::replay(
        Message::Request {
            request: Box::new(request("/", host)),
            body: None,
        },
        http(host),
        None,
    )
}

fn as_(session: &str) -> Option<SessionRef> {
    Some(SessionRef::parse(session).expect("session"))
}

/// The value of header `name` in a request head the peer read.
pub fn header(record: &RequestRecord, name: &str) -> Vec<String> {
    let head = String::from_utf8_lossy(&record.head).into_owned();
    head.lines()
        .filter_map(|line| {
            let (n, v) = line.split_once(':')?;
            n.trim()
                .eq_ignore_ascii_case(name)
                .then(|| v.trim().to_owned())
        })
        .collect()
}

#[track_caller]
fn refused(error: &SessionSendError, exit: Exit, reason: &str) -> CommandError {
    let command = CommandError::from(error);
    assert_eq!(command.exit(), exit, "{error}");
    assert_eq!(command.reason(), reason, "{error}");
    command
}

// ---- the tests ---------------------------------------------------------------------

#[test]
fn the_jar_replaces_the_parent_cookie_and_a_learned_cookie_goes_with_the_next_send() {
    let saved_out = Arc::new(Mutex::new(None));
    let keep = Arc::clone(&saved_out);
    let ran = run(
        1,
        every_host(),
        move |clock| {
            let (sessions, saved) = registry(clock, vec![alice(clock)]);
            *keep.lock().expect("keep") = Some(saved);
            sessions
        },
        |cx, ctl| async move {
            let first = ctl
                .sender
                .send(&cx, SessionRequest::new(get(APP), as_("alice")))
                .await
                .expect("first");
            let second = ctl
                .sender
                .send(&cx, SessionRequest::new(get(APP), as_("alice")))
                .await
                .expect("second");
            // Written behind: nothing reached the store yet but the flush.
            ctl.sender.sessions().flush();
            let jar = ctl
                .sender
                .sessions()
                .with(&name("alice"), |s| {
                    s.jar
                        .iter()
                        .map(|c| (c.name.clone(), c.value.expose_secret().to_owned()))
                        .collect::<Vec<_>>()
                })
                .expect("alice");
            (first, second, jar)
        },
    );
    let (first, second, jar) = ran.out;
    let seen = ran.net.handle(sock(APP_IP, 80)).requests();
    assert_eq!(seen.len(), 2);
    // The jar's cookie, not the parent flow's.
    assert_eq!(header(&seen[0], "cookie"), vec!["sid=jar1".to_owned()]);
    // The `Set-Cookie` of the first answer went into the jar, then out
    // with the second send.
    assert_eq!(header(&seen[1], "cookie"), vec!["sid=jar2".to_owned()]);
    assert_eq!(jar, vec![("sid".to_owned(), "jar2".to_owned())]);
    assert_eq!(first.learned.stored, 1);
    assert_eq!(first.session.as_deref(), Some("alice"));
    // The app is one of alice's origins: her headers went, the parent's
    // went nowhere.
    assert_eq!(header(&seen[0], "authorization"), vec![TOKEN.to_owned()]);
    assert_eq!(header(&seen[0], "x-forwarded-host"), vec![OFF.to_owned()]);
    assert!(first.withheld.is_none() && second.withheld.is_none());
    // Learning was written behind, and the row holds the learned cookie.
    let saved = saved_out.lock().expect("saved").clone().expect("persist");
    let row = saved.row("alice").expect("the row");
    assert_eq!(cookie_names(&row), vec!["sid".to_owned()]);
    assert_eq!(
        row.jar
            .iter()
            .next()
            .map(|c| c.value.expose_secret().to_owned()),
        Some("jar2".to_owned())
    );
    // The flows carry the session; `session:alice` finds them.
    let ids: Vec<i64> = ran.recorded.rows.iter().map(|r| r.0).collect();
    assert_eq!(ran.recorded.alice, ids);
    assert!(
        ran.recorded
            .rows
            .iter()
            .all(|r| r.1.as_deref() == Some("alice"))
    );
    assert_eq!(ran.recorded.anon, Vec::<i64>::new());
    assert_eq!(ran.units, 2);
}

#[test]
fn anon_sends_no_cookie_no_authorization_and_none_of_the_sessions_headers() {
    let ran = run(
        2,
        every_host(),
        |clock| registry(clock, vec![alice(clock)]).0,
        |cx, ctl| async move {
            let sent = ctl
                .sender
                .send(&cx, SessionRequest::new(get(APP), as_("anon")))
                .await
                .expect("anon");
            let jar = ctl
                .sender
                .sessions()
                .with(&name("alice"), cookie_names)
                .expect("alice");
            (sent, jar)
        },
    );
    let (sent, jar) = ran.out;
    let seen = ran.net.handle(sock(APP_IP, 80)).requests();
    assert_eq!(seen.len(), 1);
    for gone in ["cookie", "authorization", "x-forwarded-host"] {
        assert!(header(&seen[0], gone).is_empty(), "{gone}: {:?}", seen[0]);
    }
    assert_eq!(header(&seen[0], "accept"), vec!["*/*".to_owned()]);
    // anon learns nothing and touches no session.
    assert_eq!(sent.learned, teapot_engine::sessions::Learned::default());
    assert_eq!(jar, vec!["sid".to_owned()]);
    assert_eq!(sent.session.as_deref(), Some("anon"));
    assert_eq!(ran.recorded.anon.len(), 1);
    assert_eq!(ran.recorded.alice, Vec::<i64>::new());
}

#[test]
fn headers_go_only_to_the_sessions_origins_and_every_redirect_hop_is_asked_again() {
    let ran = run(
        3,
        every_host(),
        |clock| registry(clock, vec![alice(clock)]).0,
        |cx, ctl| async move {
            // In scope, not one of alice's origins.
            let direct = ctl
                .sender
                .send(&cx, SessionRequest::new(get(OTHER), as_("alice")))
                .await
                .expect("direct");
            // One of her origins, redirected to another origin.
            let mut send = get(REDIR);
            send.follow = 1;
            let followed = ctl
                .sender
                .send(&cx, SessionRequest::new(send, as_("alice")))
                .await
                .expect("followed");
            (direct, followed)
        },
    );
    let (direct, followed) = ran.out;
    let other = ran.net.handle(sock(OTHER_IP, 80)).requests();
    let redir = ran.net.handle(sock(REDIR_IP, 80)).requests();
    assert_eq!((other.len(), redir.len()), (2, 1));
    // To another origin: no Authorization at all (neither alice's nor the
    // parent's), and no cookie (none of alice's matches it).
    for seen in &other {
        assert!(header(seen, "authorization").is_empty(), "{seen:?}");
        assert!(header(seen, "x-forwarded-host").is_empty(), "{seen:?}");
        assert!(header(seen, "cookie").is_empty(), "{seen:?}");
    }
    let withheld = direct.withheld.expect("withheld");
    assert_eq!(withheld.reason, "session-origin");
    assert_eq!(
        withheld.names,
        vec!["Authorization".to_owned(), "X-Forwarded-Host".to_owned()]
    );
    // The redirector is an origin: alice's header went there; the next hop
    // (another origin) got nothing of hers. Reported once, names only.
    assert_eq!(header(&redir[0], "authorization"), vec![TOKEN.to_owned()]);
    assert_eq!(followed.replayed.hops.len(), 2);
    let withheld = followed.withheld.clone().expect("withheld on the hop");
    assert_eq!(withheld.names.len(), 2);
    let shown = format!("{withheld:?} {followed:?}");
    assert!(!shown.contains("tok-alice"), "{shown}");
    // The redirector's cookie was learned (a hop learns too) and is not
    // sent to the other origin.
    assert_eq!(followed.learned.stored, 1);
}

#[test]
fn pass_and_scope_judge_the_request_as_the_session_left_it() {
    /// A hop editor that moves the request's `Host` off scope: the order
    /// of checks, not anything a stored session can do (`Host` is not an
    /// allowed extra header name).
    struct OffScope;
    impl HopSession for OffScope {
        fn apply(
            &self,
            request: &mut Request,
            _: &Destination,
        ) -> Result<(), teapot_engine::replay::HookRefusal> {
            request.headers.set(b"Host", OFF.as_bytes().to_vec());
            Ok(())
        }
        fn learn(&self, _: &Request, _: &Response, _: &Destination) {}
        fn name(&self) -> Option<&'static str> {
            Some("off-scope")
        }
    }
    let ran = run(
        4,
        every_host(),
        |clock| registry(clock, vec![alice(clock)]).0,
        |cx, ctl| async move {
            let mut send = get(APP);
            send.session = Some(SessionHook(Arc::new(OffScope)));
            let moved = ctl.client.send(&cx, &send).await;
            // The session's own headers (an `X-Forwarded-Host` naming an
            // out-of-scope host among them) move nothing: it goes where it
            // went, judged with them on.
            let kept = ctl
                .sender
                .send(&cx, SessionRequest::new(get(APP), as_("alice")))
                .await
                .expect("in scope");
            (moved, kept)
        },
    );
    let (moved, kept) = ran.out;
    let error = moved.expect_err("refused");
    assert!(matches!(error, SendError::Gate(_)), "{error}");
    assert_eq!(CommandError::from(&error).exit(), Exit::Refused);
    assert_eq!(kept.replayed.hops.len(), 1);
    ran.net.handle(sock(OFF_IP, 80)).assert_untouched();
    assert_eq!(ran.net.handle(sock(APP_IP, 80)).requests().len(), 1);
    // What the gate judged (the flow's request as given) carries the
    // session's edit.
    assert_eq!(ran.recorded.requests.len(), 1);
    let given = &ran.recorded.requests[0];
    assert_eq!(given.headers.get(b"authorization"), Some(TOKEN.as_bytes()));
    assert_eq!(given.headers.get(b"cookie"), Some(&b"sid=jar1"[..]));
    // One unit, for the send that went.
    assert_eq!(ran.units, 1);
}

#[test]
fn a_paused_unknown_or_raw_session_send_is_refused_before_anything_is_spent() {
    let ran = run(
        5,
        every_host(),
        |clock| {
            let mut bob = Session::new(name("bob"), clock.now_utc());
            bob.state = SessionState::paused(
                "logged out again straight after its login",
                vec![FlowId(12), FlowId(13)],
            )
            .expect("paused");
            registry(clock, vec![alice(clock), bob]).0
        },
        |cx, ctl| async move {
            let paused = ctl
                .sender
                .send(&cx, SessionRequest::new(get(APP), as_("bob")))
                .await
                .expect_err("paused");
            let unknown = ctl
                .sender
                .send(&cx, SessionRequest::new(get(APP), as_("carol")))
                .await
                .expect_err("unknown");
            let raw = Replay::replay(
                Message::Raw(b"GET / HTTP/1.1\r\nHost: app.example.test\r\n\r\n".to_vec()),
                http(APP),
                None,
            );
            let raw = ctl
                .sender
                .send(&cx, SessionRequest::new(raw, as_("alice")))
                .await
                .expect_err("raw");
            (paused, unknown, raw)
        },
    );
    let (paused, unknown, raw) = ran.out;
    let command = refused(&paused, Exit::Refused, "session-paused");
    assert!(command.message().contains("flows 12, 13"), "{command:?}");
    // bn-k64x: resume it once the reason is dealt with; the message points
    // at `sessions show` for the evidence.
    assert_eq!(command.fix(), Some("teapot sessions resume bob"));
    assert!(
        command.message().contains("teapot sessions show bob"),
        "{command:?}"
    );
    let command = refused(&unknown, Exit::Usage, "session-unknown");
    assert_eq!(command.fix(), Some("teapot sessions create carol"));
    refused(&raw, Exit::Usage, "session-raw");
    ran.net.assert_no_peer_reached();
    assert_eq!(ran.units, 0);
    assert_eq!(ran.recorded.rows.len(), 0, "no flow recorded");
}

#[test]
fn prepare_and_send_are_two_steps_and_a_jobs_flows_carry_the_job() {
    let ran = run(
        6,
        every_host(),
        |clock| registry(clock, vec![alice(clock)]).0,
        |cx, ctl| async move {
            // Prepared, then dropped: nothing dialled, the unit given back.
            let dropped = ctl
                .sender
                .prepare(&cx, SessionRequest::new(get(APP), as_("alice")))
                .await
                .expect("prepared");
            assert_eq!(dropped.session(), Some("alice"));
            drop(dropped);
            let mut send = get(APP);
            send.job = Some(JobId(7));
            let prepared = ctl
                .sender
                .prepare(&cx, SessionRequest::new(send, as_("alice")))
                .await
                .expect("prepared");
            sleep(cx.now(), Duration::from_secs(1)).await;
            ctl.sender.send_prepared(&cx, prepared).await.expect("sent")
        },
    );
    let sent = ran.out;
    assert_eq!(sent.job, Some(JobId(7)));
    assert_eq!(ran.net.handle(sock(APP_IP, 80)).requests().len(), 1);
    assert_eq!(ran.net.dials().len(), 1);
    assert_eq!(ran.recorded.rows.len(), 1);
    assert_eq!(ran.recorded.rows[0].2, Some(7), "flows.job");
    assert_eq!(ran.recorded.rows[0].1.as_deref(), Some("alice"));
    // The dropped preparation spent nothing.
    assert_eq!(ran.units, 1);
}

#[test]
fn concurrent_sends_on_one_session_lose_no_learned_cookie() {
    let saved_out = Arc::new(Mutex::new(None));
    let keep = Arc::clone(&saved_out);
    let ran = run(
        7,
        every_host(),
        move |clock| {
            let (sessions, saved) = registry(clock, vec![alice(clock)]);
            *keep.lock().expect("keep") = Some(saved);
            sessions
        },
        |cx, ctl| async move {
            // Round one: every host at once, each setting its own cookie.
            let mut tasks = Vec::new();
            for i in 0..PARALLEL {
                let sender = ctl.sender.clone();
                tasks.push(
                    cx.spawn(move |scx| async move {
                        sender
                            .send(
                                &scx,
                                SessionRequest::new(get(&parallel_host(i)), as_("alice")),
                            )
                            .await
                    })
                    .expect("spawn"),
                );
            }
            for mut task in tasks {
                task.join(&cx).await.expect("join").expect("sent");
            }
            ctl.sender.sessions().flush();
            // Round two: every host again, at once.
            let mut tasks = Vec::new();
            for i in 0..PARALLEL {
                let sender = ctl.sender.clone();
                tasks.push(
                    cx.spawn(move |scx| async move {
                        sender
                            .send(
                                &scx,
                                SessionRequest::new(get(&parallel_host(i)), as_("alice")),
                            )
                            .await
                    })
                    .expect("spawn"),
                );
            }
            for mut task in tasks {
                task.join(&cx).await.expect("join").expect("sent");
            }
            ctl.sender.sessions().stop();
            ctl.sender
                .sessions()
                .with(&name("alice"), cookie_names)
                .expect("alice")
        },
    );
    let jar = ran.out;
    let mut want: Vec<String> = (0..PARALLEL).map(|i| format!("k{i}")).collect();
    want.push("sid".to_owned());
    want.sort();
    assert_eq!(jar, want, "every cookie learned, none lost");
    // The second round carried every cookie learned in the first.
    for i in 0..PARALLEL {
        let seen = ran.net.handle(sock(&parallel_ip(i), 80)).requests();
        assert_eq!(seen.len(), 2);
        let cookie = header(&seen[1], "cookie").join("; ");
        for j in 0..PARALLEL {
            assert!(cookie.contains(&format!("k{j}=v{j}")), "{i}: {cookie}");
        }
        // Not the app's own host-only cookie.
        assert!(!cookie.contains("sid="), "{cookie}");
    }
    let saved = saved_out.lock().expect("saved").clone().expect("persist");
    let row = saved.row("alice").expect("the row");
    assert_eq!(cookie_names(&row), want, "the row holds every cookie");
    assert!(saved.writes() >= 1);
}

// ---- the store changes a session; stop and crash -------------------------------------

/// bob: no extra header, `b=1` for the app.
fn bob(clock: &SharedClock) -> Session {
    let now = clock.now_utc();
    let mut s = Session::new(name("bob"), now);
    let at = CookieRequest::new("http", APP.as_bytes(), b"/").expect("request");
    s.jar.set_cookie(b"b=1; Path=/", &at, now).expect("cookie");
    s
}

/// What a command does to alice's row: a new `Authorization`.
fn new_token(session: &mut Session) {
    session
        .set_header(
            ExtraHeader::new("Authorization", Secret::new("Bearer tok-new")).expect("header"),
        )
        .expect("set");
}

#[test]
fn a_session_changed_in_the_store_and_invalidated_is_what_the_next_send_uses() {
    let saved_out = Arc::new(Mutex::new(None));
    let keep = Arc::clone(&saved_out);
    let ran = run(
        9,
        every_host(),
        move |clock| {
            let (sessions, saved) = registry(clock, vec![alice(clock), bob(clock)]);
            *keep.lock().expect("keep") = Some(Arc::clone(&saved));
            sessions
        },
        move |cx, ctl| async move {
            let saved = Arc::clone(saved_out.lock().expect("saved").as_ref().expect("persist"));
            let sessions = ctl.sender.sessions().clone();
            // Learns sid=jar2; not written yet (no flusher, no flush).
            ctl.sender
                .send(&cx, SessionRequest::new(get(APP), as_("alice")))
                .await
                .expect("first");
            assert_eq!(sessions.status().waiting, 1);
            // A command writes a new token to the row, then says so.
            saved.command("alice", Some(&new_token));
            sessions.invalidate(Some(&name("alice")));
            let second = ctl
                .sender
                .send(&cx, SessionRequest::new(get(APP), as_("alice")))
                .await
                .expect("second");
            // A command removes bob's row, then says so.
            saved.command("bob", None);
            sessions.invalidate(Some(&name("bob")));
            let gone = ctl
                .sender
                .send(&cx, SessionRequest::new(get(APP), as_("bob")))
                .await
                .expect_err("removed");
            sessions.stop();
            (second, gone, saved)
        },
    );
    let (second, gone, saved) = ran.out;
    let seen = ran.net.handle(sock(APP_IP, 80)).requests();
    assert_eq!(seen.len(), 2, "the removed session sent nothing");
    // The command's token, and the cookie learned before it (put back on
    // top of the row read again).
    assert_eq!(
        header(&seen[1], "authorization"),
        vec!["Bearer tok-new".to_owned()]
    );
    assert_eq!(header(&seen[1], "cookie"), vec!["sid=jar2".to_owned()]);
    assert_eq!(second.learned.stored, 1, "jar2 again");
    refused(&gone, Exit::Usage, "session-unknown");
    // The row keeps both: the command's write and the learned cookie.
    let row = saved.row("alice").expect("alice");
    assert_eq!(
        row.headers()
            .iter()
            .find(|h| h.name().eq_ignore_ascii_case("authorization"))
            .map(|h| h.value().expose_secret().to_owned()),
        Some("Bearer tok-new".to_owned())
    );
    assert_eq!(
        row.jar
            .iter()
            .map(|c| (c.name.clone(), c.value.expose_secret().to_owned()))
            .collect::<Vec<_>>(),
        vec![("sid".to_owned(), "jar2".to_owned())]
    );
    assert!(saved.row("bob").is_none(), "not brought back");
    assert_eq!(ran.units, 2);
}

#[test]
fn an_invalidate_racing_with_learning_sends_resurrects_nothing_and_loses_nothing() {
    let saved_out = Arc::new(Mutex::new(None));
    let keep = Arc::clone(&saved_out);
    let ran = run(
        10,
        every_host(),
        move |clock| {
            let (sessions, saved) = registry(clock, vec![alice(clock), bob(clock)]);
            // The real write-behind: a flusher thread writing on every change.
            sessions.start_flusher();
            *keep.lock().expect("keep") = Some(Arc::clone(&saved));
            sessions
        },
        move |cx, ctl| async move {
            let saved = Arc::clone(saved_out.lock().expect("saved").as_ref().expect("persist"));
            let sessions = ctl.sender.sessions().clone();
            let mut tasks = Vec::new();
            // alice and bob learn a cookie from every host, all at once.
            for who in ["alice", "bob"] {
                for i in 0..PARALLEL {
                    let sender = ctl.sender.clone();
                    tasks.push(
                        cx.spawn(move |scx| async move {
                            sender
                                .send(&scx, SessionRequest::new(get(&parallel_host(i)), as_(who)))
                                .await
                                .map(drop)
                        })
                        .expect("spawn"),
                    );
                }
            }
            // Meanwhile the commands: alice's token changes, bob is removed,
            // each followed by an invalidate, while the sends learn.
            let commands = {
                let saved = Arc::clone(&saved);
                let sessions = sessions.clone();
                cx.spawn(move |scx| async move {
                    for round in 0..4 {
                        sleep(scx.now(), Duration::from_millis(1)).await;
                        saved.command("alice", Some(&new_token));
                        sessions.invalidate(Some(&name("alice")));
                        if round == 1 {
                            saved.command("bob", None);
                            sessions.invalidate(Some(&name("bob")));
                        }
                    }
                })
                .expect("spawn")
            };
            let mut commands = commands;
            commands.join(&cx).await.expect("commands");
            let mut refused_bob = 0_usize;
            for mut task in tasks {
                if task.join(&cx).await.expect("join").is_err() {
                    refused_bob += 1;
                }
            }
            sessions.stop();
            let memory = sessions.names();
            (saved, memory, refused_bob, sessions.status())
        },
    );
    let (saved, memory, refused_bob, status) = ran.out;
    // bob was removed: no write behind brought the row back, and he left
    // memory, whatever he learned after the removal.
    assert!(saved.row("bob").is_none(), "bob was brought back");
    assert_eq!(memory, vec![name("alice")]);
    // alice: the command's token and every cookie learned, none lost.
    let row = saved.row("alice").expect("alice");
    let mut want: Vec<String> = (0..PARALLEL).map(|i| format!("k{i}")).collect();
    want.push("sid".to_owned());
    want.sort();
    assert_eq!(cookie_names(&row), want, "every learned cookie written");
    assert!(
        row.headers()
            .iter()
            .any(|h| h.value().expose_secret() == "Bearer tok-new"),
        "the command's write kept"
    );
    assert_eq!(status.waiting, 0, "{status:?}");
    assert_eq!(status.failures, 0, "{status:?}");
    // Every alice send went; bob's after the removal were refused.
    assert!(refused_bob <= PARALLEL, "{refused_bob}");
}

#[test]
fn every_cookie_learned_before_an_engine_stop_is_in_project_db() {
    let ran = run(
        11,
        every_host(),
        |clock| Sessions::new(clock.clone()),
        |cx, ctl| async move {
            let sessions = ctl.sender.sessions().clone();
            // The rows, as `sessions create` makes them; then the engine's
            // start-up: load, write through the store writer, flusher on.
            let clock_now = alice_and_bob_rows(&ctl.capture);
            sessions.load(clock_now);
            sessions.persist_with(Arc::new(WriterPersist::new(
                ctl.capture.clone(),
                ctl.config.clone(),
            )));
            sessions.start_flusher();
            let mut tasks = Vec::new();
            for i in 0..PARALLEL {
                let sender = ctl.sender.clone();
                tasks.push(
                    cx.spawn(move |scx| async move {
                        sender
                            .send(
                                &scx,
                                SessionRequest::new(get(&parallel_host(i)), as_("alice")),
                            )
                            .await
                    })
                    .expect("spawn"),
                );
            }
            for mut task in tasks {
                task.join(&cx).await.expect("join").expect("sent");
            }
            // bob's row is removed by a command; his learning after that
            // must not bring it back.
            ctl.capture
                .run_on_writer(|conn, _, _, _| {
                    teapot_store::writer::WriterJobOutcome::no_flow_change(
                        teapot_store::sessions::remove(conn, &name("bob")).expect("remove"),
                    )
                })
                .expect("writer");
            ctl.sender
                .send(&cx, SessionRequest::new(get(&parallel_host(0)), as_("bob")))
                .await
                .expect("bob, before he is invalidated");
            // The engine's teardown.
            sessions.stop();
            sessions.status()
        },
    );
    let status = ran.out;
    assert_eq!(status.failures, 0, "{status:?}");
    assert_eq!(status.waiting, 0, "{status:?}");
    let names: Vec<&str> = ran
        .recorded
        .sessions
        .iter()
        .map(|s| s.name.as_str())
        .collect();
    assert_eq!(names, vec!["alice"], "bob not brought back");
    let mut want: Vec<String> = (0..PARALLEL).map(|i| format!("k{i}")).collect();
    want.push("sid".to_owned());
    want.sort();
    assert_eq!(cookie_names(&ran.recorded.sessions[0]), want);
    assert!(ran.recorded.sessions[0].last_used_at.is_some());
}

/// Creates alice's and bob's rows in `project.db`; returns them.
fn alice_and_bob_rows(capture: &CaptureHandle) -> Vec<Session> {
    let clock = LabClock::default().shared();
    let rows = vec![alice(&clock), bob(&clock)];
    let create = rows.clone();
    capture
        .run_on_writer(move |conn, _, _, _| {
            for session in &create {
                teapot_store::sessions::create(conn, session).expect("create");
            }
            teapot_store::writer::WriterJobOutcome::no_flow_change(())
        })
        .expect("writer");
    rows
}

#[test]
fn a_write_that_fails_is_counted_kept_and_written_by_the_next_one() {
    let saved_out = Arc::new(Mutex::new(None));
    let keep = Arc::clone(&saved_out);
    let ran = run(
        12,
        every_host(),
        move |clock| {
            let (sessions, saved) = registry(clock, vec![alice(clock)]);
            *keep.lock().expect("keep") = Some(Arc::clone(&saved));
            sessions
        },
        move |cx, ctl| async move {
            let saved = Arc::clone(saved_out.lock().expect("saved").as_ref().expect("persist"));
            let sessions = ctl.sender.sessions().clone();
            saved.failing.store(true, Ordering::SeqCst);
            ctl.sender
                .send(&cx, SessionRequest::new(get(APP), as_("alice")))
                .await
                .expect("sent");
            sessions.stop();
            let failed = sessions.status();
            let row_then = saved.row("alice").expect("alice");
            saved.failing.store(false, Ordering::SeqCst);
            sessions.flush();
            (failed, row_then, sessions.status(), saved)
        },
    );
    let (failed, row_then, after, saved) = ran.out;
    assert_eq!(failed.failures, 1, "{failed:?}");
    assert_eq!(failed.waiting, 1, "kept: {failed:?}");
    let value = |s: &Session| {
        s.jar
            .iter()
            .map(|c| c.value.expose_secret().to_owned())
            .collect::<Vec<_>>()
    };
    assert_eq!(value(&row_then), vec!["jar1".to_owned()]);
    assert_eq!(after.waiting, 0, "{after:?}");
    assert_eq!(
        value(&saved.row("alice").expect("alice")),
        vec!["jar2".to_owned()]
    );
}

// ---- relayed traffic ------------------------------------------------------------------

/// A plain request through the proxy at `listener`; the reply's status.
async fn through(cx: &Cx, net: &VirtualNet, listener: &str) -> u16 {
    let mut stream = net.client(addr(listener)).expect("client");
    let request = format!(
        "GET http://{APP}/relayed HTTP/1.1\r\nHost: {APP}\r\nCookie: mine=1\r\nAuthorization: Basic dXNlcg==\r\nConnection: close\r\n\r\n"
    );
    stream.write_all(request.as_bytes()).await.expect("write");
    let mut got = Vec::new();
    let mut buf = [0_u8; 1024];
    loop {
        match stream.read(&mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(n) => got.extend_from_slice(&buf[..n]),
        }
    }
    let _ = cx;
    String::from_utf8_lossy(&got)
        .split(' ')
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0)
}

/// One HTTPS request through an intercepting listener, as a browser/job
/// client would send it after CONNECT.
async fn through_https(
    net: &VirtualNet,
    listener: &str,
    host: &str,
    client: rustls::ClientConfig,
    websocket: bool,
) -> u16 {
    let mut stream = net.client(addr(listener)).expect("client");
    let connect = format!(
        "CONNECT {host}:443 HTTP/1.1\r\nHost: {host}:443\r\nConnection: keep-alive\r\n\r\n"
    );
    stream.write_all(connect.as_bytes()).await.expect("CONNECT");
    let mut head = Vec::new();
    let mut byte = [0_u8; 1];
    while !head.ends_with(b"\r\n\r\n") && head.len() < 16 * 1024 {
        let got = stream.read(&mut byte).await.expect("CONNECT reply");
        if got == 0 {
            break;
        }
        head.push(byte[0]);
    }
    assert!(
        String::from_utf8_lossy(&head).starts_with("HTTP/1.1 200"),
        "{head:?}"
    );
    let mut tls = TlsConnector::new(client)
        .connect(host, stream)
        .await
        .expect("intercept TLS");
    let connection = if websocket { "Upgrade" } else { "close" };
    let upgrade = if websocket {
        "Upgrade: websocket\r\n"
    } else {
        ""
    };
    let request = format!(
        "GET /bound HTTP/1.1\r\nHost: {host}\r\nCookie: browser=1\r\nConnection: {connection}\r\n{upgrade}\r\n"
    );
    tls.write_all(request.as_bytes())
        .await
        .expect("HTTPS request");
    let mut got = Vec::new();
    if let Err(error) = tls.read_to_end(&mut got).await
        && (!websocket || error.kind() != std::io::ErrorKind::UnexpectedEof)
    {
        panic!("HTTPS reply: {error}");
    }
    String::from_utf8_lossy(&got)
        .split(' ')
        .nth(1)
        .and_then(|status| status.parse().ok())
        .unwrap_or(0)
}

/// A real bound listener and TLS peer for M6 clearance dispatch. With
/// `retarget`, the actual `map-remote` rules stage moves the eligible request
/// from `APP` to the other allowed HTTPS host.
pub struct BoundClearanceRun {
    pub status: u16,
    pub app: Vec<RequestRecord>,
    pub app_accepted: usize,
    pub app_bytes: u64,
    pub other: Vec<RequestRecord>,
    pub other_accepted: usize,
    pub other_bytes: u64,
}

#[allow(
    clippy::too_many_lines,
    reason = "one real TLS listener, rules stage, connector and peer witness are built and torn down together"
)]
pub fn bound_https_clearance(
    seed: u64,
    clearances: teapot_engine::clearance::Clearances,
    retarget: bool,
) -> BoundClearanceRun {
    bound_tls_clearance(seed, clearances, retarget, false)
}

/// The same bound-listener witness with a WebSocket upgrade handshake.
pub fn bound_wss_clearance(
    seed: u64,
    clearances: teapot_engine::clearance::Clearances,
) -> BoundClearanceRun {
    bound_tls_clearance(seed, clearances, false, true)
}

#[allow(
    clippy::too_many_lines,
    reason = "one real TLS listener, rules stage, connector and peer witness are built and torn down together"
)]
fn bound_tls_clearance(
    seed: u64,
    clearances: teapot_engine::clearance::Clearances,
    retarget: bool,
    websocket: bool,
) -> BoundClearanceRun {
    let dir = tempfile::tempdir().expect("tempdir");
    let clock = LabClock::default().shared();
    let teapot_pki = LabPki::new(seed, clock.clone()).expect("teapot pki");
    let origin_pki = LabPki::new(seed.wrapping_add(1), clock.clone()).expect("origin pki");
    let client = teapot_pki.client_config().expect("client tls");
    let origin_root = origin_pki.root().cert_der().to_vec();
    let (net, resolver) = world(Some(&origin_pki));
    let (gate, _pass) = gate(dir.path(), &clock, every_host());
    let gate = Arc::new(gate);

    let rules = if retarget {
        let mut rule = Rule::new("clearance-retarget", RuleKind::MapRemote);
        rule.filter = Some(format!("host:{APP}"));
        rule.to = Some(format!("https://{OTHER}"));
        let section = RulesSection(vec![rule]);
        let approvals = ApprovalStore::new(dir.path().join("approvals"));
        Rules::new(RuleSet::compile(
            &section,
            &LoadContext {
                project_id: "clearance-lab",
                project_root: dir.path(),
                approvals: &approvals,
            },
        ))
    } else {
        Rules::default()
    };
    let intercept = Intercept::new(
        InterceptSet::default(),
        gate.scope().clone(),
        clock.clone(),
        None,
    );
    let (sessions, _) = registry(&clock, vec![alice(&clock)]);
    sessions.bind_listener(
        addr(JOB_LISTENER),
        as_("alice").expect("alice"),
        ListenerUse::Apply,
    );
    let installed = Installed {
        session: SessionStage::new(sessions).with_clearances(clearances),
        ..Installed::new(
            RulesStage::new(rules, gate.scope().clone()),
            intercept.stage(),
        )
    };
    let stages = installed::stages(&installed);
    let lab_net = net.clone();
    let lab = Lab::new("clearance-bound-https")
        .workers(2)
        .max_steps(MAX_STEPS)
        .run(seed, move |cx| async move {
            let net = lab_net;
            let peers = net.start(&cx).expect("peers");
            let mut ctx = ConnContext::new(
                clock.clone(),
                Arc::new(resolver),
                Arc::new(net.clone()),
                ConnSettings::new(Duration::from_secs(5), Duration::from_secs(60)),
            )
            .with_relay(RelayParts {
                tls: Some(
                    UpstreamTls::new(clock.clone(), &TrustSettings::only(vec![origin_root]))
                        .expect("upstream tls"),
                ),
                ..RelayParts::new(Arc::clone(&gate), vec![addr(JOB_LISTENER)])
            });
            ctx.minter = Arc::new(MinterSlot::new(teapot_pki.minter()));
            ctx.streaming.stages = stages;
            let ctx = Arc::new(ctx);
            let shutdown = Arc::new(ShutdownController::new());
            let mut rx = shutdown.subscribe();
            let serve_ctx = Arc::clone(&ctx);
            let listener = net.listen(addr(JOB_LISTENER));
            let mut serve = cx
                .spawn(move |scx| async move {
                    listener::serve(
                        &scx,
                        listener,
                        Arc::new(Dispatcher),
                        serve_ctx,
                        ServeConfig {
                            max_connections: 4,
                            shutdown_grace: Duration::from_secs(1),
                            regions: RegionMode::Shared,
                        },
                        Arc::new(ListenerStats::default()),
                        async move { rx.wait().await },
                    )
                    .await
                })
                .expect("serve");
            let status = through_https(&net, JOB_LISTENER, APP, client, websocket).await;
            shutdown.shutdown();
            let report = serve.join(&cx).await.expect("serve task").expect("serve");
            assert!(report.quiescent, "{report:?}");
            drop(ctx);
            peers.stop(&cx).await;
            status
        });
    let app = net.handle(sock(APP_IP, 443));
    let other = net.handle(sock(OTHER_IP, 443));
    BoundClearanceRun {
        status: lab.output,
        app: app.requests(),
        app_accepted: app.accepted(),
        app_bytes: app.bytes_received(),
        other: other.requests(),
        other_accepted: other.accepted(),
        other_bytes: other.bytes_received(),
    }
}

/// bn-gg6g: the bound job listener of [`bound_https_clearance`] (alice
/// applied, `clearances` installed, a TLS peer for every host) with the Lua
/// stage and Lua events installed: `lua` is built by the caller over the
/// scope of [`every_host`]. `tls_peer` replaces a host's HTTPS peer where
/// it gives one. `client` runs against the listener (its address, the
/// network and a client TLS config that trusts teapot's CA); its output is
/// returned.
pub fn bound_lua_clearance<T, F, Fut>(
    seed: u64,
    clearances: teapot_engine::clearance::Clearances,
    lua: (
        teapot_engine::lua::stage::LuaStage,
        teapot_engine::lua::events::LuaEvents,
    ),
    tls_peer: &dyn Fn(&str, TlsAcceptor) -> Option<Peer>,
    client: F,
) -> T
where
    T: std::marker::Send + 'static,
    F: FnOnce(SocketAddr, VirtualNet, rustls::ClientConfig) -> Fut + std::marker::Send + 'static,
    Fut: Future<Output = T> + std::marker::Send + 'static,
{
    let dir = tempfile::tempdir().expect("tempdir");
    let clock = LabClock::default().shared();
    let teapot_pki = LabPki::new(seed, clock.clone()).expect("teapot pki");
    let origin_pki = LabPki::new(seed.wrapping_add(1), clock.clone()).expect("origin pki");
    let tls_client = teapot_pki.client_config().expect("client tls");
    let origin_root = origin_pki.root().cert_der().to_vec();
    let (net, resolver) = world_with(Some(&origin_pki), tls_peer);
    let (gate, _pass) = gate(dir.path(), &clock, every_host());
    let gate = Arc::new(gate);
    let intercept = Intercept::new(
        InterceptSet::default(),
        gate.scope().clone(),
        clock.clone(),
        None,
    );
    let (sessions, _) = registry(&clock, vec![alice(&clock)]);
    sessions.bind_listener(
        addr(JOB_LISTENER),
        as_("alice").expect("alice"),
        ListenerUse::Apply,
    );
    let (stage, events) = lua;
    let installed = Installed {
        session: SessionStage::new(sessions).with_clearances(clearances),
        lua: stage,
        ..Installed::new(
            RulesStage::new(Rules::default(), gate.scope().clone()),
            intercept.stage(),
        )
    };
    let stages = installed::stages(&installed);
    Lab::new("clearance-bound-lua")
        .workers(2)
        .max_steps(MAX_STEPS)
        .run(seed, move |cx| async move {
            let peers = net.start(&cx).expect("peers");
            let mut ctx = ConnContext::new(
                clock.clone(),
                Arc::new(resolver),
                Arc::new(net.clone()),
                ConnSettings::new(Duration::from_secs(5), Duration::from_secs(60)),
            )
            .with_relay(RelayParts {
                tls: Some(
                    UpstreamTls::new(clock.clone(), &TrustSettings::only(vec![origin_root]))
                        .expect("upstream tls"),
                ),
                ..RelayParts::new(Arc::clone(&gate), vec![addr(JOB_LISTENER)])
            });
            ctx.minter = Arc::new(MinterSlot::new(teapot_pki.minter()));
            ctx.streaming.stages = stages;
            ctx.lua = events;
            let ctx = Arc::new(ctx);
            let shutdown = Arc::new(ShutdownController::new());
            let mut rx = shutdown.subscribe();
            let serve_ctx = Arc::clone(&ctx);
            let listener = net.listen(addr(JOB_LISTENER));
            let mut serve = cx
                .spawn(move |scx| async move {
                    listener::serve(
                        &scx,
                        listener,
                        Arc::new(Dispatcher),
                        serve_ctx,
                        ServeConfig {
                            max_connections: 4,
                            shutdown_grace: Duration::from_secs(1),
                            regions: RegionMode::Shared,
                        },
                        Arc::new(ListenerStats::default()),
                        async move { rx.wait().await },
                    )
                    .await
                })
                .expect("serve");
            let out = client(addr(JOB_LISTENER), net.clone(), tls_client).await;
            sleep(cx.now(), Duration::from_millis(50)).await;
            shutdown.shutdown();
            let report = serve.join(&cx).await.expect("serve task").expect("serve");
            assert!(report.quiescent, "{report:?}");
            drop(ctx);
            peers.stop(&cx).await;
            out
        })
        .output
}

/// Runs the proxy's main listener (and, with sessions, a job listener
/// bound to alice) and sends one request through each; the requests the
/// app read, in order.
fn relay(seed: u64, with_sessions: bool) -> (Vec<RequestRecord>, Vec<u16>) {
    relay_with(seed, with_sessions, None)
}

/// The same pair of main/job listeners with project clearances installed.
/// Used by M6's containment test in the sibling lab module.
pub fn relay_with_clearance(
    seed: u64,
    clearances: teapot_engine::clearance::Clearances,
) -> (Vec<RequestRecord>, Vec<u16>) {
    relay_with(seed, true, Some(clearances))
}

fn relay_with(
    seed: u64,
    with_sessions: bool,
    clearances: Option<teapot_engine::clearance::Clearances>,
) -> (Vec<RequestRecord>, Vec<u16>) {
    let (net, resolver) = world(None);
    let dir = tempfile::tempdir().expect("tempdir");
    let clock = LabClock::default().shared();
    let (gate, _pass) = gate(dir.path(), &clock, every_host());
    let gate = Arc::new(gate);
    let intercept = Intercept::new(
        InterceptSet::default(),
        gate.scope().clone(),
        clock.clone(),
        None,
    );
    let base = Installed::new(
        RulesStage::new(Rules::default(), gate.scope().clone()),
        intercept.stage(),
    );
    let installed = if with_sessions {
        let (sessions, _) = registry(&clock, vec![alice(&clock)]);
        // alice is the project default, and the job listener sends as her.
        sessions.set_default(as_("alice"));
        sessions.bind_listener(
            addr(JOB_LISTENER),
            as_("alice").expect("alice"),
            ListenerUse::Apply,
        );
        let mut stage = SessionStage::new(sessions);
        if let Some(clearances) = clearances {
            stage = stage.with_clearances(clearances);
        }
        Installed {
            session: stage,
            ..base
        }
    } else {
        base
    };
    let stages = installed::stages(&installed);
    let lab_net = net.clone();
    let lab = Lab::new("sessions-relay")
        .workers(2)
        .max_steps(MAX_STEPS)
        .run(seed, move |cx| async move {
            let net = lab_net;
            let peers = net.start(&cx).expect("peers");
            let mut ctx = ConnContext::new(
                clock.clone(),
                Arc::new(resolver),
                Arc::new(net.clone()),
                ConnSettings::new(Duration::from_secs(5), Duration::from_secs(60)),
            )
            .with_relay(RelayParts::new(
                Arc::clone(&gate),
                vec![addr(PROXY), addr(JOB_LISTENER)],
            ));
            ctx.streaming.stages = stages;
            let ctx = Arc::new(ctx);
            let shutdown = Arc::new(ShutdownController::new());
            let mut serving = Vec::new();
            for at in [PROXY, JOB_LISTENER] {
                let listener = net.listen(addr(at));
                let mut rx = shutdown.subscribe();
                let serve_ctx = Arc::clone(&ctx);
                serving.push(
                    cx.spawn(move |scx| async move {
                        name_task(&scx, "serve");
                        listener::serve(
                            &scx,
                            listener,
                            Arc::new(Dispatcher),
                            serve_ctx,
                            ServeConfig {
                                max_connections: 8,
                                shutdown_grace: Duration::from_secs(1),
                                regions: RegionMode::Shared,
                            },
                            Arc::new(ListenerStats::default()),
                            async move { rx.wait().await },
                        )
                        .await
                    })
                    .expect("spawn serve"),
                );
            }
            let mut statuses = vec![through(&cx, &net, PROXY).await];
            if with_sessions {
                statuses.push(through(&cx, &net, JOB_LISTENER).await);
            }
            sleep(cx.now(), Duration::from_millis(50)).await;
            shutdown.shutdown();
            for mut serve in serving {
                let report = serve.join(&cx).await.expect("serve task").expect("serve");
                assert!(report.quiescent, "{report:?}");
            }
            drop(ctx);
            peers.stop(&cx).await;
            statuses
        });
    let statuses = lab.output;
    let requests = net.handle(sock(APP_IP, 80)).requests();
    drop(dir);
    (requests, statuses)
}

#[test]
fn relayed_traffic_is_byte_identical_with_sessions_defined_and_a_default_set() {
    let (without, statuses) = relay(8, false);
    assert_eq!(statuses, vec![200]);
    let (with, statuses) = relay(8, true);
    assert_eq!(statuses, vec![200, 200]);
    assert_eq!(without.len(), 1);
    assert_eq!(with.len(), 2);
    // The main listener: the client's own bytes, untouched by any session.
    assert_eq!(with[0].head, without[0].head);
    assert_eq!(header(&with[0], "cookie"), vec!["mine=1".to_owned()]);
    // A job listener bound to alice: her jar and her header.
    assert_eq!(header(&with[1], "cookie"), vec!["sid=jar1".to_owned()]);
    assert_eq!(header(&with[1], "authorization"), vec![TOKEN.to_owned()]);
}

// ---- bn-3pp4: the crawl browser's listener adds only the header ---------------------

/// The planted value of the header session's `Authorization`.
const BEARER: &str = "Bearer MARKER-3pp4-lab-bearer";

/// A session with only an `Authorization` header: its origins are the app
/// and the redirector over http, and `other.example.net` over https only.
fn bearer(clock: &SharedClock) -> Session {
    let mut s = Session::new(name("bearer"), clock.now_utc());
    s.set_header(ExtraHeader::new("Authorization", Secret::new(BEARER)).expect("header"))
        .expect("set");
    s.set_origins(vec![
        OriginPattern::parse("http://app.example.test").expect("origin"),
        OriginPattern::parse("http://redir.example.test").expect("origin"),
        OriginPattern::parse("https://other.example.net").expect("origin"),
    ])
    .expect("origins");
    s
}

/// One request through `listener` for `http://HOST/PATH` with `extra`
/// header lines, as a browser would send it; the reply's status.
async fn browser_request(net: &VirtualNet, listener: &str, host: &str, extra: &str) -> u16 {
    let mut stream = net.client(addr(listener)).expect("client");
    let request = format!(
        "GET http://{host}/page HTTP/1.1\r\nHost: {host}\r\nCookie: browser=1\r\n{extra}Connection: close\r\n\r\n"
    );
    stream.write_all(request.as_bytes()).await.expect("write");
    let mut got = Vec::new();
    let mut buf = [0_u8; 1024];
    loop {
        match stream.read(&mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(n) => got.extend_from_slice(&buf[..n]),
        }
    }
    String::from_utf8_lossy(&got)
        .split(' ')
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0)
}

/// What the bearer listener's run saw.
struct BearerRun {
    statuses: Vec<u16>,
    seen: teapot_engine::sessions::ListenerHeaders,
    net: VirtualNet,
    bearer_row: Session,
}

/// A job listener bound `ListenerUse::Headers` to the bearer session, as
/// the crawl binds it: the app, the app with the page's own
/// `Authorization`, `other.example.net` over http (another origin, and a
/// scheme the session does not cover there), the redirector answering
/// `401`, then the app and the other host again.
#[allow(
    clippy::too_many_lines,
    reason = "one world, one listener and the requests in their order"
)]
fn bearer_listener(seed: u64) -> BearerRun {
    let net = VirtualNet::new();
    net.peer(sock(APP_IP, 80), Peer::http(HttpPeer::new().respond(OK)));
    net.peer(sock(OTHER_IP, 80), Peer::http(HttpPeer::new().respond(OK)));
    net.peer(
        sock(REDIR_IP, 80),
        Peer::http(HttpPeer::new().respond(
            b"HTTP/1.1 401 Unauthorized\r\nwww-authenticate: Bearer\r\ncontent-length: 0\r\n\r\n",
        )),
    );
    let ip = |s: &str| [s.parse::<IpAddr>().expect("ip")];
    let resolver = ScriptedResolver::new()
        .script(APP, [Step::answer(ip(APP_IP))])
        .script(REDIR, [Step::answer(ip(REDIR_IP))])
        .script(OTHER, [Step::answer(ip(OTHER_IP))]);
    let dir = tempfile::tempdir().expect("tempdir");
    let clock = LabClock::default().shared();
    // Scope and pass are the job listener's own steps (`job_listener.rs`,
    // and the real-browser CLI test's out-of-scope host); this listener
    // shows the session stage alone.
    let (gate, _pass) = gate(dir.path(), &clock, scope(&[APP, REDIR, OTHER]));
    let gate = Arc::new(gate);
    let intercept = Intercept::new(
        InterceptSet::default(),
        gate.scope().clone(),
        clock.clone(),
        None,
    );
    let (sessions, saved) = registry(&clock, vec![bearer(&clock)]);
    let bound = as_("bearer").expect("bearer");
    assert_eq!(
        teapot_engine::jobs::listener::listener_use(&sessions, &bound),
        ListenerUse::Headers,
        "a session with a header and origins is bound for its headers"
    );
    sessions.bind_listener(addr(JOB_LISTENER), bound, ListenerUse::Headers);
    let installed = Installed {
        session: SessionStage::new(sessions.clone()),
        ..Installed::new(
            RulesStage::new(Rules::default(), gate.scope().clone()),
            intercept.stage(),
        )
    };
    let stages = installed::stages(&installed);
    let lab_net = net.clone();
    let lab = Lab::new("sessions-bearer-listener")
        .workers(2)
        .max_steps(MAX_STEPS)
        .run(seed, move |cx| async move {
            let net = lab_net;
            let peers = net.start(&cx).expect("peers");
            let mut ctx = ConnContext::new(
                clock.clone(),
                Arc::new(resolver),
                Arc::new(net.clone()),
                ConnSettings::new(Duration::from_secs(5), Duration::from_secs(60)),
            )
            .with_relay(RelayParts::new(Arc::clone(&gate), vec![addr(JOB_LISTENER)]));
            ctx.streaming.stages = stages;
            let ctx = Arc::new(ctx);
            let shutdown = Arc::new(ShutdownController::new());
            let listener = net.listen(addr(JOB_LISTENER));
            let mut rx = shutdown.subscribe();
            let serve_ctx = Arc::clone(&ctx);
            let mut serve = cx
                .spawn(move |scx| async move {
                    name_task(&scx, "serve");
                    listener::serve(
                        &scx,
                        listener,
                        Arc::new(Dispatcher),
                        serve_ctx,
                        ServeConfig {
                            max_connections: 8,
                            shutdown_grace: Duration::from_secs(1),
                            regions: RegionMode::Shared,
                        },
                        Arc::new(ListenerStats::default()),
                        async move { rx.wait().await },
                    )
                    .await
                })
                .expect("spawn serve");
            let page_own = "Authorization: Bearer page-own-token\r\nX-Page-Own: 1\r\n";
            let mut statuses = Vec::new();
            for (host, extra) in [
                (APP, ""),
                (APP, page_own),
                (OTHER, ""),
                (REDIR, ""),
                (APP, ""),
                (OTHER, ""),
            ] {
                statuses.push(browser_request(&net, JOB_LISTENER, host, extra).await);
            }
            shutdown.shutdown();
            let report = serve.join(&cx).await.expect("serve task").expect("serve");
            assert!(report.quiescent, "{report:?}");
            drop(ctx);
            peers.stop(&cx).await;
            statuses
        });
    let counts = sessions
        .listener_headers(addr(JOB_LISTENER))
        .expect("the listener's counts");
    sessions.unbind_listener(addr(JOB_LISTENER));
    assert!(sessions.listener_headers(addr(JOB_LISTENER)).is_none());
    sessions.flush();
    let bearer_row = saved.row("bearer").expect("bearer");
    drop(dir);
    BearerRun {
        statuses: lab.output,
        seen: counts,
        net,
        bearer_row,
    }
}

#[test]
fn a_crawl_listener_adds_the_bearer_header_only_for_the_sessions_origins_and_stops_after_a_401() {
    let run = bearer_listener(31);
    // The app twice (the second had the page's own header), the other host
    // twice, the 401, then the app refused by the listener: the origin
    // rejected the header.
    assert_eq!(run.statuses, vec![200, 200, 200, 401, 403, 200]);
    let app = run.net.handle(sock(APP_IP, 80)).requests();
    assert_eq!(app.len(), 2, "nothing reached the app after the 401");
    for (i, request) in app.iter().enumerate() {
        assert_eq!(
            header(request, "authorization"),
            vec![BEARER.to_owned()],
            "{i}"
        );
        // The browser's own cookie, untouched: the listener adds headers only.
        assert_eq!(
            header(request, "cookie"),
            vec!["browser=1".to_owned()],
            "{i}"
        );
    }
    // The page's own value was replaced, not added beside the session's.
    assert_eq!(header(&app[1], "x-page-own"), vec!["1".to_owned()]);
    let redir = run.net.handle(sock(REDIR_IP, 80)).requests();
    assert_eq!(redir.len(), 1);
    assert_eq!(header(&redir[0], "authorization"), vec![BEARER.to_owned()]);
    // The third party (and the same host over a scheme the session does not
    // cover there): never the credential.
    let other = run.net.handle(sock(OTHER_IP, 80)).requests();
    assert_eq!(other.len(), 2);
    for request in &other {
        assert!(header(request, "authorization").is_empty(), "{request:?}");
        assert!(
            !String::from_utf8_lossy(&request.head).contains("MARKER"),
            "the credential reached the third party"
        );
    }
    let seen = &run.seen;
    assert_eq!(seen.names, vec!["Authorization".to_owned()]);
    assert_eq!(seen.applied, 3, "{seen:?}");
    assert_eq!(seen.replaced, 1, "{seen:?}");
    assert_eq!(seen.withheld, 2, "{seen:?}");
    assert_eq!(seen.refused, 1, "{seen:?}");
    let rejected = seen.rejected.as_ref().expect("rejected");
    assert_eq!(rejected.status, 401);
    assert!(rejected.url.contains("redir.example.test"), "{rejected:?}");
    assert!(!format!("{seen:?}").contains("MARKER"));
    // The session itself is unchanged: its header is still its own.
    assert_eq!(run.bearer_row.headers().len(), 1);
    assert!(
        run.bearer_row.jar.iter().next().is_none(),
        "no cookie learned"
    );
}
