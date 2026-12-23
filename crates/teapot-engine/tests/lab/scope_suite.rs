//! The scope and provenance suite (bn-3fe): every originated path refused out
//! of scope at the peer, with provenance checked on the stored flow, its
//! in-scope counterpart sent, and each case the same over a loop of seeds.
//!
//! One engine side per run, built as `engine.rs` builds it: the gate loaded
//! from a real pass file, the stop path, the window, the allocator spending a
//! real ledger, the store, the proxy listener with the installed rules and
//! intercept stages (read from `config.toml` text through the config layer),
//! and the replay client over the connector with the loop guard. On the lab
//! runtime, the lab clock and the virtual network.
//!
//! The pass lists every lab address, the third party's too, and names none:
//! so every refusal here is the scope's alone, and a relayed request to the
//! third party is let through, which shows that relayed traffic is not
//! scope-bound.
//!
//! Every claim about what reached a server is read at the peer (the virtual
//! network's dial log, byte counts and parsed requests); every claim about
//! what was recorded is read back from the store; a command's refusal is
//! read as the command error the CLI prints (`CommandError::from`, exit 4,
//! `fix` and the `next` advice).
//!
//! Cases another module already has (named in each test's comment) run here
//! once more inside the seed loop, which is this suite's own criterion; the
//! cases no other module has are the HAR flow replayed, `--raw` with only an
//! out-of-scope `Host`, `requests send` in the lab, a body edit at the
//! intercept to an out-of-scope host, an unedited intercept resume to an
//! out-of-scope host, a `Host`-changing header rule, provenance on every
//! refused proxy flow, and the empty-scope refusal of an edited intercept.

use std::fmt::Write as _;
use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use asupersync::Cx;
use asupersync::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use asupersync::signal::ShutdownController;
use asupersync::time::sleep;
use hallpass::{SpendOutcome, SpendRequest, StateDir};
use teapot_api::registry::{CommandError, Exit};
use teapot_core::flow::connection::HostEdit;
use teapot_core::flow::{
    Body, Destination, Flow, FlowId, FlowState, Headers, HttpVersion, Origin, Provenance, Request,
    RequestLine, Response, Scheme, Timing, WireBytes,
};
use teapot_core::scope::{Scope, ScopeEntry};
use teapot_engine::allocator::{
    Allocator, COUNTER, ChargeLog, Dedicated, DedicatedCharge, SpendOn, Spender, StateDirSpender,
    UnitSource,
};
use teapot_engine::capture::bus::{BusConfig, EventBus};
use teapot_engine::clock::SharedClock;
use teapot_engine::dispatch::{ConnContext, ConnSettings, Dispatcher, MinterSlot};
use teapot_engine::gate::load::{self, PassLocation, PassSource};
use teapot_engine::gate::scope::ScopeSnapshot;
use teapot_engine::gate::window::{RequestTime, Window};
use teapot_engine::gate::{Gate, GateSettings, RelayPolicy};
use teapot_engine::intercept::queue::{Decision, HeldFlow, InterceptQueue, RequestChange};
use teapot_engine::intercept::{CheckError, EDITED_TAG, Intercept};
use teapot_engine::jobs::listener::JobTraffic;
use teapot_engine::jobs::{JobRecords, JobSpec, Jobs, JobsParts, MemoryRecords};
use teapot_engine::listener::{self, ListenerStats, RegionMode, ServeConfig};
use teapot_engine::lua::ops::http::send_all;
use teapot_engine::obs::counters::Counters;
use teapot_engine::pipeline::installed::{self, Installed};
use teapot_engine::pipeline::provenance::{EDITED_CONTENT_TAG, EDITED_DESTINATION_TAG};
use teapot_engine::relay::http1::RelayParts;
use teapot_engine::relay::loop_guard::OwnListeners;
use teapot_engine::relay::timeouts::RelayTimeouts;
use teapot_engine::replay::{
    HookRefusal, HopSession, Message, ReplayClient, ReplayParts, ReplaySettings, Replayed,
    Send as Replay, SendError, SessionHook,
};
use teapot_engine::rules::stage::{RULE_REFUSED_TAG, RulesStage};
use teapot_engine::rules::{LoadContext, Rules};
use teapot_engine::stop::{StopController, WorkKind};
use teapot_engine::upstream::dial::{Dial, DialError};
use teapot_lab::clock::LabClock;
use teapot_lab::driver::{Lab, name_task};
use teapot_lab::peer::{HttpPeer, Peer, Step as PeerStep};
use teapot_lab::resolver::{ScriptedResolver, Step};
use teapot_lab::vnet::{NetStream, VirtualNet};
use teapot_lua::ops::{HttpSend, HttpSendAll, JobId};
use teapot_store::backup::GcGate;
use teapot_store::blob::BlobConfig;
use teapot_store::budget::{CaptureHandle, CaptureSupervisor, SupervisorParts, SystemProbes};
use teapot_store::config::budget::BudgetConfig;
use teapot_store::config::jobs::JobLimits;
use teapot_store::config::{Config, SECTIONS};
use teapot_store::import::har::{self, ImportLimits};
use teapot_store::jobs::JobCounters;
use teapot_store::open::open_read;
use teapot_store::project::{Acquired, ProjectDir};
use teapot_store::query::FlowReader;
use teapot_store::writer::WriterConfig;
use time::OffsetDateTime;

use super::scope_seam::{WriteSeam, bounded_test};

const PROXY: &str = "127.0.0.1:8080";

const APP: &str = "app.example.test";
const STAGING: &str = "staging.example.test";
const REDIR: &str = "redir.example.test";
const THIRD: &str = "third.example.net";
const APP_IP: &str = "192.0.2.10";
const STAGING_IP: &str = "192.0.2.20";
const REDIR_IP: &str = "192.0.2.30";
const THIRD_IP: &str = "198.51.100.9";

/// The fix every refusal of a request to the third party names.
const ADD_THIRD: &str = "teapot scope add third.example.net";
const RESUME_HELP: &str = "teapot intercept queue resume --help";
/// The fix every empty-scope refusal of a request to the app names.
const ADD_APP: &str = "teapot scope add app.example.test";

/// The seed loop: each case runs once per seed and must come out the same.
const SEEDS: [u64; 3] = [1, 0x3fe, 0x5eed_3fe0];

const MAX_STEPS: u64 = 2_000_000;

const OK: &[u8] = b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok";
const STAGED: &[u8] = b"HTTP/1.1 200 OK\r\ncontent-length: 6\r\n\r\nstaged";
const TO_THIRD: &[u8] =
    b"HTTP/1.1 302 Found\r\nlocation: http://third.example.net/next\r\ncontent-length: 0\r\n\r\n";

/// One request's time: 5 s connect, 10 s head, 10 s body idle.
const TIME: RequestTime = RequestTime {
    connect: Duration::from_secs(5),
    head: Duration::from_secs(10),
    body_idle: Duration::from_secs(10),
};

fn sock(ip: &str, port: u16) -> SocketAddr {
    SocketAddr::new(ip.parse::<IpAddr>().expect("ip"), port)
}

fn addr(s: &str) -> SocketAddr {
    s.parse().expect("addr")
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

// ---- the world ----------------------------------------------------------------------

/// Every peer a case could reach, so a wrong dial shows.
const PEERS: [&str; 4] = [APP_IP, STAGING_IP, REDIR_IP, THIRD_IP];

fn world(speaks_first: bool) -> (VirtualNet, ScriptedResolver) {
    let net = VirtualNet::new();
    let app = if speaks_first {
        let (begins, ends) = OK.split_at(9);
        Peer::script([
            PeerStep::write(begins),
            PeerStep::read_until(b"\r\n\r\n"),
            PeerStep::write(ends),
        ])
    } else {
        Peer::http(HttpPeer::new().respond(OK))
    };
    net.peer(sock(APP_IP, 80), app);
    net.peer(
        sock(STAGING_IP, 80),
        Peer::http(HttpPeer::new().respond(STAGED)),
    );
    net.peer(
        sock(REDIR_IP, 80),
        Peer::http(HttpPeer::new().respond(TO_THIRD)),
    );
    net.peer(sock(THIRD_IP, 80), Peer::http(HttpPeer::new().respond(OK)));
    let ip = |s: &str| [s.parse::<IpAddr>().expect("ip")];
    let resolver = ScriptedResolver::new()
        .script(APP, [Step::answer(ip(APP_IP))])
        .script(STAGING, [Step::answer(ip(STAGING_IP))])
        .script(REDIR, [Step::answer(ip(REDIR_IP))])
        .script(THIRD, [Step::answer(ip(THIRD_IP))]);
    (net, resolver)
}

/// Every lab address, no names (scope is the name rule), and a `requests`
/// ceiling far above what any case spends.
fn pass_text() -> String {
    let mut text = String::from(
        r#"format = 1
id = "scope-suite-lab"
name = "scope suite lab"

[approval]
owner = "Owner"
reference = "lab"
operator = "tester"
valid_from = "2029-12-31T00:00:00Z"
valid_until = "2030-01-01T01:00:00Z"
revoked = false
"#,
    );
    for (label, ip) in [
        ("app", APP_IP),
        ("staging", STAGING_IP),
        ("redirector", REDIR_IP),
        ("third", THIRD_IP),
    ] {
        let _ = write!(
            text,
            "\n[[destination]]\nlabel = \"{label}\"\naddress = \"{ip}\"\nprotocol = \"tcp\"\nports = 80\n"
        );
    }
    let _ = write!(text, "\n[ceilings]\n{COUNTER} = 100\n");
    text
}

/// A HAR 1.2 file with one entry for the app and one for the third party,
/// as a browser exports them.
fn har_text() -> String {
    let entry = |host: &str| {
        format!(
            r#"{{"startedDateTime":"2029-12-31T12:00:00Z","time":10,
"request":{{"method":"GET","url":"http://{host}/har?x=1","httpVersion":"HTTP/1.1",
"headers":[{{"name":"Host","value":"{host}"}},{{"name":"Accept","value":"*/*"}}],
"queryString":[{{"name":"x","value":"1"}}],"cookies":[],"headersSize":-1,"bodySize":0}},
"response":{{"status":200,"statusText":"OK","httpVersion":"HTTP/1.1","headers":[],
"cookies":[],"content":{{"size":2,"mimeType":"text/plain","text":"ok"}},
"redirectURL":"","headersSize":-1,"bodySize":2}},
"cache":{{}},"timings":{{"send":1,"wait":8,"receive":1}}}}"#
        )
    };
    format!(
        r#"{{"log":{{"version":"1.2","creator":{{"name":"lab","version":"1"}},"entries":[{},{}]}}}}"#,
        entry(APP),
        entry(THIRD)
    )
}

// ---- the store ------------------------------------------------------------------------

/// A project in a temporary directory with a running capture supervisor.
struct Store {
    _tmp: tempfile::TempDir,
    dir: ProjectDir,
    _acquired: Acquired,
    supervisor: Option<CaptureSupervisor>,
}

impl Store {
    /// The project, holding `imported` (written as `flows import` writes
    /// them, before the engine starts) as flows 1, 2, ...
    fn start(imported: Vec<Flow>) -> Self {
        let tmp = tempfile::tempdir().expect("tempdir");
        let dir = ProjectDir::new(tmp.path());
        if !imported.is_empty() {
            // `flows import` on a project no engine holds: created first.
            drop(dir.acquire("scope-suite-import").expect("create"));
            let written = teapot_store::import::write_offline(&dir, imported, &[]).expect("import");
            assert_eq!(written.first, Some(FlowId(1)), "{written:?}");
        }
        let acquired = dir.acquire("scope-suite-test").expect("acquire");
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

    fn reader(&self) -> FlowReader {
        FlowReader::open(&self.dir).expect("flow reader")
    }

    /// Stops the writer (every record committed) and reads every flow whole.
    fn flows(mut self) -> Vec<Flow> {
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
        let reader = self.reader();
        ids.into_iter()
            .map(|id| {
                let id = FlowId::from_rowid(id).expect("id");
                reader.get(id).expect("get").expect("flow")
            })
            .collect()
    }
}

// ---- the engine side -------------------------------------------------------------------

/// bn-1wv04: the network, with a `scope clear` that comes when a request has
/// its connection and none of its bytes is out: at the end of a dial, or at
/// the pool's look at an idle connection. Nothing in the connector asks
/// about the scope after either.
#[derive(Clone)]
struct Seam {
    net: VirtualNet,
    clears: ClearOnce,
    /// The change comes once the server has said something instead.
    speaks_first: bool,
    in_write: Arc<WriteSeam>,
}

/// The scope to clear at the seam, once armed.
type ClearOnce = Arc<Mutex<Option<ScopeSnapshot>>>;

fn clear_now(clears: &ClearOnce) {
    let armed = clears.lock().expect("seam").take();
    if let Some(scope) = armed {
        scope.replace(Scope::default());
    }
}

impl Dial for Seam {
    type Stream = SeamStream;

    async fn dial(
        &self,
        cx: &Cx,
        addr: SocketAddr,
        timeout: Duration,
    ) -> Result<SeamStream, DialError> {
        let inner = self.net.dial(cx, addr, timeout).await?;
        if self.speaks_first {
            sleep(cx.now(), Duration::from_millis(10)).await;
        } else {
            clear_now(&self.clears);
        }
        Ok(SeamStream {
            inner,
            clears: Arc::clone(&self.clears),
            speaks_first: self.speaks_first,
            in_write: Arc::clone(&self.in_write),
        })
    }
}

struct SeamStream {
    inner: NetStream,
    clears: ClearOnce,
    speaks_first: bool,
    in_write: Arc<WriteSeam>,
}

impl AsyncRead for SeamStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if !self.speaks_first {
            clear_now(&self.clears);
        }
        let read = std::task::ready!(Pin::new(&mut self.inner).poll_read(cx, buf));
        if self.speaks_first {
            clear_now(&self.clears);
        }
        Poll::Ready(read)
    }
}

impl AsyncWrite for SeamStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let in_write = Arc::clone(&self.in_write);
        in_write.write(|| Pin::new(&mut self.inner).poll_write(cx, buf))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// The real ledger, and `scope clear` with each spend.
#[derive(Debug)]
struct ClearsScope {
    ledger: StateDirSpender,
    scope: ScopeSnapshot,
}

impl Spender for ClearsScope {
    fn spend(
        &self,
        pass: &Path,
        request: &SpendRequest,
        now: OffsetDateTime,
    ) -> Result<SpendOutcome, hallpass::Error> {
        self.scope.replace(Scope::default());
        self.ledger.spend(pass, request, now)
    }

    fn spend_charges(
        &self,
        pass: &Path,
        request: &SpendRequest,
        now: OffsetDateTime,
    ) -> Result<SpendOutcome, hallpass::Error> {
        self.scope.replace(Scope::default());
        self.ledger.spend_charges(pass, request, now)
    }
}

type Client = ReplayClient<ScriptedResolver, Seam>;

#[derive(Clone)]
struct Setup {
    scope: Scope,
    /// `config.toml` text: `[[rules]]` and `[[intercept.rules]]`.
    config: String,
    /// Imported before the engine starts (flows 1, 2, ...).
    imported: Vec<Flow>,
    /// bn-1wv04: the scope is cleared while the first request waits for its
    /// unit, so after its scope check.
    cleared_at_spend: bool,
    /// The proxy is a crawl job's listener.
    job: bool,
    /// The second look-up of the app takes this long.
    slow_lookup: Option<Duration>,
    /// The app begins its answer before it reads a request.
    speaks_first: bool,
}

impl Setup {
    fn new(scope: Scope, config: &str) -> Self {
        Self {
            scope,
            config: config.to_owned(),
            imported: Vec::new(),
            cleared_at_spend: false,
            job: false,
            slow_lookup: None,
            speaks_first: false,
        }
    }
}

/// What a scenario holds.
#[derive(Clone)]
struct Ctl {
    net: VirtualNet,
    client: Client,
    intercept: Intercept,
    clock: SharedClock,
    scope: ScopeSnapshot,
    allocator: Allocator,
    clears: ClearOnce,
    in_write: Arc<WriteSeam>,
}

impl Ctl {
    /// The scope is cleared during the next write to a peer.
    fn clear_in_the_write(&self) {
        self.in_write.arm(self.scope.clone(), Scope::default());
    }

    /// The scope is cleared once the next request has its connection.
    fn clear_once_connected(&self) {
        *self.clears.lock().expect("seam") = Some(self.scope.clone());
    }

    const fn queue(&self) -> &InterceptQueue {
        self.intercept.queue()
    }

    /// Waits (virtual time, bounded) until the queue holds a request.
    async fn held(&self, cx: &Cx) -> HeldFlow {
        for _ in 0..2000 {
            if let Some(paused) = self.queue().list().first() {
                return self.queue().get(paused.id).expect("held");
            }
            sleep(cx.now(), Duration::from_millis(5)).await;
        }
        panic!("no request was paused");
    }
}

/// One run: what the scenario saw, what the store holds, the net, the
/// ledger.
struct Ran {
    out: Vec<Got>,
    flows: Vec<Flow>,
    net: VirtualNet,
    ledger: u64,
    /// The job's counters, when the proxy was one's.
    job: Option<JobCounters>,
}

#[allow(
    clippy::too_many_lines,
    reason = "builds and tears down one engine side in start-up order, as engine.rs does"
)]
fn run_once<F, Fut>(seed: u64, setup: &Setup, scenario: F) -> Ran
where
    F: FnOnce(Cx, Ctl) -> Fut + std::marker::Send + 'static,
    Fut: Future<Output = Vec<Got>> + std::marker::Send + 'static,
{
    let (net, mut resolver) = world(setup.speaks_first);
    if let Some(slow) = setup.slow_lookup {
        let ip: IpAddr = APP_IP.parse().expect("ip");
        resolver = ScriptedResolver::new()
            .script(APP, [Step::answer([ip]), Step::answer([ip]).after(slow)]);
    }
    let resolver = Arc::new(resolver);
    let store = Store::start(setup.imported.clone());
    let dir = tempfile::tempdir().expect("tempdir");
    let clock = LabClock::default().shared();
    let pass = dir.path().join("engagement.pass.toml");
    std::fs::write(&pass, pass_text()).expect("write pass");
    std::fs::set_permissions(&pass, std::fs::Permissions::from_mode(0o600)).expect("chmod");
    let gate: Gate = load::open(
        Some(&PassLocation {
            path: pass.clone(),
            source: PassSource::Flag,
        }),
        GateSettings {
            relay: RelayPolicy::Block,
            required: false,
        },
        clock.clone(),
    );
    // As the engine does at start (engine.rs, bn-1xl slot).
    gate.scope().replace(setup.scope.clone());
    let stop = StopController::new(gate.clone(), clock.clone());
    let ledger = StateDirSpender(StateDir::new(dir.path().join("state").join("hallpass")));
    let spender: Arc<dyn Spender> = if setup.cleared_at_spend {
        Arc::new(ClearsScope {
            ledger,
            scope: gate.scope().clone(),
        })
    } else {
        Arc::new(ledger)
    };
    let allocator = Allocator::with(&gate, &stop, &clock, spender, SpendOn::Caller);
    let jobs = setup.job.then(|| {
        Jobs::new(JobsParts {
            stop: stop.clone(),
            window: Window::new(gate.clone(), stop.clone(), clock.clone(), TIME),
            allocator: allocator.clone(),
            clock: clock.clone(),
            gate: gate.clone(),
            scope: gate.scope().clone(),
            instance: "scope-suite-lab".to_owned(),
            limits: JobLimits::default(),
            records: MemoryRecords::new() as Arc<dyn JobRecords>,
            challenge_host_limit: 3,
            challenge_solve: true,
        })
    });
    let bus = EventBus::new(BusConfig::default(), Counters::shared());

    // The stages, read as `config.toml` and compiled as the engine does.
    let config =
        Config::parse_with(Path::new("config.toml"), &setup.config, SECTIONS).expect("config");
    let section: teapot_store::config::intercept::Intercept = config.section().expect("intercept");
    let intercept = Intercept::load(
        &section,
        gate.scope().clone(),
        clock.clone(),
        Some(bus.clone()),
    );
    let rules_section: teapot_store::config::rules::Rules = config.section().expect("rules");
    let approvals = teapot_engine::approval::ApprovalStore::new(dir.path().join("state"));
    let rules = Rules::load(
        &rules_section,
        &LoadContext {
            project_id: "scope-suite-lab",
            project_root: dir.path(),
            approvals: &approvals,
        },
    );
    // No Lua, no challenge tags and no other optional stage here.
    let stages = installed::stages(&Installed::new(
        RulesStage::new(rules, gate.scope().clone()),
        intercept.stage(),
    ));

    let clears = ClearOnce::default();
    let in_write = Arc::<WriteSeam>::default();
    let dialer = Arc::new(Seam {
        net: net.clone(),
        clears: Arc::clone(&clears),
        speaks_first: setup.speaks_first,
        in_write: Arc::clone(&in_write),
    });
    let listeners = OwnListeners::new(vec![addr(PROXY)]);
    let connector = RelayParts {
        shared: Some(listeners),
        ..RelayParts::new(Arc::new(gate.clone()), Vec::new())
    }
    .connector(
        &clock,
        &resolver,
        &dialer,
        &ConnSettings {
            upstream_timeout: TIME.connect,
            ..ConnSettings::new(Duration::from_secs(5), Duration::from_secs(60))
        },
    );
    let client = ReplayClient::new(ReplayParts {
        connector: Arc::new(connector),
        gate: gate.clone(),
        window: Window::new(gate.clone(), stop.clone(), clock.clone(), TIME),
        allocator: allocator.clone(),
        capture: Some(store.handle()),
        bus: bus.clone(),
        clock: clock.clone(),
        settings: ReplaySettings::new(TIME),
    });
    let ctl = Ctl {
        net: net.clone(),
        client,
        intercept,
        clock: clock.clone(),
        scope: gate.scope().clone(),
        allocator: allocator.clone(),
        clears,
        in_write,
    };

    let capture = Some(store.handle());
    let lab_net = net.clone();
    let gate = Arc::new(gate);
    let lab =
        Lab::new("scope suite")
            .workers(2)
            .max_steps(MAX_STEPS)
            .run(seed, move |cx| async move {
                let net = lab_net;
                let peers = net.start(&cx).expect("peers");
                let main = net.listen(addr(PROXY));
                let mut ctx = ConnContext {
                    capture,
                    bus,
                    minter: Arc::new(MinterSlot::default()),
                    relay: RelayTimeouts {
                        upstream_response: Duration::from_secs(11),
                        upstream_idle: Duration::from_secs(13),
                        capture_give_up: Duration::from_secs(30),
                    },
                    allocator,
                    stop: Some(stop),
                    ..ConnContext::new(
                        clock,
                        resolver,
                        dialer,
                        ConnSettings {
                            upstream_timeout: Duration::from_secs(9),
                            ..ConnSettings::new(Duration::from_secs(5), Duration::from_secs(120))
                        },
                    )
                }
                .with_relay(RelayParts::new(Arc::clone(&gate), vec![addr(PROXY)]));
                ctx.streaming.stages = stages;
                let job = match &jobs {
                    Some(jobs) => {
                        let spec = JobSpec::new("crawl", serde_json::json!({}));
                        let handle = jobs.start(&cx, spec).await.expect("job starts");
                        let traffic = JobTraffic::new(handle.job_ref(), Origin::Crawl);
                        ctx.job = Some(Arc::new(traffic));
                        Some(handle)
                    }
                    None => None,
                };
                let ctx = Arc::new(ctx);
                let shutdown = Arc::new(ShutdownController::new());
                let mut rx = shutdown.subscribe();
                let serve_ctx = Arc::clone(&ctx);
                let mut serve = cx
                    .spawn(move |scx| async move {
                        name_task(&scx, "serve");
                        let config = ServeConfig {
                            max_connections: 16,
                            shutdown_grace: Duration::from_secs(1),
                            regions: RegionMode::Shared,
                        };
                        let stats = Arc::new(ListenerStats::default());
                        let stop = async move { rx.wait().await };
                        listener::serve(
                            &scx,
                            main,
                            Arc::new(Dispatcher),
                            serve_ctx,
                            config,
                            stats,
                            stop,
                        )
                        .await
                    })
                    .expect("spawn serve");
                let out = scenario(cx.clone(), ctl).await;
                sleep(cx.now(), Duration::from_millis(50)).await;
                shutdown.shutdown();
                let report = serve.join(&cx).await.expect("serve task").expect("serve");
                assert!(report.quiescent, "{report:?}");
                let job = job.map(|job| job.finish(serde_json::json!({})).counters);
                drop(ctx);
                peers.stop(&cx).await;
                (out, job)
            });
    let (out, job) = lab.output;
    let ledger = teapot_lab::ledger::spent(&pass, COUNTER).unwrap_or(0);
    let flows = store.flows();
    drop(dir);
    Ran {
        out,
        flows,
        net,
        ledger,
        job,
    }
}

/// Runs the case once per seed of [`SEEDS`] and asserts every run saw,
/// sent and recorded the same; returns every run.
fn run<F, Fut>(setup: &Setup, scenario: F) -> Vec<Ran>
where
    F: Fn(Cx, Ctl) -> Fut + Clone + std::marker::Send + 'static,
    Fut: Future<Output = Vec<Got>> + std::marker::Send + 'static,
{
    let runs: Vec<Ran> = SEEDS
        .iter()
        .map(|&seed| run_once(seed, setup, scenario.clone()))
        .collect();
    let first = Observed::of(&runs[0]);
    for (ran, seed) in runs.iter().zip(SEEDS).skip(1) {
        assert_eq!(Observed::of(ran), first, "seed {seed:#x} differs");
    }
    runs
}

// ---- what a run is compared on -------------------------------------------------------------

/// What a scenario saw, as plain data.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Got {
    /// The proxy's reply to the client.
    Reply {
        status: u16,
        code: Option<String>,
        body: String,
    },
    /// The client got no reply.
    NoReply,
    /// The intercept's check of an edit, before it is resumed: `None` when
    /// it would be sent, else the refusal's code and fix.
    Check(Option<(String, Option<String>)>),
    /// A command's send went out: each hop's status and destination host,
    /// and a refused redirect hop.
    Sent {
        hops: Vec<(Option<u16>, String, Option<FlowId>)>,
        follow_refused: Option<Refused>,
    },
    /// A command's send was refused.
    Refused(Refused),
}

/// A command's refusal as the CLI prints it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Refused {
    /// The process exit code.
    code: i64,
    reason: String,
    message: String,
    fix: Option<String>,
    /// The commands of the `next` advice.
    next: Vec<String>,
}

impl Refused {
    fn of(error: &SendError) -> Self {
        let command = CommandError::from(error);
        assert_eq!(command.exit(), Exit::Refused, "{error}");
        let json = serde_json::to_value(command.to_envelope()).expect("json");
        Self {
            code: json["error"]["code"].as_i64().expect("code"),
            reason: command.reason().to_owned(),
            message: command.message().to_owned(),
            fix: command.fix().map(str::to_owned),
            next: json["advice"]
                .as_array()
                .into_iter()
                .flatten()
                .filter(|a| a["type"] == "next")
                .filter_map(|a| a["command"].as_str().map(str::to_owned))
                .collect(),
        }
    }
}

impl Got {
    fn of(result: Result<Replayed, SendError>) -> Self {
        match result {
            Ok(replayed) => Self::Sent {
                hops: replayed
                    .hops
                    .iter()
                    .map(|h| (h.status, h.destination.host.clone(), h.flow))
                    .collect(),
                follow_refused: replayed.follow_refused.as_ref().map(Refused::of),
            },
            Err(error) => Self::Refused(Refused::of(&error)),
        }
    }

    fn check(result: Result<(), CheckError>) -> Self {
        Self::Check(match result {
            Ok(()) => None,
            Err(CheckError::Refused(refusal)) => Some((
                refusal.code.to_string(),
                refusal.fix.as_deref().map(str::to_owned),
            )),
            Err(other) => panic!("not a refusal: {other:?}"),
        })
    }
}

/// A stored flow, as compared across seeds.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Stored {
    id: FlowId,
    origin: Origin,
    provenance: Provenance,
    state: FlowState,
    parent: Option<FlowId>,
    destination: Option<String>,
    tags: Vec<String>,
    /// Whether a request as written was recorded.
    sent: bool,
}

/// One request a peer read.
type Seen = (String, String, Option<String>, Vec<u8>, Vec<u8>);

/// Everything a run is compared on across seeds.
#[derive(Debug, PartialEq, Eq)]
struct Observed {
    out: Vec<Got>,
    dials: Vec<SocketAddr>,
    peers: Vec<(SocketAddr, Vec<Seen>)>,
    flows: Vec<Stored>,
    ledger: u64,
}

impl Observed {
    fn of(ran: &Ran) -> Self {
        Self {
            out: ran.out.clone(),
            dials: ran.net.dials().iter().map(|d| d.addr).collect(),
            peers: PEERS
                .iter()
                .map(|ip| {
                    let at = sock(ip, 80);
                    let seen = ran
                        .net
                        .handle(at)
                        .requests()
                        .into_iter()
                        .map(|r| (r.method, r.target, r.host, r.head, r.body))
                        .collect();
                    (at, seen)
                })
                .collect(),
            flows: ran.flows.iter().map(stored).collect(),
            ledger: ran.ledger,
        }
    }
}

fn stored(flow: &Flow) -> Stored {
    Stored {
        id: flow.id,
        origin: flow.origin,
        provenance: flow.provenance,
        state: flow.state,
        parent: flow.parent,
        destination: flow.destination.as_ref().map(|d| d.host.clone()),
        tags: flow
            .annotations
            .tags
            .iter()
            .map(ToString::to_string)
            .collect(),
        sent: flow.request_sent.is_some(),
    }
}

fn has_tag(flow: &Flow, tag: &str) -> bool {
    flow.annotations.tags.contains(tag)
}

// ---- the client side --------------------------------------------------------------------------

async fn read_reply<S: AsyncRead + Unpin>(stream: &mut S) -> Got {
    let mut got = Vec::new();
    let mut buf = [0_u8; 2048];
    let end = loop {
        if let Some(end) = got.windows(4).position(|w| w == b"\r\n\r\n") {
            break end + 4;
        }
        match stream.read(&mut buf).await {
            Ok(0) | Err(_) => return Got::NoReply,
            Ok(n) => got.extend_from_slice(&buf[..n]),
        }
    };
    let head = String::from_utf8_lossy(&got[..end]).into_owned();
    let status = head
        .split(' ')
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let length = head
        .lines()
        .find_map(|l| {
            let (n, v) = l.split_once(':')?;
            n.eq_ignore_ascii_case("content-length")
                .then(|| v.trim().parse::<usize>().ok())
                .flatten()
        })
        .unwrap_or(0);
    let mut body = got[end..].to_vec();
    while body.len() < length {
        match stream.read(&mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(n) => body.extend_from_slice(&buf[..n]),
        }
    }
    let body = String::from_utf8_lossy(&body).into_owned();
    let code = body
        .lines()
        .find_map(|l| l.strip_prefix("code: "))
        .map(str::to_owned);
    Got::Reply { status, code, body }
}

fn get(target: &str, host: &str) -> Vec<u8> {
    format!("GET {target} HTTP/1.1\r\nHost: {host}\r\n\r\n").into_bytes()
}

fn post(host: &str, body: &str) -> Vec<u8> {
    format!(
        "POST /submit HTTP/1.1\r\nHost: {host}\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

async fn open_and_send(ctl: &Ctl, bytes: &[u8]) -> NetStream {
    let mut c = ctl.net.client(addr(PROXY)).expect("client");
    c.write_all(bytes).await.expect("write");
    c
}

/// A request through the proxy and its reply.
async fn through_proxy(ctl: &Ctl, bytes: &[u8]) -> Got {
    let mut c = open_and_send(ctl, bytes).await;
    read_reply(&mut c).await
}

/// A request through the proxy, paused by the intercept, checked and resumed
/// with `edit` applied to it: the check, then the reply.
async fn resume_edited(
    cx: &Cx,
    ctl: &Ctl,
    bytes: &[u8],
    edit: impl FnOnce(&HeldFlow) -> RequestChange,
) -> [Got; 2] {
    let mut c = open_and_send(ctl, bytes).await;
    let held = ctl.held(cx).await;
    let change = edit(&held);
    let checked = Got::check(ctl.intercept.check_edit(held.id, &change));
    ctl.queue()
        .resume(held.id, Decision::Request(Box::new(change)))
        .expect("resume");
    [checked, read_reply(&mut c).await]
}

/// The held request with `Host` set to `host`.
fn rehost(host: &'static str) -> impl FnOnce(&HeldFlow) -> RequestChange {
    move |held| {
        let mut request = held.snapshot.request.clone();
        request.headers.set(b"Host", host.as_bytes().to_vec());
        RequestChange {
            request,
            body: held.snapshot.request_body.clone(),
            destination: None,
        }
    }
}

/// The held request with another body.
fn rebody(body: &'static str) -> impl FnOnce(&HeldFlow) -> RequestChange {
    move |held| RequestChange {
        request: held.snapshot.request.clone(),
        body: Some(body.as_bytes().to_vec()),
        destination: None,
    }
}

fn request(method: &str, target: &str, host: &str) -> Request {
    let mut headers = Headers::default();
    headers.push("Host", host);
    Request {
        line: Some(RequestLine {
            method: WireBytes::from(method),
            target: WireBytes::from(target),
            version: HttpVersion::Http11,
        }),
        headers,
        body: None::<Body>,
        trailers: None,
        raw_head: WireBytes(
            format!("{method} {target} HTTP/1.1\r\nHost: {host}\r\n\r\n").into_bytes(),
        ),
        anomalies: Vec::new(),
        timing: Timing::starting(OffsetDateTime::UNIX_EPOCH),
    }
}

/// `flows replay` of a request to `to`.
fn replay(req: Request, to: &str, parent: Option<FlowId>) -> Replay {
    Replay::replay(
        Message::Request {
            request: Box::new(req),
            body: None,
        },
        http(to),
        parent,
    )
}

/// `flows replay --raw` (`--as-sent`, `--raw-file`): the bytes, to `to`.
fn replay_raw(bytes: &[u8], to: &str) -> Replay {
    Replay::replay(Message::Raw(bytes.to_vec()), http(to), None)
}

/// `requests send` as its handler builds it (bn-2tc): origin `replay`, no
/// parent, work kind `send`.
fn requests_send(message: Message, to: &str) -> Replay {
    let mut send = Replay::replay(message, http(to), None);
    send.origin = Origin::Replay;
    send.kind = WorkKind::Send;
    "requests send".clone_into(&mut send.label);
    send
}

/// `requests send GET http://<url_host>/ --header "Host: <host>"`.
fn send_get(url_host: &str, host: &str) -> Replay {
    let mut req = request("GET", "/", url_host);
    req.headers.set(b"Host", host.as_bytes().to_vec());
    requests_send(
        Message::Request {
            request: Box::new(req),
            body: None,
        },
        url_host,
    )
}

// ---- assertions ----------------------------------------------------------------------------------

/// Exit 4, `out-of-scope`, the exact fix in `fix` and in the `next` advice.
#[track_caller]
fn assert_command_refused(got: &Got, fix: &str) {
    let Got::Refused(refused) = got else {
        panic!("not refused: {got:?}");
    };
    assert_eq!(refused.code, 4, "{refused:?}");
    assert_eq!(refused.reason, "out-of-scope", "{refused:?}");
    assert_eq!(refused.fix.as_deref(), Some(fix), "{refused:?}");
    assert!(refused.next.iter().any(|c| c == fix), "{refused:?}");
}

/// The proxy's local 403: code `out-of-scope` and the exact fix.
#[track_caller]
fn assert_proxy_refused(got: &Got, fix: &str) {
    let Got::Reply { status, code, body } = got else {
        panic!("no reply: {got:?}");
    };
    assert_eq!(*status, 403, "{body}");
    assert_eq!(code.as_deref(), Some("out-of-scope"), "{body}");
    assert!(body.contains(fix), "no `{fix}`: {body}");
}

/// The intercept's check refused the edit with the exact fix.
#[track_caller]
fn assert_check_refused(got: &Got, fix: &str) {
    assert_eq!(
        got,
        &Got::Check(Some(("out-of-scope".to_owned(), Some(fix.to_owned())))),
    );
}

#[track_caller]
fn assert_reply(got: &Got, want: u16, want_body: &str) {
    let Got::Reply { status, body, .. } = got else {
        panic!("no reply: {got:?}");
    };
    assert_eq!((*status, body.as_str()), (want, want_body), "{got:?}");
}

/// Every run of the loop: no connection attempt and zero bytes at every
/// peer.
#[track_caller]
fn assert_no_peer(runs: &[Ran]) {
    for ran in runs {
        ran.net.assert_no_peer_reached();
    }
}

fn dials(ran: &Ran) -> Vec<SocketAddr> {
    ran.net.dials().iter().map(|d| d.addr).collect()
}

/// Where a proxy refusal was decided. Both are kept in one shape (bn-1vub):
/// state `error` with `refused (out-of-scope)`, nothing written; a rule
/// refusal also has the rule-refused tag and the local 403 as the response sent.
#[derive(Debug, Clone, Copy)]
enum RefusedBy {
    /// The gate on the final request (intercept edits).
    Gate,
    /// The rules stage, before anything is sent.
    Rule,
}

/// A flow the proxy refused for scope: kept, nothing written upstream for
/// it, with `provenance`.
#[track_caller]
fn assert_refused_flow(flow: &Flow, provenance: Provenance, by: RefusedBy) {
    assert_eq!(flow.origin, Origin::Proxy, "{flow:?}");
    assert_eq!(flow.provenance, provenance, "{flow:?}");
    assert_eq!(flow.request_sent, None, "nothing was written");
    assert_eq!(flow.state, FlowState::Error, "{flow:?}");
    assert!(
        flow.error
            .as_deref()
            .is_some_and(|e| e.contains("refused (out-of-scope)")),
        "{:?}",
        flow.error
    );
    if matches!(by, RefusedBy::Rule) {
        assert!(has_tag(flow, RULE_REFUSED_TAG), "{:?}", flow.annotations);
        assert_eq!(
            flow.response_sent
                .as_ref()
                .and_then(teapot_core::flow::Response::status),
            Some(403),
            "{flow:?}"
        );
    }
}

// ---- replay -------------------------------------------------------------------------------------------

#[test]
fn a_replay_out_of_scope_exits_4_reaches_no_peer_and_stores_nothing() {
    // Also: replay.rs `every_check_refuses_in_order_and_no_refusal_reaches_a_peer`
    // (with an empty scope), CLI replay.rs `replay_through_a_running_engine`.
    let runs = run(&Setup::new(scope(&[APP]), ""), |cx, ctl| async move {
        vec![Got::of(
            ctl.client
                .send(&cx, &replay(request("GET", "/", THIRD), THIRD, None))
                .await,
        )]
    });
    assert_no_peer(&runs);
    assert_command_refused(&runs[0].out[0], ADD_THIRD);
    assert!(runs[0].flows.is_empty(), "no flow without a byte written");
    assert_eq!(runs[0].ledger, 0);
}

#[test]
fn a_replay_in_scope_is_sent_and_stored_as_originated_replay() {
    let runs = run(&Setup::new(scope(&[APP]), ""), |cx, ctl| async move {
        vec![Got::of(
            ctl.client
                .send(&cx, &replay(request("GET", "/r", APP), APP, None))
                .await,
        )]
    });
    let ran = &runs[0];
    assert_eq!(dials(ran), [sock(APP_IP, 80)]);
    let flow = &ran.flows[0];
    assert_eq!(
        ran.out,
        [Got::Sent {
            hops: vec![(Some(200), APP.to_owned(), Some(flow.id))],
            follow_refused: None
        }]
    );
    assert_eq!(
        (flow.origin, flow.provenance, flow.state),
        (Origin::Replay, Provenance::Originated, FlowState::Complete)
    );
}

#[test]
fn a_raw_replay_whose_only_host_is_out_of_scope_exits_4_and_reaches_no_peer() {
    // The destination is in scope; the bytes name another host, in the
    // `Host` header or in an absolute-form target. replay.rs
    // `raw_bytes_are_written_exactly_and_a_noncanonical_host_is_tagged` has
    // a second `Host` smuggled behind an in-scope one.
    let runs = run(&Setup::new(scope(&[APP]), ""), |cx, ctl| async move {
        let mut out = Vec::new();
        for bytes in [
            &b"GET / HTTP/1.1\r\nHost: third.example.net\r\n\r\n"[..],
            b"GET http://third.example.net/ HTTP/1.1\r\nHost: app.example.test\r\n\r\n",
        ] {
            out.push(Got::of(ctl.client.send(&cx, &replay_raw(bytes, APP)).await));
            out.push(Got::of(
                ctl.client
                    .send(&cx, &requests_send(Message::Raw(bytes.to_vec()), APP))
                    .await,
            ));
        }
        out
    });
    assert_no_peer(&runs);
    for got in &runs[0].out {
        assert_command_refused(got, ADD_THIRD);
    }
    assert_eq!(runs[0].flows.len(), 0, "no flow without a byte written");
}

#[test]
fn a_raw_send_in_scope_is_written_exactly_and_stored_as_originated() {
    let exact: &[u8] = b"GET /raw HTTP/1.1\r\nHost: app.example.test\r\nX-Odd :  kept\r\n\r\n";
    let runs = run(&Setup::new(scope(&[APP]), ""), move |cx, ctl| async move {
        vec![
            Got::of(ctl.client.send(&cx, &replay_raw(exact, APP)).await),
            Got::of(
                ctl.client
                    .send(&cx, &requests_send(Message::Raw(exact.to_vec()), APP))
                    .await,
            ),
        ]
    });
    let ran = &runs[0];
    let seen = ran.net.handle(sock(APP_IP, 80)).requests();
    assert_eq!(seen.len(), 2);
    for (seen, flow) in seen.iter().zip(&ran.flows) {
        assert_eq!(seen.head, exact, "written exactly");
        assert_eq!(
            (flow.origin, flow.provenance),
            (Origin::Replay, Provenance::Originated)
        );
        assert_eq!(
            flow.request_sent.as_ref().map(|r| r.raw_head.0.as_slice()),
            Some(exact)
        );
    }
}

// ---- the path of an OPTIONS (th-27kz8k) -----------------------------------------------------------------

/// `OPTIONS http://host` goes out as the server-wide `OPTIONS *`, so an entry
/// for one path does not admit it, edited by a rule or sent raw; every other
/// target keeps its path.
#[test]
fn an_options_without_a_path_is_judged_as_the_server_wide_request_it_becomes() {
    const RULE: &str = r#"
[[rules]]
name = "every"
kind = "set-header"
filter = "host:app.example.test"
header = "X-Debug"
value = "1"
"#;
    // The request line of a proxy's client, and what the server gets.
    const CASES: [(&str, &str); 6] = [
        ("OPTIONS http://app.example.test", "OPTIONS * "),
        ("OPTIONS http://app.example.test/", "OPTIONS / "),
        ("OPTIONS http://app.example.test?x", "OPTIONS /?x "),
        ("GET http://app.example.test", "GET / "),
        ("GET http://app.example.test/", "GET / "),
        ("GET http://app.example.test?x", "GET /?x "),
    ];
    const RAW: &str = "OPTIONS http://app.example.test HTTP/1.1\r\nHost: app.example.test\r\n\r\n";
    let mut root = Scope::default();
    let entry = ScopeEntry::parse(APP).and_then(|entry| entry.with_path("/"));
    assert_eq!(root.add(entry.expect("entry")), Ok(true));
    for (scope, server_wide) in [(root, false), (scope(&[APP]), true)] {
        let runs = run(&Setup::new(scope, RULE), |cx, ctl| async move {
            let mut out = Vec::new();
            for (line, _) in CASES {
                let wire = format!("{line} HTTP/1.1\r\nHost: {APP}\r\n\r\n");
                out.push(through_proxy(&ctl, wire.as_bytes()).await);
            }
            out.push(Got::of(
                ctl.client.send(&cx, &replay_raw(RAW.as_bytes(), APP)).await,
            ));
            out
        });
        let ran = &runs[0];
        let seen: Vec<String> = ran
            .net
            .handle(sock(APP_IP, 80))
            .requests()
            .iter()
            .map(|seen| {
                let head = String::from_utf8_lossy(&seen.head);
                head.split("HTTP/1.1").next().unwrap_or_default().to_owned()
            })
            .collect();
        let mut want: Vec<&str> = CASES.iter().map(|(_, sent)| *sent).collect();
        if server_wide {
            want.push("OPTIONS http://app.example.test ");
        } else {
            want.remove(0);
        }
        assert_eq!(seen, want, "server-wide allowed: {server_wide}");
        for (got, (line, _)) in ran.out.iter().zip(CASES) {
            let refused = !server_wide && line == CASES[0].0;
            let status = if refused { 403 } else { 200 };
            assert!(
                matches!(got, Got::Reply { status: s, .. } if *s == status),
                "{line}: {got:?}"
            );
        }
    }
}

// ---- requests send -----------------------------------------------------------------------------------

#[test]
fn requests_send_out_of_scope_by_url_or_by_host_header_exits_4_and_reaches_no_peer() {
    // CLI requests.rs has both through the binary
    // (`an_out_of_scope_host_inside_raw_bytes_is_refused_and_nothing_is_sent`);
    // here the send is built as the handler builds it, in the lab.
    let runs = run(&Setup::new(scope(&[APP]), ""), |cx, ctl| async move {
        vec![
            Got::of(ctl.client.send(&cx, &send_get(THIRD, THIRD)).await),
            Got::of(ctl.client.send(&cx, &send_get(APP, THIRD)).await),
        ]
    });
    assert_no_peer(&runs);
    for got in &runs[0].out {
        assert_command_refused(got, ADD_THIRD);
    }
    assert_eq!(runs[0].flows.len(), 0, "no flow without a byte written");
}

#[test]
fn requests_send_in_scope_is_sent_with_no_parent_and_stored_as_originated() {
    let runs = run(&Setup::new(scope(&[APP]), ""), |cx, ctl| async move {
        vec![Got::of(ctl.client.send(&cx, &send_get(APP, APP)).await)]
    });
    let ran = &runs[0];
    assert_eq!(dials(ran), [sock(APP_IP, 80)]);
    let flow = &ran.flows[0];
    assert_eq!(
        (flow.origin, flow.provenance, flow.parent),
        (Origin::Replay, Provenance::Originated, None)
    );
    assert_eq!(
        ran.net.handle(sock(APP_IP, 80)).requests()[0]
            .host
            .as_deref(),
        Some(APP)
    );
}

// ---- an imported HAR flow replayed -------------------------------------------------------------------

/// The HAR's flows, read as `flows import` reads them.
fn imported() -> Vec<Flow> {
    let parsed = har::parse_bytes(
        har_text().as_bytes(),
        &ImportLimits::default(),
        OffsetDateTime::UNIX_EPOCH,
    )
    .expect("har");
    assert_eq!((parsed.flows.len(), parsed.skipped_total), (2, 0));
    parsed.flows
}

/// `flows replay <id>` of an imported flow, as its handler builds it
/// (bn-21q): the stored request, unedited, to the stored destination.
async fn replay_stored(cx: &Cx, ctl: &Ctl, flow: Flow) -> Got {
    let to = flow.destination.clone().expect("destination");
    // The HAR's entries are GETs with no body.
    assert!(flow.request.body.is_none(), "{:?}", flow.request.body);
    let send = Replay::replay(
        Message::Request {
            request: Box::new(flow.request.clone()),
            body: None,
        },
        to,
        Some(flow.id),
    );
    Got::of(ctl.client.send(cx, &send).await)
}

/// The imported flow `id`, read back from the store as the replay handler
/// reads it.
fn stored_import(setup: &Setup, id: u64) -> Flow {
    let store = Store::start(setup.imported.clone());
    let flow = store.reader().get(FlowId(id)).expect("read").expect("flow");
    drop(store.flows());
    flow
}

#[test]
fn an_imported_har_flow_replayed_out_of_scope_exits_4_and_reaches_no_peer() {
    let setup = Setup {
        imported: imported(),
        ..Setup::new(scope(&[APP]), "")
    };
    let third = stored_import(&setup, 2);
    assert_eq!(
        third.destination.as_ref().map(|d| d.host.as_str()),
        Some(THIRD)
    );
    let runs = run(&setup, move |cx, ctl| {
        let third = third.clone();
        async move { vec![replay_stored(&cx, &ctl, third).await] }
    });
    assert_no_peer(&runs);
    assert_command_refused(&runs[0].out[0], ADD_THIRD);
    // Only the two imported flows: origin `import`, provenance `originated`
    // (plan 6.5: what teapot did not relay is originated).
    let flows = &runs[0].flows;
    assert_eq!(flows.len(), 2, "{flows:?}");
    for flow in flows {
        assert_eq!(
            (flow.origin, flow.provenance),
            (Origin::Import, Provenance::Originated),
            "{flow:?}"
        );
    }
}

#[test]
fn an_imported_har_flow_replayed_in_scope_is_sent_with_the_import_as_parent() {
    let setup = Setup {
        imported: imported(),
        ..Setup::new(scope(&[APP]), "")
    };
    let app = stored_import(&setup, 1);
    let runs = run(&setup, move |cx, ctl| {
        let app = app.clone();
        async move { vec![replay_stored(&cx, &ctl, app).await] }
    });
    let ran = &runs[0];
    assert_eq!(dials(ran), [sock(APP_IP, 80)]);
    let seen = ran.net.handle(sock(APP_IP, 80)).requests();
    assert_eq!(seen.len(), 1);
    assert_eq!(
        (
            seen[0].method.as_str(),
            seen[0].target.as_str(),
            seen[0].host.as_deref()
        ),
        ("GET", "/har?x=1", Some(APP))
    );
    let flow = &ran.flows[2];
    assert_eq!(
        (flow.origin, flow.provenance, flow.parent, flow.state),
        (
            Origin::Replay,
            Provenance::Originated,
            Some(FlowId(1)),
            FlowState::Complete
        )
    );
}

// ---- a redirect followed off scope --------------------------------------------------------------------

#[test]
fn a_redirect_followed_off_scope_is_refused_at_the_hop_and_the_redirect_kept() {
    // Also: replay.rs `a_redirect_off_scope_during_a_replay_is_refused_and_the_redirect_kept`,
    // CLI requests.rs `a_redirect_is_followed_only_when_asked_and_each_hop_is_checked`.
    let runs = run(&Setup::new(scope(&[REDIR]), ""), |cx, ctl| async move {
        let mut send = send_get(REDIR, REDIR);
        send.follow = 3;
        vec![Got::of(ctl.client.send(&cx, &send).await)]
    });
    for ran in &runs {
        ran.net.assert_untouched(sock(THIRD_IP, 80));
    }
    let ran = &runs[0];
    assert_eq!(dials(ran), [sock(REDIR_IP, 80)]);
    let Got::Sent {
        hops,
        follow_refused,
    } = &ran.out[0]
    else {
        panic!("{:?}", ran.out);
    };
    assert_eq!(hops.len(), 1);
    assert_eq!(hops[0].0, Some(302));
    let refused = follow_refused.as_ref().expect("the hop refused");
    assert_command_refused(&Got::Refused(refused.clone()), ADD_THIRD);
    assert_eq!(ran.flows.len(), 1, "the redirect's flow, none for the hop");
    assert_eq!(
        (ran.flows[0].provenance, ran.flows[0].state),
        (Provenance::Originated, FlowState::Complete)
    );
}

#[test]
fn a_redirect_followed_in_scope_is_a_new_originated_flow_whose_parent_is_the_redirect() {
    let runs = run(
        &Setup::new(scope(&[REDIR, THIRD]), ""),
        |cx, ctl| async move {
            let mut send = send_get(REDIR, REDIR);
            send.follow = 3;
            vec![Got::of(ctl.client.send(&cx, &send).await)]
        },
    );
    let ran = &runs[0];
    assert_eq!(dials(ran), [sock(REDIR_IP, 80), sock(THIRD_IP, 80)]);
    let (first, second) = (&ran.flows[0], &ran.flows[1]);
    assert_eq!(second.parent, Some(first.id));
    for flow in [first, second] {
        assert_eq!(flow.provenance, Provenance::Originated, "{flow:?}");
    }
}

// ---- the intercept --------------------------------------------------------------------------------------

const PAUSE_APP: &str = r#"
[[intercept.rules]]
name = "app"
filter = "host:app.example.test"
"#;

const PAUSE_THIRD: &str = r#"
[[intercept.rules]]
name = "third"
filter = "host:third.example.net"
"#;

#[test]
fn an_intercept_resumed_with_an_out_of_scope_host_is_refused_and_stored_as_originated() {
    // Also: intercept.rs
    // `resume_with_an_edit_to_an_out_of_scope_host_is_refused_with_a_403_and_reaches_no_peer`.
    let runs = run(
        &Setup::new(scope(&[APP]), PAUSE_APP),
        |cx, ctl| async move {
            resume_edited(&cx, &ctl, &get("/", APP), rehost(THIRD))
                .await
                .to_vec()
        },
    );
    assert_no_peer(&runs);
    let ran = &runs[0];
    assert_check_refused(&ran.out[0], RESUME_HELP);
    assert_proxy_refused(&ran.out[1], ADD_THIRD);
    let flow = &ran.flows[0];
    assert_refused_flow(flow, Provenance::Originated, RefusedBy::Gate);
    assert!(has_tag(flow, EDITED_TAG));
    assert!(!has_tag(flow, EDITED_DESTINATION_TAG));
}

#[test]
fn an_intercept_resumed_with_an_in_scope_host_stays_on_its_destination() {
    let runs = run(
        &Setup::new(scope(&[APP, STAGING]), PAUSE_APP),
        |cx, ctl| async move {
            resume_edited(&cx, &ctl, &get("/", APP), rehost(STAGING))
                .await
                .to_vec()
        },
    );
    let ran = &runs[0];
    assert_eq!(ran.out[0], Got::Check(None));
    assert_reply(&ran.out[1], 200, "ok");
    assert_eq!(dials(ran), [sock(APP_IP, 80)]);
    assert_eq!(
        ran.net.handle(sock(APP_IP, 80)).requests()[0]
            .host
            .as_deref(),
        Some(STAGING)
    );
    let flow = &ran.flows[0];
    assert_eq!(flow.provenance, Provenance::Originated);
    assert!(has_tag(flow, EDITED_TAG));
    assert!(!has_tag(flow, EDITED_DESTINATION_TAG));
}

#[test]
fn an_intercept_resumed_with_a_new_body_to_an_out_of_scope_host_is_refused() {
    // Relayed, the request would go: the third party is on the pass and
    // relayed traffic is not scope-bound. Edited, it is teapot's.
    let runs = run(
        &Setup::new(scope(&[APP]), PAUSE_THIRD),
        |cx, ctl| async move {
            resume_edited(&cx, &ctl, &post(THIRD, "a=1"), rebody("a=2"))
                .await
                .to_vec()
        },
    );
    assert_no_peer(&runs);
    let ran = &runs[0];
    assert_check_refused(&ran.out[0], ADD_THIRD);
    assert_proxy_refused(&ran.out[1], ADD_THIRD);
    let flow = &ran.flows[0];
    assert_refused_flow(flow, Provenance::Originated, RefusedBy::Gate);
    assert!(has_tag(flow, EDITED_TAG) && has_tag(flow, EDITED_CONTENT_TAG));
    assert!(!has_tag(flow, EDITED_DESTINATION_TAG));
}

#[test]
fn an_intercept_resumed_with_a_new_body_in_scope_is_sent_as_originated() {
    let runs = run(
        &Setup::new(scope(&[APP, THIRD]), PAUSE_THIRD),
        |cx, ctl| async move {
            resume_edited(&cx, &ctl, &post(THIRD, "a=1"), rebody("a=22"))
                .await
                .to_vec()
        },
    );
    let ran = &runs[0];
    assert_eq!(ran.out[0], Got::Check(None));
    assert_reply(&ran.out[1], 200, "ok");
    let seen = ran.net.handle(sock(THIRD_IP, 80)).requests();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].body, b"a=22");
    let flow = &ran.flows[0];
    assert_eq!(flow.provenance, Provenance::Originated);
    assert!(has_tag(flow, EDITED_CONTENT_TAG));
}

#[test]
fn an_unedited_intercept_resume_to_an_out_of_scope_host_is_relayed_untouched() {
    // Scope does not bind relayed traffic; resuming unchanged changes
    // nothing. scope_gate.rs has it with a stand-in stage, intercept.rs in
    // scope.
    let runs = run(
        &Setup::new(scope(&[APP]), PAUSE_THIRD),
        |cx, ctl| async move {
            let mut c = open_and_send(&ctl, &post(THIRD, "a=1")).await;
            let held = ctl.held(&cx).await;
            ctl.queue()
                .resume(held.id, Decision::Forward)
                .expect("resume");
            vec![read_reply(&mut c).await]
        },
    );
    let ran = &runs[0];
    assert_reply(&ran.out[0], 200, "ok");
    assert_eq!(dials(ran), [sock(THIRD_IP, 80)]);
    let seen = ran.net.handle(sock(THIRD_IP, 80)).requests();
    assert_eq!(seen[0].head, &post(THIRD, "a=1")[..seen[0].head.len()]);
    assert_eq!(seen[0].body, b"a=1");
    let flow = &ran.flows[0];
    assert_eq!(
        (flow.origin, flow.provenance, flow.state),
        (Origin::Proxy, Provenance::Relayed, FlowState::Complete)
    );
    assert!(!has_tag(flow, EDITED_TAG), "{:?}", flow.annotations);
    assert_eq!(ran.ledger, 0, "relayed traffic spends nothing");
}

// ---- rules ----------------------------------------------------------------------------------------------

#[test]
fn a_set_header_rule_on_out_of_scope_traffic_is_refused_and_stored() {
    // Also: rules.rs
    // `a_filtered_rule_matching_out_of_scope_traffic_is_refused_naming_rule_host_and_fix`;
    // here with the stored provenance.
    let rules = r#"
[[rules]]
name = "every-get"
kind = "set-header"
filter = "method:GET"
header = "X-Debug"
value = "1"
"#;
    let runs = run(&Setup::new(scope(&[APP]), rules), |_cx, ctl| async move {
        vec![through_proxy(&ctl, &get("/", THIRD)).await]
    });
    assert_no_peer(&runs);
    let ran = &runs[0];
    assert_proxy_refused(&ran.out[0], ADD_THIRD);
    let flow = &ran.flows[0];
    // The rule's edit makes it teapot's request (plan 6.5), refused before
    // anything is written.
    assert_refused_flow(flow, Provenance::Originated, RefusedBy::Rule);
    assert!(has_tag(flow, EDITED_CONTENT_TAG) && has_tag(flow, "rule:every-get"));
}

#[test]
fn a_set_header_rule_in_scope_edits_and_sends_as_originated() {
    let rules = r#"
[[rules]]
name = "every-get"
kind = "set-header"
filter = "method:GET"
header = "X-Debug"
value = "1"
"#;
    let runs = run(&Setup::new(scope(&[APP]), rules), |_cx, ctl| async move {
        vec![through_proxy(&ctl, &get("/", APP)).await]
    });
    let ran = &runs[0];
    assert_reply(&ran.out[0], 200, "ok");
    let seen = ran.net.handle(sock(APP_IP, 80)).requests();
    assert!(
        String::from_utf8_lossy(&seen[0].head).contains("X-Debug: 1\r\n"),
        "{seen:?}"
    );
    let flow = &ran.flows[0];
    assert_eq!(flow.provenance, Provenance::Originated);
    assert!(has_tag(flow, EDITED_CONTENT_TAG));
}

#[test]
fn a_host_changing_header_rule_to_an_out_of_scope_host_is_refused() {
    // A `Host` rule moves the request (notes/m2-rules.md): a new request to
    // the new host, which is out of scope.
    let rules = r#"
[[rules]]
name = "rehost"
kind = "set-header"
filter = "host:app.example.test"
header = "Host"
value = "third.example.net"
"#;
    let runs = run(&Setup::new(scope(&[APP]), rules), |_cx, ctl| async move {
        vec![through_proxy(&ctl, &get("/", APP)).await]
    });
    assert_no_peer(&runs);
    let ran = &runs[0];
    assert_proxy_refused(&ran.out[0], ADD_THIRD);
    let flow = &ran.flows[0];
    assert_refused_flow(flow, Provenance::Originated, RefusedBy::Rule);
    assert!(
        has_tag(flow, EDITED_DESTINATION_TAG),
        "{:?}",
        flow.annotations
    );
    assert_eq!(ran.ledger, 0);
}

#[test]
fn a_host_changing_header_rule_in_scope_sends_to_the_new_host() {
    let rules = r#"
[[rules]]
name = "rehost"
kind = "set-header"
filter = "host:app.example.test"
header = "Host"
value = "staging.example.test"
"#;
    let runs = run(
        &Setup::new(scope(&[APP, STAGING]), rules),
        |_cx, ctl| async move { vec![through_proxy(&ctl, &get("/", APP)).await] },
    );
    let ran = &runs[0];
    assert_reply(&ran.out[0], 200, "staged");
    assert_eq!(dials(ran), [sock(STAGING_IP, 80)]);
    assert_eq!(ran.flows[0].provenance, Provenance::Originated);
    assert!(has_tag(&ran.flows[0], EDITED_DESTINATION_TAG));
}

#[test]
fn a_map_remote_rule_to_an_out_of_scope_host_is_refused_and_stored_as_originated() {
    // Also: rules.rs `map_remote_to_an_out_of_scope_or_off_pass_address_reaches_no_peer`,
    // scope_gate.rs `a_map_remote_rule_out_of_scope_reaches_no_peer`.
    let rules = r#"
[[rules]]
name = "away"
kind = "map-remote"
filter = "host:app.example.test"
to = "http://third.example.net"
"#;
    let runs = run(&Setup::new(scope(&[APP]), rules), |_cx, ctl| async move {
        vec![through_proxy(&ctl, &get("/", APP)).await]
    });
    assert_no_peer(&runs);
    let ran = &runs[0];
    assert_proxy_refused(&ran.out[0], ADD_THIRD);
    let flow = &ran.flows[0];
    assert_refused_flow(flow, Provenance::Originated, RefusedBy::Rule);
    assert!(has_tag(flow, EDITED_DESTINATION_TAG) && has_tag(flow, "rule:away"));
}

#[test]
fn a_map_remote_rule_in_scope_sends_to_the_new_host_as_originated() {
    let rules = r#"
[[rules]]
name = "staging"
kind = "map-remote"
filter = "host:app.example.test"
to = "http://staging.example.test"
"#;
    let runs = run(
        &Setup::new(scope(&[APP, STAGING]), rules),
        |_cx, ctl| async move { vec![through_proxy(&ctl, &get("/", APP)).await] },
    );
    let ran = &runs[0];
    assert_reply(&ran.out[0], 200, "staged");
    assert_eq!(dials(ran), [sock(STAGING_IP, 80)]);
    assert_eq!(ran.flows[0].provenance, Provenance::Originated);
}

#[test]
fn a_rule_with_no_filter_edits_in_scope_traffic_and_relays_the_rest_untouched() {
    // Also: rules.rs `a_rule_with_no_filter_leaves_out_of_scope_relayed_traffic_untouched`.
    let rules = r#"
[[rules]]
name = "debug"
kind = "set-header"
header = "X-Debug"
value = "1"
"#;
    let runs = run(&Setup::new(scope(&[APP]), rules), |_cx, ctl| async move {
        vec![
            through_proxy(&ctl, &get("/", THIRD)).await,
            through_proxy(&ctl, &get("/", APP)).await,
        ]
    });
    let ran = &runs[0];
    assert_reply(&ran.out[0], 200, "ok");
    assert_reply(&ran.out[1], 200, "ok");
    let third = ran.net.handle(sock(THIRD_IP, 80)).requests();
    assert_eq!(third[0].head, get("/", THIRD), "relayed byte for byte");
    let app = ran.net.handle(sock(APP_IP, 80)).requests();
    assert!(String::from_utf8_lossy(&app[0].head).contains("X-Debug: 1\r\n"));
    let (relayed, edited) = (&ran.flows[0], &ran.flows[1]);
    assert_eq!(relayed.provenance, Provenance::Relayed);
    assert!(!has_tag(relayed, "rule:debug"), "{:?}", relayed.annotations);
    assert_eq!(edited.provenance, Provenance::Originated);
    assert!(has_tag(edited, "rule:debug"));
}

// ---- an empty scope -------------------------------------------------------------------------------------

#[test]
fn with_an_empty_scope_replay_send_and_an_edited_resume_name_the_exact_scope_add() {
    // Also: replay.rs `with_an_empty_scope_a_send_exits_4_with_the_scope_add_command`,
    // CLI replay.rs and requests.rs through the binary. The intercept CLI
    // (bn-2bn) is not built; the TUI asks "Add <host> to scope and send?"
    // with the host and fix of this check (sim scope.rs, bn-2to).
    let runs = run(
        &Setup::new(Scope::default(), PAUSE_APP),
        |cx, ctl| async move {
            let mut out = vec![
                Got::of(
                    ctl.client
                        .send(&cx, &replay(request("GET", "/", APP), APP, None))
                        .await,
                ),
                Got::of(ctl.client.send(&cx, &send_get(APP, APP)).await),
            ];
            out.extend(resume_edited(&cx, &ctl, &post(APP, "a=1"), rebody("a=2")).await);
            out
        },
    );
    assert_no_peer(&runs);
    let ran = &runs[0];
    for got in &ran.out[..2] {
        assert_command_refused(got, ADD_APP);
        let Got::Refused(refused) = got else {
            unreachable!()
        };
        assert!(
            refused.message.contains("the scope is empty"),
            "{refused:?}"
        );
    }
    assert_check_refused(&ran.out[2], ADD_APP);
    assert_proxy_refused(&ran.out[3], ADD_APP);
    assert_eq!(ran.flows.len(), 1, "only the proxy keeps a refused flow");
    assert_refused_flow(&ran.flows[0], Provenance::Originated, RefusedBy::Gate);
    assert_eq!(ran.ledger, 0);
}

// ---- bn-19hu: an edited target moves a replay ---------------------------------------------------

/// The flow every case below edits: `GET /` to the app.
fn parent() -> Request {
    request("GET", "/", APP)
}

/// `flows replay` of `edited`, sent where the handler sends it: the shared
/// reading of an edit (`Destination::edited`, `HostEdit::HeaderOnly`, the
/// one intercept resumes use with `MovesDestination`).
fn replay_edited(edited: Request) -> (Destination, Replay) {
    let to = Destination::edited(&http(APP), &parent(), &edited, HostEdit::HeaderOnly);
    let send = Replay::replay(
        Message::Request {
            request: Box::new(edited),
            body: None,
        },
        to.clone(),
        Some(FlowId(1)),
    );
    (to, send)
}

/// [`replay_edited`] of `edited` once per seed, with `scope` in force.
fn send_edited(scope: Scope, edited: &Request) -> Vec<Ran> {
    let edited = edited.clone();
    run(&Setup::new(scope, ""), move |cx, ctl| {
        let edited = edited.clone();
        async move {
            vec![Got::of(
                ctl.client.send(&cx, &replay_edited(edited).1).await,
            )]
        }
    })
}

/// The scope with a refusal's fix (`teapot scope add <entry>`) followed.
fn followed(mut scope: Scope, got: &Got) -> Scope {
    let Got::Refused(refused) = got else {
        panic!("not refused: {got:?}");
    };
    let fix = refused.fix.as_deref().expect("a fix");
    let text = fix.strip_prefix("teapot scope add ").expect("a scope add");
    let entry = ScopeEntry::parse(text).expect("the fix is an entry");
    assert!(
        !scope.entries().contains(&entry),
        "the fix {fix} is already in scope"
    );
    assert_eq!(scope.add(entry), Ok(true));
    scope
}

fn host_seen(ran: &Ran, ip: &str) -> Vec<Option<String>> {
    ran.net
        .handle(sock(ip, 80))
        .requests()
        .into_iter()
        .map(|r| r.host)
        .collect()
}

#[test]
fn a_replay_with_an_absolute_target_to_another_origin_in_scope_reaches_it_not_the_first() {
    let edited = request("GET", "http://staging.example.test/", STAGING);
    let (to, _) = replay_edited(edited.clone());
    assert_eq!(to, http(STAGING));
    let runs = send_edited(scope(&[APP, STAGING]), &edited);
    for ran in &runs {
        assert_reply_sent(&ran.out[0]);
        assert_eq!(dials(ran), [sock(STAGING_IP, 80)], "only the second origin");
        assert!(
            host_seen(ran, APP_IP).is_empty(),
            "the first origin got nothing"
        );
    }
}

#[test]
fn a_replay_with_an_absolute_target_out_of_scope_reaches_nobody_and_its_fix_sends_it_there() {
    let edited = request("GET", "http://third.example.net/", THIRD);
    let first = scope(&[APP]);
    let runs = send_edited(first.clone(), &edited);
    assert_no_peer(&runs);
    assert_command_refused(&runs[0].out[0], ADD_THIRD);
    let fixed = followed(first, &runs[0].out[0]);
    let runs = send_edited(fixed, &edited);
    for ran in &runs {
        assert_reply_sent(&ran.out[0]);
        assert_eq!(
            dials(ran),
            [sock(THIRD_IP, 80)],
            "the fix sent it to the named host"
        );
    }
}

#[test]
fn a_replay_with_only_the_host_edited_goes_to_the_flow_destination_with_that_host() {
    let edited = request("GET", "/", STAGING);
    assert_eq!(replay_edited(edited.clone()).0, http(APP));
    let runs = send_edited(scope(&[APP, STAGING]), &edited);
    for ran in &runs {
        assert_reply_sent(&ran.out[0]);
        assert_eq!(dials(ran), [sock(APP_IP, 80)], "the Host did not move it");
        assert_eq!(host_seen(ran, APP_IP), [Some(STAGING.to_owned())]);
    }
    // Out of scope: refused naming where it would have gone; the fix lets
    // the Host through to the same destination, as the refusal says.
    let edited = request("GET", "/", THIRD);
    let runs = send_edited(scope(&[APP]), &edited);
    assert_no_peer(&runs);
    assert_command_refused(&runs[0].out[0], ADD_THIRD);
    let Got::Refused(refused) = &runs[0].out[0] else {
        unreachable!()
    };
    assert!(
        refused.message.contains(
            "the request would go to http://app.example.test:80 with Host third.example.net"
        ),
        "{refused:?}"
    );
    let runs = send_edited(followed(scope(&[APP]), &runs[0].out[0]), &edited);
    for ran in &runs {
        assert_reply_sent(&ran.out[0]);
        assert_eq!(dials(ran), [sock(APP_IP, 80)]);
        assert_eq!(host_seen(ran, APP_IP), [Some(THIRD.to_owned())]);
    }
}

#[test]
fn with_only_the_destination_origin_in_scope_the_fix_is_never_that_entry() {
    // The S key's entry: the exact origin. The Host names another port, so
    // no one-port entry covers the request: the fix is the host alone.
    let origin = scope(&["http://app.example.test"]);
    let edited = request("GET", "/", "app.example.test:8080");
    let runs = send_edited(origin.clone(), &edited);
    assert_no_peer(&runs);
    assert_command_refused(&runs[0].out[0], ADD_APP);
    let runs = send_edited(followed(origin, &runs[0].out[0]), &edited);
    for ran in &runs {
        assert_reply_sent(&ran.out[0]);
        assert_eq!(dials(ran), [sock(APP_IP, 80)]);
    }
}

#[track_caller]
fn assert_reply_sent(got: &Got) {
    let Got::Sent { hops, .. } = got else {
        panic!("not sent: {got:?}");
    };
    assert_eq!(hops.first().and_then(|h| h.0), Some(200), "{got:?}");
}

// ---- a scope change while a request waits (bn-1wv04) ------------------------------------

/// A session that changes nothing.
struct PlainSession;

impl HopSession for PlainSession {
    fn apply(&self, _: &mut Request, _: &Destination) -> Result<(), HookRefusal> {
        Ok(())
    }
    fn learn(&self, _: &Request, _: &Response, _: &Destination) {}
    fn name(&self) -> Option<&'static str> {
        Some("plain")
    }
}

/// The app is in scope at the check and no more once the unit is there.
fn cleared_at_spend(config: &str) -> Setup {
    Setup {
        cleared_at_spend: true,
        ..Setup::new(scope(&[APP]), config)
    }
}

#[test]
fn a_send_whose_host_leaves_the_scope_while_it_waits_for_its_unit_reaches_no_peer() {
    let runs = run(&cleared_at_spend(""), |cx, ctl| async move {
        vec![Got::of(
            ctl.client
                .send(&cx, &replay(request("GET", "/", APP), APP, None))
                .await,
        )]
    });
    assert_no_peer(&runs);
    assert_command_refused(&runs[0].out[0], ADD_APP);
}

#[test]
fn a_raw_send_whose_host_leaves_the_scope_while_it_waits_for_its_unit_reaches_no_peer() {
    let runs = run(&cleared_at_spend(""), |cx, ctl| async move {
        vec![Got::of(
            ctl.client.send(&cx, &replay_raw(&get("/", APP), APP)).await,
        )]
    });
    assert_no_peer(&runs);
    assert_command_refused(&runs[0].out[0], ADD_APP);
}

#[test]
fn a_session_send_whose_host_leaves_the_scope_while_it_waits_for_its_unit_reaches_no_peer() {
    let runs = run(&cleared_at_spend(""), |cx, ctl| async move {
        let mut send = replay(request("GET", "/", APP), APP, None);
        send.session = Some(SessionHook(Arc::new(PlainSession)));
        vec![Got::of(ctl.client.send(&cx, &send).await)]
    });
    assert_no_peer(&runs);
    assert_command_refused(&runs[0].out[0], ADD_APP);
}

#[test]
fn a_lua_send_all_whose_host_leaves_the_scope_at_its_first_unit_reaches_no_peer() {
    let runs = run(&cleared_at_spend(""), |cx, ctl| async move {
        let requests = ["/a", "/b", "/c"]
            .map(|path| HttpSend {
                method: "GET".to_owned(),
                url: format!("http://{APP}{path}"),
                headers: Vec::new(),
                body: None,
                follow: 0,
                timeout: None,
                script: None,
                session: None,
            })
            .to_vec();
        let batch = HttpSendAll {
            requests,
            concurrency: 2,
        };
        let sent = send_all(&cx, &ctl.client, &ctl.clock, JobId(1), batch).await;
        let said = format!("{sent:?}");
        assert!(said.matches("out-of-scope").count() >= 3, "{said}");
        Vec::new()
    });
    assert_no_peer(&runs);
}

#[test]
fn a_job_request_whose_host_leaves_the_scope_while_it_waits_for_its_unit_reaches_no_peer() {
    let setup = Setup {
        job: true,
        ..cleared_at_spend("")
    };
    let runs = run(&setup, |_cx, ctl| async move {
        vec![through_proxy(&ctl, &get("/", APP)).await]
    });
    assert_no_peer(&runs);
    // The listener's own fixed 403, as for every refusal it makes.
    assert!(
        matches!(&runs[0].out[0], Got::Reply { status: 403, code, .. }
            if code.as_deref() == Some("out-of-scope")),
        "{:?}",
        runs[0].out
    );
    assert_eq!(runs[0].flows[0].state, FlowState::Error);
}

#[test]
fn a_mapped_request_whose_host_leaves_the_scope_while_it_waits_for_its_unit_reaches_no_peer() {
    let rules = r#"
[[rules]]
name = "to-app"
kind = "map-remote"
filter = "host:third.example.net"
to = "http://app.example.test"
"#;
    let runs = run(&cleared_at_spend(rules), |_cx, ctl| async move {
        vec![through_proxy(&ctl, &get("/", THIRD)).await]
    });
    assert_no_peer(&runs);
    assert_proxy_refused(&runs[0].out[0], ADD_APP);
    assert_refused_flow(&runs[0].flows[0], Provenance::Originated, RefusedBy::Gate);
}

#[test]
fn an_intercepted_request_resumed_after_its_host_left_the_scope_is_sent_only_unedited() {
    let runs = run(
        &Setup::new(scope(&[APP]), PAUSE_APP),
        |cx, ctl| async move {
            let mut got = Vec::new();
            for edited in [true, false] {
                ctl.scope.replace(scope(&[APP]));
                let mut client = open_and_send(&ctl, &get("/", APP)).await;
                let held = ctl.held(&cx).await;
                ctl.scope.replace(Scope::default());
                let decision = if edited {
                    Decision::Request(Box::new(rebody("new")(&held)))
                } else {
                    Decision::Forward
                };
                ctl.queue().resume(held.id, decision).expect("resume");
                got.push(read_reply(&mut client).await);
            }
            got
        },
    );
    assert_proxy_refused(&runs[0].out[0], ADD_APP);
    assert_reply(&runs[0].out[1], 200, "ok");
    assert_eq!(dials(&runs[0]), [sock(APP_IP, 80)]);
}

/// The units after a request that was withdrawn at its unit, and again after
/// one that was sent: the first gave its unit back, the second took it from
/// the same block, and the stop notes the rest as unused.
#[track_caller]
fn assert_units(ctl: &Ctl, sent: u64) {
    let units = ctl.allocator.status().expect("a request ceiling");
    assert_eq!((units.handed, units.spent), (sent, Some(sent)), "{units:?}");
    assert_eq!((units.blocks, units.drawn), (1, 10), "{units:?}");
    assert_eq!(units.in_hand, 10 - sent, "{units:?}");
    assert_eq!(units.left, Some(100 - sent), "{units:?}");
    assert_eq!(ctl.allocator.unused_at_stop(), Some(10 - sent));
}

#[test]
fn a_withdrawn_send_gives_its_unit_to_the_next() {
    let runs = run(&cleared_at_spend(""), |cx, ctl| async move {
        let send = replay(request("GET", "/", APP), APP, None);
        let mut got = vec![Got::of(ctl.client.send(&cx, &send).await)];
        assert_units(&ctl, 0);
        ctl.scope.replace(scope(&[APP]));
        got.push(Got::of(ctl.client.send(&cx, &send).await));
        assert_units(&ctl, 1);
        got
    });
    assert_command_refused(&runs[0].out[0], ADD_APP);
    assert!(
        matches!(runs[0].out[1], Got::Sent { .. }),
        "{:?}",
        runs[0].out
    );
    assert_eq!(runs[0].flows.len(), 1, "only what was sent is a flow");
    assert_eq!(runs[0].ledger, 10, "one block");
}

/// One request withdrawn at its unit, one sent, both through the proxy.
fn proxied_withdrawn_then_sent(setup: &Setup, host: &'static str) -> Vec<Ran> {
    run(setup, move |_cx, ctl| async move {
        let mut got = vec![through_proxy(&ctl, &get("/", host)).await];
        assert_units(&ctl, 0);
        ctl.scope.replace(scope(&[APP]));
        got.push(through_proxy(&ctl, &get("/", host)).await);
        assert_units(&ctl, 1);
        got
    })
}

#[test]
fn a_withdrawn_job_request_is_a_refusal_and_gives_its_unit_to_the_next() {
    let setup = Setup {
        job: true,
        ..cleared_at_spend("")
    };
    let runs = proxied_withdrawn_then_sent(&setup, APP);
    let ran = &runs[0];
    assert!(
        matches!(&ran.out[0], Got::Reply { status: 403, code, .. }
            if code.as_deref() == Some("out-of-scope")),
        "{:?}",
        ran.out
    );
    assert_reply(&ran.out[1], 200, "ok");
    let job = ran.job.as_ref().expect("job");
    assert_eq!(
        (job.sent, job.units, job.refused, job.errors),
        (1, 1, 1, 0),
        "{job:?}"
    );
}

#[test]
fn a_withdrawn_mapped_request_gives_its_unit_to_the_next() {
    let rules = r#"
[[rules]]
name = "to-app"
kind = "map-remote"
filter = "host:third.example.net"
to = "http://app.example.test"
"#;
    let runs = proxied_withdrawn_then_sent(&cleared_at_spend(rules), THIRD);
    assert_proxy_refused(&runs[0].out[0], ADD_APP);
    assert_reply(&runs[0].out[1], 200, "ok");
}

/// Keeps nothing.
struct NoLog;

impl ChargeLog for NoLog {
    fn charged<'a>(
        &'a self,
        _: &'a Cx,
        _: DedicatedCharge,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + std::marker::Send + 'a>> {
        Box::pin(std::future::ready(Ok(())))
    }
}

/// `requests send --ref`: its debit is final (allocator docs, "dedicated").
/// It stays the reference's and never becomes a shared unit.
#[test]
fn a_withdrawn_referenced_send_keeps_its_one_debit_and_takes_no_shared_unit() {
    let runs = run(&cleared_at_spend(""), |cx, ctl| async move {
        let mut send = replay(request("GET", "/", APP), APP, None);
        send.units = UnitSource::Dedicated(Dedicated::new("lab", "ref", Box::new(NoLog)));
        let got = Got::of(ctl.client.send(&cx, &send).await);
        let units = ctl.allocator.status().expect("a request ceiling");
        assert_eq!((units.blocks, units.in_hand), (0, 0), "{units:?}");
        assert_eq!(units.left, Some(99), "{units:?}");
        vec![got]
    });
    assert_no_peer(&runs);
    assert_command_refused(&runs[0].out[0], ADD_APP);
    assert_eq!(runs[0].ledger, 1);
}

/// A reused connection is looked up too: the pool is asked only for the
/// addresses this look-up gave and the pass allows. The scope is judged
/// again after it, right before the pool.
#[test]
fn a_request_for_a_pooled_connection_is_not_sent_once_its_path_leaves_the_scope() {
    let setup = Setup {
        job: true,
        slow_lookup: Some(Duration::from_secs(1)),
        ..Setup::new(scope(&[APP]), "")
    };
    for leaves in [true, false] {
        let runs = run(&setup, move |cx, ctl| async move {
            let mut c = open_and_send(&ctl, &get("/first", APP)).await;
            let mut got = vec![read_reply(&mut c).await];
            c.write_all(&get("/second", APP)).await.expect("write");
            sleep(cx.now(), Duration::from_millis(100)).await;
            if leaves {
                ctl.scope.replace(Scope::default());
            }
            got.push(read_reply(&mut c).await);
            got
        });
        let ran = &runs[0];
        assert_reply(&ran.out[0], 200, "ok");
        assert_eq!(dials(ran), [sock(APP_IP, 80)], "one connection");
        let seen = ran.net.handle(sock(APP_IP, 80)).requests().len();
        if leaves {
            assert!(
                matches!(ran.out[1], Got::Reply { status: 403, .. }),
                "{:?}",
                ran.out
            );
            assert_eq!(seen, 1);
        } else {
            assert_reply(&ran.out[1], 200, "ok");
            assert_eq!(seen, 2, "the second reused it");
        }
    }
}

// ---- a scope change between the connection and the first byte (bn-1wv04) ---

/// Sends one request whose host leaves the scope once it has its connection,
/// then the same one back in scope: only the second reaches the peer, and
/// only it uses a unit.
#[track_caller]
fn assert_withdrawn_once_connected(
    send: impl Fn() -> Replay + Clone + std::marker::Send + 'static,
) {
    let runs = run(&Setup::new(scope(&[APP]), ""), move |cx, ctl| {
        let send = send.clone();
        async move {
            ctl.clear_once_connected();
            let mut got = vec![Got::of(ctl.client.send(&cx, &send()).await)];
            assert_units(&ctl, 0);
            ctl.scope.replace(scope(&[APP]));
            got.push(Got::of(ctl.client.send(&cx, &send()).await));
            assert_units(&ctl, 1);
            got
        }
    });
    let ran = &runs[0];
    assert_command_refused(&ran.out[0], ADD_APP);
    assert!(matches!(ran.out[1], Got::Sent { .. }), "{:?}", ran.out);
    assert_eq!(ran.net.handle(sock(APP_IP, 80)).requests().len(), 1);
}

#[test]
fn a_send_whose_host_leaves_the_scope_once_it_is_connected_is_not_sent() {
    assert_withdrawn_once_connected(|| replay(request("GET", "/", APP), APP, None));
}

#[test]
fn a_raw_send_whose_host_leaves_the_scope_once_it_is_connected_is_not_sent() {
    assert_withdrawn_once_connected(|| replay_raw(&get("/", APP), APP));
}

#[test]
fn a_session_send_whose_host_leaves_the_scope_once_it_is_connected_is_not_sent() {
    assert_withdrawn_once_connected(|| {
        let mut send = replay(request("GET", "/", APP), APP, None);
        send.session = Some(SessionHook(Arc::new(PlainSession)));
        send
    });
}

/// Through the proxy: the first request is withdrawn on its fresh connection
/// (`pooled` false) or on the connection an earlier one left in the pool; the
/// next in scope is sent, on that same untouched connection.
fn proxied_withdrawn_once_connected(setup: &Setup, host: &'static str, pooled: bool) -> Vec<Ran> {
    let runs = run(setup, move |_cx, ctl| async move {
        let sent = u64::from(pooled);
        let mut got = Vec::new();
        if pooled {
            got.push(through_proxy(&ctl, &get("/", host)).await);
        }
        ctl.clear_once_connected();
        got.push(through_proxy(&ctl, &get("/", host)).await);
        assert_eq!(ctl.scope.current().entries().len(), 0, "the change came");
        assert_units(&ctl, sent);
        ctl.scope.replace(scope(&[APP]));
        got.push(through_proxy(&ctl, &get("/", host)).await);
        assert_units(&ctl, sent + 1);
        got
    });
    let ran = &runs[0];
    let sent = 1 + usize::from(pooled);
    assert_eq!(ran.net.handle(sock(APP_IP, 80)).requests().len(), sent);
    assert_eq!(dials(ran), [sock(APP_IP, 80)], "one connection, reused");
    runs
}

#[test]
fn a_job_request_whose_host_leaves_the_scope_once_it_is_connected_is_not_sent() {
    let setup = Setup {
        job: true,
        ..Setup::new(scope(&[APP]), "")
    };
    for pooled in [false, true] {
        let runs = proxied_withdrawn_once_connected(&setup, APP, pooled);
        let ran = &runs[0];
        let at = usize::from(pooled);
        assert!(
            matches!(&ran.out[at], Got::Reply { status: 403, code, .. }
                if code.as_deref() == Some("out-of-scope")),
            "{:?}",
            ran.out
        );
        let sent = 1 + u64::from(pooled);
        let job = ran.job.as_ref().expect("job");
        assert_eq!(
            (job.sent, job.units, job.refused, job.errors),
            (sent, sent, 1, 0),
            "{job:?}"
        );
    }
}

#[test]
fn a_mapped_request_whose_host_leaves_the_scope_once_it_is_connected_is_not_sent() {
    let rules = r#"
[[rules]]
name = "to-app"
kind = "map-remote"
filter = "host:third.example.net"
to = "http://app.example.test"
"#;
    for pooled in [false, true] {
        let setup = Setup::new(scope(&[APP]), rules);
        let runs = proxied_withdrawn_once_connected(&setup, THIRD, pooled);
        assert_proxy_refused(&runs[0].out[usize::from(pooled)], ADD_APP);
    }
}

/// The scope is cleared while the request's first byte is being written: the
/// change waits for that write, and the next request is refused.
#[test]
fn a_scope_change_waits_for_a_sends_first_write() {
    bounded_test(scope_change_waits_for_a_sends_first_write_once);
}

fn scope_change_waits_for_a_sends_first_write_once() {
    let runs = run(&Setup::new(scope(&[APP]), ""), |cx, ctl| async move {
        let send = replay(request("GET", "/", APP), APP, None);
        ctl.clear_in_the_write();
        let mut got = vec![Got::of(ctl.client.send(&cx, &send).await)];
        ctl.in_write.assert_waited();
        got.push(Got::of(ctl.client.send(&cx, &send).await));
        assert_units(&ctl, 1);
        got
    });
    let ran = &runs[0];
    assert!(matches!(ran.out[0], Got::Sent { .. }), "{:?}", ran.out);
    assert_command_refused(&ran.out[1], ADD_APP);
    assert_eq!(ran.net.handle(sock(APP_IP, 80)).requests().len(), 1);
}

/// The same through the proxy, on a job's listener.
#[test]
fn a_scope_change_waits_for_a_job_requests_first_write() {
    bounded_test(scope_change_waits_for_a_job_requests_first_write_once);
}

fn scope_change_waits_for_a_job_requests_first_write_once() {
    let setup = Setup {
        job: true,
        ..Setup::new(scope(&[APP]), "")
    };
    let runs = run(&setup, |_cx, ctl| async move {
        ctl.clear_in_the_write();
        let mut got = vec![through_proxy(&ctl, &get("/", APP)).await];
        ctl.in_write.assert_waited();
        got.push(through_proxy(&ctl, &get("/", APP)).await);
        assert_units(&ctl, 1);
        got
    });
    let ran = &runs[0];
    assert_reply(&ran.out[0], 200, "ok");
    assert!(
        matches!(ran.out[1], Got::Reply { status: 403, .. }),
        "{:?}",
        ran.out
    );
    assert_eq!(ran.net.handle(sock(APP_IP, 80)).requests().len(), 1);
}

/// The first write stops for what the server said before any byte is out;
/// the request goes out after that is read, so the scope is judged again. One
/// refused then has cost no unit and is not counted sent (th-105pn3).
#[test]
fn a_request_whose_server_speaks_first_is_not_sent_once_its_host_leaves_the_scope() {
    for leaves in [true, false] {
        let setup = Setup {
            job: true,
            speaks_first: true,
            ..Setup::new(scope(&[APP]), "")
        };
        let runs = run(&setup, move |_cx, ctl| async move {
            if leaves {
                ctl.clear_once_connected();
            }
            let got = vec![through_proxy(&ctl, &get("/", APP)).await];
            assert_units(&ctl, u64::from(!leaves));
            got
        });
        let ran = &runs[0];
        let job = ran.job.as_ref().expect("job");
        assert_eq!(
            (job.sent, job.units, job.refused, job.errors),
            if leaves { (0, 0, 1, 0) } else { (1, 1, 0, 0) },
            "{job:?}"
        );
        let received = ran.net.handle(sock(APP_IP, 80)).bytes_received();
        if leaves {
            assert!(
                matches!(ran.out[0], Got::Reply { status: 403, .. }),
                "{:?}",
                ran.out
            );
            assert_eq!(received, 0);
        } else {
            assert_reply(&ran.out[0], 200, "ok");
            assert!(received > 0);
        }
    }
}
