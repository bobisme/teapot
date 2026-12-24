//! Lab tests of the rules stage (bn-g4f), each kind against a peer, through
//! the production HTTP/1 loop on the virtual network, with a real pass, its
//! real ledger (`hallpass::spend_in` in a temporary state directory) and the
//! store.
//!
//! The rules are written as `config.toml` text and read through the config
//! layer, so every case also goes through the section's checks. Assertions
//! about bytes read the virtual peers; about spending, the ledger itself; about
//! recording, the flows as the store returns them (`FlowReader::get`).
//!
//! Every address also has an HTTPS peer on 443 (the origins' lab CA, which
//! the connector trusts) and the client trusts teapot's minter, so a case can
//! run inside an intercepted `CONNECT` tunnel ([`send_in_tls`]) and read the
//! TLS server name each peer was sent.

use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use asupersync::Cx;
use asupersync::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use asupersync::signal::ShutdownController;
use asupersync::time::sleep;
use asupersync::tls::TlsConnector;
use hallpass::StateDir;
use teapot_core::flow::{Flow, FlowId, FlowState, Provenance};
use teapot_core::scope::{Scope, ScopeEntry};
use teapot_engine::allocator::{Allocator, COUNTER, SpendOn, StateDirSpender};
use teapot_engine::approval::{self, ApprovalStore};
use teapot_engine::dispatch::{ConnContext, ConnSettings, Dispatcher, MinterSlot};
use teapot_engine::gate::load::{self, PassLocation, PassSource};
use teapot_engine::gate::{Gate, GateSettings, RelayPolicy};
use teapot_engine::listener::{self, ListenerStats, RegionMode, ServeConfig};
use teapot_engine::pipeline::driver::BODY_STAGES_SKIPPED_TAG;
use teapot_engine::pipeline::installed::{self, Installed};
use teapot_engine::pipeline::provenance::{EDITED_CONTENT_TAG, EDITED_DESTINATION_TAG};
use teapot_engine::policy_lock::PolicyLock;
use teapot_engine::relay::http1::RelayParts;
use teapot_engine::relay::timeouts::RelayTimeouts;
use teapot_engine::rules::map_local::{Disk, LocalFiles};
use teapot_engine::rules::stage::{RULE_REFUSED_TAG, RulesStage};
use teapot_engine::rules::{Disabled, DisabledWhy, LoadContext, RuleSet, Rules};
use teapot_engine::stop::{OPERATOR_STOPPED_TAG, StopController, StopReason};
use teapot_engine::tls::client_config::{TrustSettings, UpstreamTls};
use teapot_lab::clock::LabClock;
use teapot_lab::driver::{Lab, name_task};
use teapot_lab::peer::{HttpPeer, Peer};
use teapot_lab::pki::{LabPki, Variant};
use teapot_lab::resolver::{ScriptedResolver, Step};
use teapot_lab::vnet::{NetStream, VirtualNet};
use teapot_store::backup::GcGate;
use teapot_store::blob::BlobConfig;
use teapot_store::budget::{CaptureHandle, CaptureSupervisor, SupervisorParts, SystemProbes};
use teapot_store::config::budget::BudgetConfig;
use teapot_store::config::{Config, SECTIONS};
use teapot_store::open::open_read;
use teapot_store::project::{Acquired, ProjectDir};
use teapot_store::query::FlowReader;
use teapot_store::writer::WriterConfig;
use time::OffsetDateTime;

const PROXY: &str = "127.0.0.1:8080";

const APP: &str = "app.example.test";
const STAGING: &str = "staging.example.test";
const OFFPASS: &str = "offpass.example.test";
const THIRD: &str = "third.example.net";
const APP_IP: &str = "192.0.2.10";
const STAGING_IP: &str = "192.0.2.20";
const OFFPASS_IP: &str = "192.0.2.40";
const THIRD_IP: &str = "198.51.100.9";

const PROJECT_ID: &str = "rules-lab-project";
const MAX_STEPS: u64 = 1_000_000;

const OK: &[u8] = b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok";
const STAGED: &[u8] = b"HTTP/1.1 200 OK\r\ncontent-length: 6\r\n\r\nstaged";
const MAPPED: &[u8] = br#"{"mapped":true}"#;

fn sock(ip: &str, port: u16) -> SocketAddr {
    SocketAddr::new(ip.parse::<IpAddr>().expect("ip"), port)
}

fn addr(s: &str) -> SocketAddr {
    s.parse().expect("addr")
}

fn scope(entries: &[&str]) -> Scope {
    let mut s = Scope::default();
    for text in entries {
        assert_eq!(s.add(ScopeEntry::parse(text).expect("entry")), Ok(true));
    }
    s
}

// ---- the world ------------------------------------------------------------------

/// TLS: teapot's CA (the minter, trusted by the test client) and the
/// origins' CA (trusted by the connector), made at the lab clock's base date.
struct Pki {
    teapot: LabPki,
    origin: LabPki,
}

impl Pki {
    fn new(seed: u64) -> Self {
        let clock = LabClock::default().shared();
        Self {
            teapot: LabPki::new(seed, clock.clone()).expect("teapot pki"),
            origin: LabPki::new(seed + 1, clock).expect("origin pki"),
        }
    }
}

/// A peer on every address a case could reach (plain on 80, HTTPS with the
/// host's own certificate on 443), so a wrong dial shows.
fn world(pki: &Pki, silent_app: bool) -> (VirtualNet, ScriptedResolver) {
    let net = VirtualNet::new();
    for (ip, name, answer) in [
        (APP_IP, APP, OK),
        (STAGING_IP, STAGING, STAGED),
        (OFFPASS_IP, OFFPASS, OK),
        (THIRD_IP, THIRD, OK),
    ] {
        if silent_app && ip == APP_IP {
            net.peer(sock(ip, 80), Peer::silent());
        } else {
            net.peer(sock(ip, 80), Peer::http(HttpPeer::new().respond(answer)));
        }
        let acceptor = pki.origin.acceptor(name, Variant::Valid).expect("acceptor");
        net.peer(
            sock(ip, 443),
            Peer::http(HttpPeer::new().respond(answer).tls(acceptor)),
        );
    }
    let ip = |s: &str| s.parse::<IpAddr>().expect("ip");
    let resolver = ScriptedResolver::new()
        .script(APP, [Step::answer([ip(APP_IP)])])
        .script(STAGING, [Step::answer([ip(STAGING_IP)])])
        .script(OFFPASS, [Step::answer([ip(OFFPASS_IP)])])
        .script(THIRD, [Step::answer([ip(THIRD_IP)])]);
    (net, resolver)
}

/// A pass listing the app and staging, each with its one name (so the
/// address check asks about every wire name a request carries), with a
/// `requests` ceiling of 5: blocks of one unit (a tenth of what is left, at
/// least one), so the ledger counts requests exactly.
fn pass_text() -> String {
    format!(
        r#"format = 1
id = "rules-lab"
name = "rules lab"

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
ports = [80, 443]
names = ["{APP}"]

[[destination]]
label = "staging"
address = "{STAGING_IP}"
protocol = "tcp"
ports = [80, 443]
names = ["{STAGING}"]

[ceilings]
requests = 5
"#
    )
}

// ---- the store ------------------------------------------------------------------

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
        let acquired = dir.acquire("rules-test").expect("acquire");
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
        let reader = FlowReader::open(&self.dir).expect("flow reader");
        ids.into_iter()
            .map(|id| {
                let id = FlowId(u64::try_from(id).expect("id"));
                reader.get(id).expect("get").expect("flow")
            })
            .collect()
    }
}

fn has_tag(flow: &Flow, tag: &str) -> bool {
    flow.annotations.tags.contains(tag)
}

fn header<'a>(request: &'a teapot_core::flow::Request, name: &str) -> Option<&'a [u8]> {
    request.headers.get(name.as_bytes())
}

// ---- map-local files --------------------------------------------------------------

/// The disk, counting reads.
#[derive(Default)]
struct Counting(AtomicUsize);

impl LocalFiles for Counting {
    fn read(&self, path: &Path, max: u64) -> std::io::Result<Vec<u8>> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Disk.read(path, max)
    }
}

// ---- the engine -------------------------------------------------------------------

struct Setup {
    pass: bool,
    relay: RelayPolicy,
    scope: Scope,
    rules: String,
    /// Names of `map-local` rules to approve before the set is compiled.
    approve: Vec<&'static str>,
    buffer_limit: Option<u64>,
    /// The app's peers accept and never answer.
    silent_app: bool,
}

impl Setup {
    fn unbound(scope: Scope, rules: &str) -> Self {
        Self {
            pass: false,
            relay: RelayPolicy::Allow,
            scope,
            rules: rules.to_owned(),
            approve: Vec::new(),
            buffer_limit: None,
            silent_app: false,
        }
    }

    fn bound(scope: Scope, relay: RelayPolicy, rules: &str) -> Self {
        Self {
            pass: true,
            ..Self::unbound(scope, rules).relay(relay)
        }
    }

    const fn relay(mut self, relay: RelayPolicy) -> Self {
        self.relay = relay;
        self
    }
}

#[derive(Clone)]
struct Ctl {
    net: VirtualNet,
    rules: Rules,
    stop: StopController,
    /// Trusts teapot's minter, for HTTPS through an intercepted tunnel.
    tls: rustls::ClientConfig,
}

impl Ctl {
    fn client(&self) -> NetStream {
        self.net.client(addr(PROXY)).expect("client")
    }

    fn connector(&self) -> TlsConnector {
        TlsConnector::new(self.tls.clone())
    }
}

struct Ran<T> {
    out: T,
    flows: Vec<Flow>,
    /// The ledger's own tally for `requests`.
    ledger: u64,
    /// Units the allocator handed out.
    handed: u64,
    /// `map-local` file reads.
    reads: usize,
    disabled: Vec<Disabled>,
}

/// The project directory a run's relative `map-local` paths start from,
/// holding `fixtures/answer.json`.
fn project_root() -> (tempfile::TempDir, PathBuf) {
    let tmp = tempfile::tempdir().expect("tempdir");
    let fixtures = tmp.path().join("fixtures");
    std::fs::create_dir(&fixtures).expect("mkdir");
    std::fs::write(fixtures.join("answer.json"), MAPPED).expect("write");
    let root = tmp.path().to_owned();
    (tmp, root)
}

#[allow(
    clippy::too_many_lines,
    reason = "builds and tears down one engine in order; splitting it hides the wiring"
)]
fn run<T, F, Fut>(seed: u64, setup: &Setup, scenario: F) -> (Ran<T>, VirtualNet)
where
    T: Send + 'static,
    F: FnOnce(Cx, Ctl) -> Fut + Send + 'static,
    Fut: Future<Output = T> + Send + 'static,
{
    let pki = Pki::new(seed);
    let (net, resolver) = world(&pki, setup.silent_app);
    let store = Store::start();
    let capture = Some(store.handle());
    let dir = tempfile::tempdir().expect("tempdir");
    let clock = LabClock::default().shared();
    let pass = dir.path().join("engagement.pass.toml");
    let location = setup.pass.then(|| {
        std::fs::write(&pass, pass_text()).expect("write pass");
        std::fs::set_permissions(&pass, std::fs::Permissions::from_mode(0o600)).expect("chmod");
        PassLocation {
            path: pass.clone(),
            source: PassSource::Flag,
        }
    });
    let gate: Gate = load::open(
        location.as_ref(),
        GateSettings {
            relay: setup.relay,
            required: false,
        },
        clock.clone(),
    );
    gate.scope().replace(setup.scope.clone());
    let gate = Arc::new(gate);
    let stop = StopController::new((*gate).clone(), clock.clone());
    let ledger_dir = StateDir::new(dir.path().join("state").join("hallpass"));
    let allocator = Allocator::with(
        &gate,
        &stop,
        &clock,
        Arc::new(StateDirSpender(ledger_dir)),
        SpendOn::Caller,
    );

    // The rules, read as `config.toml` and compiled as the engine does.
    let (_project, root) = project_root();
    let config =
        Config::parse_with(Path::new("config.toml"), &setup.rules, SECTIONS).expect("config.toml");
    let section: teapot_store::config::rules::Rules = config.section().expect("rules");
    let approvals = ApprovalStore::new(dir.path().join("state"));
    for name in &setup.approve {
        let rule = section
            .0
            .iter()
            .find(|r| r.name == *name)
            .expect("rule to approve");
        let digest = teapot_engine::rules::map_local::digest(rule, &root).expect("digest");
        approvals
            .approve(
                &PolicyLock::unlocked(),
                PROJECT_ID,
                approval::Kind::MapLocal,
                &digest,
            )
            .expect("approve");
    }
    let rules = Rules::load(
        &section,
        &LoadContext {
            project_id: PROJECT_ID,
            project_root: &root,
            approvals: &approvals,
        },
    );
    let disabled = rules.current().disabled().to_vec();
    let files = Arc::new(Counting::default());
    // No intercept rules, no Lua and no other optional stage here.
    let installed_stages = installed::stages(&Installed::new(
        RulesStage::new(rules.clone(), gate.scope().clone())
            .with_files(Arc::clone(&files) as Arc<dyn LocalFiles>),
        teapot_engine::intercept::Intercept::new(
            teapot_engine::intercept::InterceptSet::default(),
            gate.scope().clone(),
            clock.clone(),
            None,
        )
        .stage(),
    ));
    let ctl = Ctl {
        net: net.clone(),
        rules,
        stop: stop.clone(),
        tls: pki.teapot.client_config().expect("client config"),
    };
    let minter = Arc::new(MinterSlot::new(pki.teapot.minter()));
    let origin_root = pki.origin.root().cert_der().to_vec();

    let lab_net = net.clone();
    let lab_gate = Arc::clone(&gate);
    let lab_allocator = allocator.clone();
    let buffer_limit = setup.buffer_limit;
    let lab = Lab::new("rules")
        .workers(2)
        .max_steps(MAX_STEPS)
        .run(seed, move |cx| async move {
            let net = lab_net;
            let peers = net.start(&cx).expect("peers");
            let main = net.listen(addr(PROXY));
            let mut ctx = ConnContext {
                capture,
                minter,
                relay: RelayTimeouts {
                    upstream_response: Duration::from_secs(11),
                    upstream_idle: Duration::from_secs(13),
                    capture_give_up: Duration::from_secs(30),
                },
                allocator: lab_allocator,
                stop: Some(stop),
                ..ConnContext::new(
                    LabClock::default().shared(),
                    Arc::new(resolver),
                    Arc::new(net.clone()),
                    ConnSettings {
                        upstream_timeout: Duration::from_secs(9),
                        ..ConnSettings::new(Duration::from_secs(5), Duration::from_secs(120))
                    },
                )
            }
            .with_relay(RelayParts {
                tls: Some(
                    UpstreamTls::new(
                        LabClock::default().shared(),
                        &TrustSettings::only(vec![origin_root]),
                    )
                    .expect("upstream tls"),
                ),
                ..RelayParts::new(Arc::clone(&lab_gate), vec![addr(PROXY)])
            });
            ctx.streaming.stages = installed_stages;
            if let Some(limit) = buffer_limit {
                ctx.streaming.limits.buffer_limit = limit;
            }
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
            drop(ctx);
            peers.stop(&cx).await;
            out
        });
    let out = lab.output;
    let ledger = teapot_lab::ledger::spent(&pass, COUNTER).unwrap_or(0);
    let handed = allocator.status().map_or(0, |s| s.handed);
    let reads = files.0.load(Ordering::SeqCst);
    let flows = store.flows();
    drop(dir);
    (
        Ran {
            out,
            flows,
            ledger,
            handed,
            reads,
            disabled,
        },
        net,
    )
}

// ---- the client -------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
struct Reply {
    status: u16,
    head: String,
    body: String,
}

impl Reply {
    /// The refusal code: the `code:` line of a local reply, else the
    /// `refused (CODE)` of the gate's request-level refusal.
    fn code(&self) -> Option<String> {
        if let Some(code) = self.body.lines().find_map(|l| l.strip_prefix("code: ")) {
            return Some(code.to_owned());
        }
        let (_, rest) = self.body.split_once("refused (")?;
        rest.split_once(')').map(|(code, _)| code.to_owned())
    }
}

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

fn post(host: &str, body: &str) -> Vec<u8> {
    format!(
        "POST /submit HTTP/1.1\r\nHost: {host}\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

async fn send(mut c: NetStream, bytes: &[u8]) -> Option<Reply> {
    c.write_all(bytes).await.expect("write");
    read_reply(&mut c).await
}

/// `CONNECT authority`, TLS with server name `sni` through teapot's leaf,
/// then `request` on the TLS stream: the `CONNECT` status and the reply.
async fn send_in_tls(
    ctl: &Ctl,
    authority: &str,
    sni: &str,
    request: &[u8],
) -> (u16, Option<Reply>) {
    let mut c = ctl.client();
    let connect = format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n");
    c.write_all(connect.as_bytes()).await.expect("write");
    let mut got = Vec::new();
    let mut byte = [0_u8; 1];
    while !got.ends_with(b"\r\n\r\n") {
        match c.read(&mut byte).await {
            Ok(1) => got.push(byte[0]),
            _ => return (0, None),
        }
    }
    let status = String::from_utf8_lossy(&got)
        .split(' ')
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    if status != 200 {
        return (status, None);
    }
    let mut tls = ctl
        .connector()
        .connect(sni, c)
        .await
        .expect("handshake with teapot's leaf");
    tls.write_all(request).await.expect("write inside tls");
    (status, read_reply(&mut tls).await)
}

#[track_caller]
fn assert_refused(reply: Option<&Reply>, code: &str, needles: &[&str]) {
    let reply = reply.expect("a reply");
    assert_eq!(reply.status, 403, "{reply:?}");
    assert_eq!(reply.code().as_deref(), Some(code), "{reply:?}");
    for needle in needles {
        assert!(reply.body.contains(needle), "no `{needle}`: {reply:?}");
    }
}

fn dials(net: &VirtualNet) -> Vec<SocketAddr> {
    net.dials().iter().map(|d| d.addr).collect()
}

// ---- block ------------------------------------------------------------------------

#[test]
fn block_answers_locally_and_sends_nothing() {
    let rules = r#"
[[rules]]
name = "no-app"
kind = "block"
filter = "host:app.example.test"
"#;
    let (ran, net) = run(
        1,
        &Setup::bound(scope(&[APP]), RelayPolicy::Allow, rules),
        |_cx, ctl| async move { send(ctl.client(), &get("/", APP)).await },
    );
    assert_refused(ran.out.as_ref(), "blocked-by-rule", &["rule `no-app`"]);
    net.assert_no_peer_reached();
    let flow = &ran.flows[0];
    assert!(has_tag(flow, "rule:no-app"), "{:?}", flow.annotations);
    assert_eq!(flow.provenance, Provenance::Relayed, "nothing was edited");
    assert_eq!(flow.request_sent, None, "nothing was sent");
    assert_eq!((ran.ledger, ran.handed), (0, 0));
}

// ---- set-header -------------------------------------------------------------------

#[test]
fn set_header_in_scope_passes_scope_and_pass_spends_no_unit_and_records_both_forms() {
    // No filter: in scope only. `relay = "block"`: the request is not relayed
    // traffic any more, so the pass's destination list is what lets it out.
    let rules = r#"
[[rules]]
name = "debug"
kind = "set-header"
header = "X-Debug"
value = "1"
"#;
    let (ran, net) = run(
        2,
        &Setup::bound(scope(&[APP]), RelayPolicy::Block, rules),
        |_cx, ctl| async move { send(ctl.client(), &get("/a", APP)).await },
    );
    assert_eq!(ran.out.expect("reply").status, 200);
    assert_eq!(dials(&net), [sock(APP_IP, 80)]);
    let seen = net.handle(sock(APP_IP, 80)).requests();
    assert_eq!(seen.len(), 1);
    let head = String::from_utf8_lossy(&seen[0].head).into_owned();
    assert!(head.contains("X-Debug: 1\r\n"), "{head}");
    // Content only: no unit drawn, the ledger has no entry.
    assert_eq!(
        (ran.ledger, ran.handed),
        (0, 0),
        "a content edit spends nothing"
    );
    // Both forms are kept, and the flow is teapot's.
    let flow = &ran.flows[0];
    assert_eq!(flow.provenance, Provenance::Originated);
    assert_eq!(header(&flow.request, "x-debug"), None, "{flow:?}");
    let sent = flow.request_sent.as_ref().expect("request as sent");
    assert_eq!(header(sent, "x-debug"), Some(&b"1"[..]));
    assert!(has_tag(flow, "rule:debug"));
    assert!(has_tag(flow, EDITED_CONTENT_TAG));
    assert!(!has_tag(flow, EDITED_DESTINATION_TAG));
}

#[test]
fn set_header_removes_and_applies_to_responses() {
    let rules = r#"
[[rules]]
name = "no-cookie"
kind = "set-header"
header = "Cookie"

[[rules]]
name = "seen"
kind = "set-header"
direction = "response"
header = "X-Seen"
value = "yes"
"#;
    let (ran, net) = run(
        3,
        &Setup::unbound(scope(&[APP]), rules),
        |_cx, ctl| async move {
            send(
                ctl.client(),
                b"GET / HTTP/1.1\r\nHost: app.example.test\r\nCookie: s=1\r\n\r\n",
            )
            .await
        },
    );
    let reply = ran.out.expect("reply");
    assert_eq!(reply.status, 200);
    assert!(reply.head.contains("X-Seen: yes\r\n"), "{reply:?}");
    let seen = net.handle(sock(APP_IP, 80)).requests();
    let head = String::from_utf8_lossy(&seen[0].head).to_lowercase();
    assert!(!head.contains("cookie"), "{head}");
    let flow = &ran.flows[0];
    assert!(has_tag(flow, "rule:no-cookie") && has_tag(flow, "rule:seen"));
}

#[test]
fn a_rule_with_no_filter_leaves_out_of_scope_relayed_traffic_untouched() {
    let rules = r#"
[[rules]]
name = "debug"
kind = "set-header"
header = "X-Debug"
value = "1"
"#;
    let (ran, net) = run(
        4,
        &Setup::bound(scope(&[APP]), RelayPolicy::Allow, rules),
        |_cx, ctl| async move { send(ctl.client(), &get("/", THIRD)).await },
    );
    assert_eq!(ran.out.expect("reply").status, 200);
    assert_eq!(dials(&net), [sock(THIRD_IP, 80)]);
    let seen = net.handle(sock(THIRD_IP, 80)).requests();
    assert!(
        !String::from_utf8_lossy(&seen[0].head).contains("X-Debug"),
        "untouched"
    );
    let flow = &ran.flows[0];
    assert_eq!(flow.provenance, Provenance::Relayed);
    assert!(has_tag(flow, "off-pass"), "relayed under `pass.relay`");
    assert!(!has_tag(flow, "rule:debug"), "{:?}", flow.annotations);
}

#[test]
fn a_filtered_rule_matching_out_of_scope_traffic_is_refused_naming_rule_host_and_fix() {
    let rules = r#"
[[rules]]
name = "every-get"
kind = "set-header"
filter = "method:GET"
header = "X-Debug"
value = "1"
"#;
    let (ran, net) = run(
        5,
        &Setup::bound(scope(&[APP]), RelayPolicy::Allow, rules),
        |_cx, ctl| async move { send(ctl.client(), &get("/", THIRD)).await },
    );
    assert_refused(
        ran.out.as_ref(),
        "out-of-scope",
        &[
            "rule `every-get`",
            THIRD,
            "fix: teapot scope add third.example.net",
        ],
    );
    net.assert_no_peer_reached();
    let flow = &ran.flows[0];
    assert!(has_tag(flow, RULE_REFUSED_TAG) && has_tag(flow, "rule:every-get"));
    assert_eq!(flow.state, FlowState::Error, "{flow:?}");
    assert!(
        flow.error
            .as_deref()
            .is_some_and(|e| e.starts_with("refused (out-of-scope)")),
        "{:?}",
        flow.error
    );
    assert_eq!((ran.ledger, ran.handed), (0, 0));
}

// ---- map-remote -------------------------------------------------------------------

#[test]
fn map_remote_spends_one_unit_per_request_it_sends() {
    let rules = r#"
[[rules]]
name = "staging"
kind = "map-remote"
filter = "host:app.example.test"
to = "http://staging.example.test"
"#;
    let (ran, net) = run(
        6,
        &Setup::bound(scope(&[APP, STAGING]), RelayPolicy::Block, rules),
        |_cx, ctl| async move {
            let one = send(ctl.client(), &get("/x", APP)).await;
            let two = send(ctl.client(), &get("/y", APP)).await;
            (one, two)
        },
    );
    let (one, two) = ran.out;
    assert_eq!(one.expect("one").body, "staged");
    assert_eq!(two.expect("two").body, "staged");
    net.assert_untouched(sock(APP_IP, 80));
    let seen = net.handle(sock(STAGING_IP, 80)).requests();
    let hosts: Vec<Option<&str>> = seen.iter().map(|r| r.host.as_deref()).collect();
    assert_eq!(hosts, [Some(STAGING), Some(STAGING)], "Host follows");
    // One unit per request, in the ledger itself.
    assert_eq!((ran.ledger, ran.handed), (2, 2));
    for flow in &ran.flows {
        assert_eq!(flow.provenance, Provenance::Originated);
        assert!(has_tag(flow, EDITED_DESTINATION_TAG) && has_tag(flow, "rule:staging"));
        assert_eq!(
            flow.destination.as_ref().map(|d| d.host.as_str()),
            Some(STAGING)
        );
        assert_eq!(header(&flow.request, "host"), Some(APP.as_bytes()));
    }
}

/// bn-32x2b: only the authority of an absolute-form target is the
/// destination's; a URL in the path or query stays as the client sent it.
#[test]
fn map_remote_keeps_a_url_inside_the_path_or_query() {
    const CASES: [(&str, &str); 5] = [
        ("GET /r?u=https://x/y", "GET /r?u=https://x/y"),
        ("GET /go/http://x/y", "GET /go/http://x/y"),
        (
            "GET http://app.example.test/r?u=https://x/y",
            "GET /r?u=https://x/y",
        ),
        (
            "GET http://app.example.test?u=https://x/y",
            "GET /?u=https://x/y",
        ),
        ("OPTIONS *", "OPTIONS *"),
    ];
    let rules = r#"
[[rules]]
name = "staging"
kind = "map-remote"
filter = "host:app.example.test"
to = "http://staging.example.test"
"#;
    let (ran, net) = run(
        8,
        &Setup::bound(scope(&[APP, STAGING]), RelayPolicy::Block, rules),
        |_cx, ctl| async move {
            let mut out = Vec::new();
            for (line, _) in CASES {
                let wire = format!("{line} HTTP/1.1\r\nHost: {APP}\r\n\r\n");
                out.push(send(ctl.client(), wire.as_bytes()).await);
            }
            out
        },
    );
    for reply in ran.out {
        assert_eq!(reply.expect("reply").body, "staged");
    }
    net.assert_untouched(sock(APP_IP, 80));
    let seen = net.handle(sock(STAGING_IP, 80)).requests();
    let lines: Vec<String> = seen
        .iter()
        .map(|seen| {
            let head = String::from_utf8_lossy(&seen.head);
            head.split(" HTTP/1.1")
                .next()
                .unwrap_or_default()
                .to_owned()
        })
        .collect();
    assert_eq!(lines, CASES.map(|(_, sent)| sent));
}

#[test]
fn content_only_draws_nothing_and_a_host_change_draws_one() {
    // Decided for bn-g4f (notes/m2-rules.md): a header rule that changes
    // `Host` changes the destination, so it is a new request.
    let rules = r#"
[[rules]]
name = "tag"
kind = "set-header"
filter = "path:/content"
header = "X-Tag"
value = "1"

[[rules]]
name = "rehost"
kind = "set-header"
filter = "path:/rehost"
header = "Host"
value = "staging.example.test"
"#;
    let (ran, net) = run(
        7,
        &Setup::bound(scope(&[APP, STAGING]), RelayPolicy::Block, rules),
        |_cx, ctl| async move {
            let content = send(ctl.client(), &get("/content", APP)).await;
            let rehost = send(ctl.client(), &get("/rehost", APP)).await;
            (content, rehost)
        },
    );
    let (content, rehost) = ran.out;
    assert_eq!(content.expect("content").body, "ok");
    assert_eq!(rehost.expect("rehost").body, "staged");
    assert_eq!(
        (ran.ledger, ran.handed),
        (1, 1),
        "only the host change spent"
    );
    assert!(has_tag(&ran.flows[0], EDITED_CONTENT_TAG));
    assert!(has_tag(&ran.flows[1], EDITED_DESTINATION_TAG));
    assert_eq!(net.handle(sock(STAGING_IP, 80)).requests().len(), 1);
}

#[test]
fn map_remote_to_an_out_of_scope_or_off_pass_address_reaches_no_peer() {
    // Out of scope: refused by the stage, naming the rule.
    let rules = r#"
[[rules]]
name = "away"
kind = "map-remote"
to = "http://third.example.net"
"#;
    let (ran, net) = run(
        8,
        &Setup::bound(scope(&[APP]), RelayPolicy::Allow, rules),
        |_cx, ctl| async move { send(ctl.client(), &get("/", APP)).await },
    );
    assert_refused(
        ran.out.as_ref(),
        "out-of-scope",
        &["rule `away`", "teapot scope add third.example.net"],
    );
    net.assert_no_peer_reached();
    assert_eq!(ran.handed, 0);

    // In scope but not on the pass: refused by the pass's address check.
    let rules = r#"
[[rules]]
name = "off"
kind = "map-remote"
to = "http://offpass.example.test"
"#;
    let (ran, net) = run(
        9,
        &Setup::bound(scope(&[APP, OFFPASS]), RelayPolicy::Allow, rules),
        |_cx, ctl| async move { send(ctl.client(), &get("/", APP)).await },
    );
    let reply = ran.out.expect("reply");
    assert_eq!(reply.status, 403, "{reply:?}");
    assert_eq!(reply.code().as_deref(), Some("address-not-listed"));
    net.assert_no_peer_reached();
    assert_eq!(ran.flows[0].provenance, Provenance::Originated);
}

#[test]
fn map_remote_to_teapots_own_listener_is_refused_by_the_loop_guard() {
    let rules = r#"
[[rules]]
name = "loop"
kind = "map-remote"
filter = "host:app.example.test"
to = "http://127.0.0.1:8080"
"#;
    let (ran, net) = run(
        10,
        &Setup::unbound(scope(&[APP, "127.0.0.1"]), rules),
        |_cx, ctl| async move { send(ctl.client(), &get("/", APP)).await },
    );
    let reply = ran.out.expect("reply");
    assert_eq!(reply.status, 403, "{reply:?}");
    assert_eq!(reply.code().as_deref(), Some("loop-detected"));
    assert_eq!(dials(&net), Vec::<SocketAddr>::new());
    net.assert_no_peer_reached();
    assert_eq!(
        ran.flows.len(),
        1,
        "one flow: the proxy never reached itself"
    );
}

// ---- inside an intercepted tunnel (bn-etr1) ----------------------------------------
//
// Lead decision: the `CONNECT` authority and the client's TLS server name are
// facts of the client-side connection. A request a stage moved is judged as
// it will be sent; every other request keeps the rule that the tunnel's
// names must agree with the request's.

/// The flow a rule edited (the tunnel's own `CONNECT` flow carries no rule tag).
fn edited<'a>(flows: &'a [Flow], rule: &str) -> &'a Flow {
    flows
        .iter()
        .find(|f| has_tag(f, &format!("rule:{rule}")))
        .unwrap_or_else(|| panic!("no flow for rule {rule}: {flows:?}"))
}

#[test]
fn a_moved_request_inside_a_tunnel_reaches_the_new_host_with_its_server_name() {
    // `map-remote`, and a `set-header` that changes `Host` (which moves the
    // destination with it, notes/m2-rules.md).
    let map_remote = r#"
[[rules]]
name = "move"
kind = "map-remote"
filter = "host:app.example.test"
to = "https://staging.example.test"
"#;
    let rehost = r#"
[[rules]]
name = "move"
kind = "set-header"
filter = "host:app.example.test"
header = "Host"
value = "staging.example.test"
"#;
    for (seed, rules) in [(20, map_remote), (21, rehost)] {
        let (ran, net) = run(
            seed,
            &Setup::bound(scope(&[APP, STAGING]), RelayPolicy::Block, rules),
            |_cx, ctl| async move {
                send_in_tls(&ctl, "app.example.test:443", APP, &get("/x", APP)).await
            },
        );
        let (established, reply) = ran.out;
        assert_eq!(established, 200, "seed {seed}");
        assert_eq!(reply.expect("reply").body, "staged", "seed {seed}");
        // The old host is never contacted; the new one gets its own name as
        // the TLS server name and in `Host`.
        assert_eq!(dials(&net), [sock(STAGING_IP, 443)], "seed {seed}");
        net.assert_untouched(sock(APP_IP, 443));
        let conns = net.handle(sock(STAGING_IP, 443)).connections();
        assert_eq!(conns.len(), 1, "seed {seed}");
        assert_eq!(conns[0].sni.as_deref(), Some(STAGING), "seed {seed}");
        assert_eq!(conns[0].requests[0].host.as_deref(), Some(STAGING));
        // A new request: one unit, in the ledger itself.
        assert_eq!((ran.ledger, ran.handed), (1, 1), "seed {seed}");
        let flow = edited(&ran.flows, "move");
        assert_eq!(flow.provenance, Provenance::Originated);
        assert!(has_tag(flow, EDITED_DESTINATION_TAG), "{flow:?}");
        let to = flow.destination.as_ref().expect("destination");
        assert_eq!(
            (to.scheme.to_string(), to.host.as_str(), to.port),
            ("https".to_owned(), STAGING, 443)
        );
        // The client side is recorded as it was: the tunnel was to the app.
        assert_eq!(
            flow.connection
                .connect_authority
                .as_ref()
                .map(|a| a.as_bytes().to_vec()),
            Some(b"app.example.test:443".to_vec())
        );
        assert_eq!(
            flow.connection
                .client_tls
                .as_ref()
                .and_then(|t| t.sni.as_deref()),
            Some(APP)
        );
    }
}

#[test]
fn a_moved_request_inside_a_tunnel_out_of_scope_or_off_pass_reaches_no_peer() {
    // Out of scope: the stage refuses, naming the rule and the new host.
    let rules = r#"
[[rules]]
name = "away"
kind = "map-remote"
filter = "host:app.example.test"
to = "https://third.example.net"
"#;
    let (ran, net) = run(
        22,
        &Setup::bound(scope(&[APP]), RelayPolicy::Allow, rules),
        |_cx, ctl| async move { send_in_tls(&ctl, "app.example.test:443", APP, &get("/", APP)).await },
    );
    let (established, reply) = ran.out;
    assert_eq!(established, 200);
    assert_refused(
        reply.as_ref(),
        "out-of-scope",
        &["rule `away`", "teapot scope add third.example.net"],
    );
    net.assert_no_peer_reached();
    assert_eq!(ran.handed, 0);

    // In scope but not on the pass: the pass's address check refuses, even
    // with `relay = "allow"` (an edited request is not relayed traffic).
    let rules = r#"
[[rules]]
name = "off"
kind = "map-remote"
filter = "host:app.example.test"
to = "https://offpass.example.test"
"#;
    let (ran, net) = run(
        23,
        &Setup::bound(scope(&[APP, OFFPASS]), RelayPolicy::Allow, rules),
        |_cx, ctl| async move { send_in_tls(&ctl, "app.example.test:443", APP, &get("/", APP)).await },
    );
    let (established, reply) = ran.out;
    assert_eq!(established, 200);
    let reply = reply.expect("reply");
    assert_eq!(reply.status, 403, "{reply:?}");
    assert_eq!(reply.code().as_deref(), Some("address-not-listed"));
    net.assert_no_peer_reached();
    assert_eq!(edited(&ran.flows, "off").provenance, Provenance::Originated);
}

#[test]
fn an_unedited_request_inside_a_tunnel_whose_host_disagrees_is_still_refused() {
    // A rule set that does not touch this request: it is relayed, and the
    // tunnel's names are names of the request.
    let rules = r#"
[[rules]]
name = "elsewhere"
kind = "map-remote"
filter = "path:/never"
to = "https://staging.example.test"
"#;
    for (seed, sni) in [(24, APP), (25, STAGING)] {
        let (ran, net) = run(
            seed,
            &Setup::bound(scope(&[APP, STAGING]), RelayPolicy::Allow, rules),
            move |_cx, ctl| async move {
                send_in_tls(&ctl, "app.example.test:443", sni, &get("/", STAGING)).await
            },
        );
        let (established, reply) = ran.out;
        assert_eq!(established, 200, "seed {seed}");
        assert_refused(reply.as_ref(), "host-disagrees", &[]);
        net.assert_no_peer_reached();
        assert!(
            ran.flows
                .iter()
                .all(|f| f.provenance == Provenance::Relayed),
            "{:?}",
            ran.flows
        );
    }
}

#[test]
fn a_content_only_edit_inside_a_tunnel_keeps_the_strict_rule() {
    let rules = r#"
[[rules]]
name = "tag"
kind = "set-header"
header = "X-Tag"
value = "1"
"#;
    // A `Host` that agrees with the tunnel: sent, to the tunnel's host.
    let (ran, net) = run(
        26,
        &Setup::bound(scope(&[APP, STAGING]), RelayPolicy::Block, rules),
        |_cx, ctl| async move { send_in_tls(&ctl, "app.example.test:443", APP, &get("/", APP)).await },
    );
    assert_eq!(ran.out.1.expect("reply").body, "ok");
    let conns = net.handle(sock(APP_IP, 443)).connections();
    assert_eq!(conns.len(), 1);
    assert_eq!(conns[0].sni.as_deref(), Some(APP));
    assert_eq!(
        (ran.ledger, ran.handed),
        (0, 0),
        "a content edit spends nothing"
    );
    assert!(has_tag(edited(&ran.flows, "tag"), EDITED_CONTENT_TAG));

    // A `Host` that disagrees with the tunnel: edited in content only, so
    // the tunnel's names still count, and the request is refused.
    let (ran, net) = run(
        27,
        &Setup::bound(scope(&[APP, STAGING]), RelayPolicy::Block, rules),
        |_cx, ctl| async move {
            send_in_tls(&ctl, "app.example.test:443", APP, &get("/", STAGING)).await
        },
    );
    assert_refused(ran.out.1.as_ref(), "host-disagrees", &[]);
    net.assert_no_peer_reached();
    let flow = edited(&ran.flows, "tag");
    assert!(has_tag(flow, EDITED_CONTENT_TAG) && !has_tag(flow, EDITED_DESTINATION_TAG));
    assert_eq!((ran.ledger, ran.handed), (0, 0));
}

// ---- map-local --------------------------------------------------------------------

const MAP_LOCAL: &str = r#"
[[rules]]
name = "fixture"
kind = "map-local"
filter = "path:/config.json"
path = "fixtures/answer.json"
content-type = "application/json"
"#;

#[test]
fn an_unapproved_map_local_rule_reads_no_file() {
    let (ran, net) = run(
        11,
        &Setup::unbound(scope(&[APP]), MAP_LOCAL),
        |_cx, ctl| async move { send(ctl.client(), &get("/config.json", APP)).await },
    );
    // The rule is not loaded: the request goes on unchanged.
    assert_eq!(ran.out.expect("reply").body, "ok");
    assert_eq!(ran.reads, 0, "no file read");
    assert_eq!(ran.disabled.len(), 1);
    let disabled = &ran.disabled[0];
    assert_eq!(disabled.why, DisabledWhy::Unapproved);
    assert!(
        disabled
            .target
            .as_ref()
            .is_some_and(|t| t.ends_with("fixtures/answer.json")),
        "{disabled:?}"
    );
    assert!(disabled.describe().contains("not approved"), "{disabled:?}");
    assert_eq!(dials(&net), [sock(APP_IP, 80)]);
    assert!(!has_tag(&ran.flows[0], "rule:fixture"));
}

#[test]
fn an_approved_map_local_rule_answers_from_its_file() {
    let setup = Setup {
        approve: vec!["fixture"],
        ..Setup::bound(scope(&[APP]), RelayPolicy::Allow, MAP_LOCAL)
    };
    let (ran, net) = run(12, &setup, |_cx, ctl| async move {
        let mapped = send(ctl.client(), &get("/config.json", APP)).await;
        let other = send(ctl.client(), &get("/other", APP)).await;
        (mapped, other)
    });
    let (mapped, other) = ran.out;
    let mapped = mapped.expect("mapped");
    assert_eq!(mapped.status, 200);
    assert_eq!(mapped.body.as_bytes(), MAPPED);
    assert!(
        mapped.head.contains("Content-Type: application/json\r\n"),
        "{mapped:?}"
    );
    assert_eq!(other.expect("other").body, "ok");
    assert_eq!(ran.reads, 1);
    assert!(ran.disabled.is_empty(), "{:?}", ran.disabled);
    // Only the unmatched request reached the app.
    let seen: Vec<String> = net
        .handle(sock(APP_IP, 80))
        .requests()
        .iter()
        .map(|r| r.target.clone())
        .collect();
    assert_eq!(seen, ["/other"]);
    assert!(has_tag(&ran.flows[0], "rule:fixture"));
    assert_eq!(ran.flows[0].provenance, Provenance::Relayed);
}

// ---- replace ----------------------------------------------------------------------

#[test]
fn replace_rewrites_buffered_bodies_both_ways_and_skips_streamed_ones() {
    let rules = r#"
[[rules]]
name = "unsecret"
kind = "replace"
filter = "method:POST"
pattern = "secret"
replacement = "public"

[[rules]]
name = "shout"
kind = "replace"
direction = "response"
pattern = "o(k)"
replacement = "O$1!"
regex = true
"#;
    let setup = Setup {
        buffer_limit: Some(64),
        ..Setup::unbound(scope(&[APP]), rules)
    };
    let long = format!("{}secret", "x".repeat(80));
    let (ran, net) = run(13, &setup, move |_cx, ctl| async move {
        let short = send(ctl.client(), &post(APP, "a secret b")).await;
        let streamed = send(ctl.client(), &post(APP, &long)).await;
        (short, streamed)
    });
    let (short, streamed) = ran.out;
    let short = short.expect("short");
    assert_eq!(short.body, "Ok!", "response body replaced");
    assert!(
        short.head.to_lowercase().contains("content-length: 3\r\n"),
        "{short:?}"
    );
    let seen = net.handle(sock(APP_IP, 80)).requests();
    assert_eq!(seen[0].body, b"a public b");
    let head = String::from_utf8_lossy(&seen[0].head).to_lowercase();
    assert!(head.contains("content-length: 10"), "{head}");
    // Over the buffer limit: streamed, untouched, and the flow says so.
    assert_eq!(streamed.expect("streamed").status, 200);
    assert!(String::from_utf8_lossy(&seen[1].body).ends_with("secret"));
    let flow = &ran.flows[0];
    assert!(has_tag(flow, "rule:unsecret") && has_tag(flow, EDITED_CONTENT_TAG));
    assert_eq!(flow.provenance, Provenance::Originated);
    assert!(
        has_tag(&ran.flows[1], BODY_STAGES_SKIPPED_TAG),
        "{:?}",
        ran.flows[1].annotations
    );
    assert!(!has_tag(&ran.flows[1], "rule:unsecret"));
}

#[test]
fn replace_on_header_values() {
    let rules = r#"
[[rules]]
name = "token"
kind = "replace"
target = "headers"
pattern = "tok-[0-9]+"
replacement = "tok-lab"
regex = true
"#;
    let (ran, net) = run(
        14,
        &Setup::unbound(scope(&[APP]), rules),
        |_cx, ctl| async move {
            send(
                ctl.client(),
                b"GET / HTTP/1.1\r\nHost: app.example.test\r\nAuthorization: Bearer tok-123\r\n\r\n",
            )
            .await
        },
    );
    assert_eq!(ran.out.expect("reply").status, 200);
    let seen = net.handle(sock(APP_IP, 80)).requests();
    let head = String::from_utf8_lossy(&seen[0].head).into_owned();
    assert!(head.contains("Authorization: Bearer tok-lab\r\n"), "{head}");
    assert_eq!(
        header(&ran.flows[0].request, "authorization"),
        Some(&b"Bearer tok-123"[..])
    );
}

// ---- the set in force -------------------------------------------------------------

#[test]
fn a_replaced_rule_set_applies_from_the_next_request() {
    let rules = r#"
[[rules]]
name = "off"
kind = "block"
enabled = false
"#;
    let (ran, net) = run(
        15,
        &Setup::unbound(scope(&[APP]), rules),
        |_cx, ctl| async move {
            let before = send(ctl.client(), &get("/", APP)).await;
            let config = Config::parse_with(
                Path::new("config.toml"),
                "[[rules]]\nname = \"on\"\nkind = \"block\"\n",
                SECTIONS,
            )
            .expect("config");
            let approvals = ApprovalStore::new("/nonexistent-rules-lab");
            ctl.rules.replace(RuleSet::compile(
                &config.section().expect("rules"),
                &LoadContext {
                    project_id: PROJECT_ID,
                    project_root: Path::new("/"),
                    approvals: &approvals,
                },
            ));
            let after = send(ctl.client(), &get("/", APP)).await;
            (before, after)
        },
    );
    let (before, after) = ran.out;
    assert_eq!(before.expect("before").status, 200);
    assert_refused(after.as_ref(), "blocked-by-rule", &["rule `on`"]);
    assert_eq!(ran.disabled[0].why, DisabledWhy::Off);
    assert_eq!(net.handle(sock(APP_IP, 80)).requests().len(), 1);
}

// ---- stop (bn-27oj) ----------------------------------------------------------------

/// What a client saw of a request sent while the peer never answers, and
/// when (virtual time) it saw it, from the moment a stop was ordered.
struct Cut {
    reply: Option<Reply>,
    waited: Duration,
}

fn stop_during_silent_peer(seed: u64, rules: &str, stop_it: bool) -> (Ran<Cut>, VirtualNet) {
    let setup = Setup {
        silent_app: true,
        ..Setup::bound(scope(&[APP]), RelayPolicy::Block, rules)
    };
    run(seed, &setup, move |cx, ctl| async move {
        let stopper = ctl.stop.clone();
        let ordered = Arc::new(std::sync::Mutex::new(None));
        if stop_it {
            let slot = Arc::clone(&ordered);
            cx.spawn(move |scx| async move {
                sleep(scx.now(), Duration::from_secs(2)).await;
                *slot.lock().expect("slot") = Some(scx.now());
                stopper.stop(StopReason::Operator, "lab");
            })
            .expect("spawn stopper");
        }
        let reply = send(ctl.client(), &get("/", APP)).await;
        let at = cx.now();
        let from = ordered.lock().expect("slot").unwrap_or(at);
        Cut {
            reply,
            waited: Duration::from_nanos(at.duration_since(from)),
        }
    })
}

#[test]
fn a_stop_cuts_a_rule_edited_request_waiting_on_a_silent_peer() {
    let rules = r#"
[[rules]]
name = "debug"
kind = "set-header"
header = "X-Debug"
value = "1"
"#;
    let (ran, net) = stop_during_silent_peer(30, rules, true);
    // The peer would time the wait out after 11 s: the stop ended it at once.
    assert!(
        ran.out.waited <= Duration::from_secs(1),
        "{:?}",
        ran.out.waited
    );
    let reply = ran.out.reply.expect("a reply");
    assert_eq!(reply.code().as_deref(), Some("operator"), "{reply:?}");
    assert_eq!(
        net.dials().len(),
        1,
        "the request was sent once, never retried"
    );
    let flow = edited(&ran.flows, "debug");
    assert_eq!(flow.provenance, Provenance::Originated);
    assert!(
        has_tag(flow, OPERATOR_STOPPED_TAG),
        "{:?}",
        flow.annotations
    );
}

#[test]
fn a_stop_does_not_cut_an_unedited_relayed_request_waiting_on_the_peer() {
    // No rule edits the request: it is relayed traffic, which a stop never
    // touches. It waits until the upstream response timeout (11 s).
    let (ran, _net) = stop_during_silent_peer(31, "", true);
    let reply = ran.out.reply.expect("a reply");
    assert_ne!(reply.code().as_deref(), Some("operator"), "{reply:?}");
    assert!(
        ran.flows.iter().all(|f| !has_tag(f, OPERATOR_STOPPED_TAG)),
        "{:?}",
        ran.flows
    );
}
