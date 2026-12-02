//! Pass-gate test suite, plan 14 and 9.5 (bn-1fe): the evidence that teapot
//! stays inside what the system owner approved.
//!
//! # How every case runs
//!
//! The whole engine, as in production: `listener::serve` with the production
//! `Dispatcher` on a `VirtualNet` listener, so client bytes go in at the
//! listener and pass through the real HTTP/1 loop (`relay::http1`: the
//! pipeline's request gate, then `Gate::permit_for`, then
//! `Connector::connect_for`), the real `CONNECT` path (`connect::serve`:
//! interception with the engine's minter, plain HTTP inside, raw tunnels), the
//! real connector and pool, `[hosts]` pins in front of a `ScriptedResolver`,
//! and the gate loaded from a real pass file by `gate::load::open` (mode 0600
//! in a temporary directory). When a pass is attached, the engine's own
//! re-read task runs too (`gate::watch::run`, flushing the pool on a change,
//! as `engine.rs` wires it). Time is the lab's virtual time; the gate's clock
//! is the lab clock (base 2030-01-01T00:00:00Z plus virtual time); TLS on both
//! legs uses the Ed25519 lab PKI.
//!
//! Every assertion is made where the bytes land, never from teapot's own
//! report alone:
//!
//! - **at the peer**: what each `VirtualNet` peer received (bytes, requests,
//!   `Host`, TLS server name, connections) and the net's dial ledger, which
//!   logs every connection attempt, including attempts to addresses nothing
//!   listens on. Every "no peer" case asserts both that no dial was logged and
//!   that every peer counts zero bytes ([`assert_no_peer`]);
//! - **at the client**: the status, the refusal code and the fix;
//! - **in the store**: the captured flow (state, error, destination, tags),
//!   read back from a real project store after the run.
//!
//! # Teapot's documented stricter rules
//!
//! The generative test ([`generated_requests_never_reach_a_peer_the_oracle_refuses`])
//! compares the engine with an oracle written from hallpass's
//! `Pass::permits_named` (decision.rs) and plan 9.5's rule that every name a
//! request puts on the wire is asked about. A request the oracle allows but
//! the engine refuses is a failure, unless one of these documented rules
//! (plan 9.5, `teapot_core::names`, `gate::decide`) is the reason:
//!
//! 1. [`STRICTER_NAMES_DISAGREE`]: names that disagree are refused whatever
//!    the pass says, even when every one of them is allowed (two `Host`
//!    headers, `Host` against the absolute-form authority, the `CONNECT`
//!    authority or the client's server name; `destination-disagrees` in the
//!    pipeline gate). Plan 9.5: "Two `Host` headers that disagree are refused
//!    on such a destination"; lead decision on bn-24k/bn-2mk extends it to
//!    every destination.
//! 2. [`STRICTER_MAPPED_DISAGREES`]: an IPv4 address and its IPv4-mapped
//!    IPv6 spelling (`192.0.2.20` and `[::ffff:192.0.2.20]`) in two places of
//!    one request disagree: `teapot_core::names` returns the mapped form as
//!    written (`WireHost::Address`), so extraction compares two different
//!    addresses, though the gate asks about both as the one IPv4 address. A
//!    server could read the two spellings differently, so this is the safe
//!    direction. Decided on bn-nto: kept (`host-disagrees`), the safe
//!    direction.
//! 3. [`STRICTER_NOT_CANONICAL`] (bn-nto, lead decision): teapot judges the
//!    canonical form of a name but never rewrites relayed bytes, so on an
//!    address that a destination listing names holds, a request whose name
//!    is written other than in canonical form by more than ASCII letter
//!    case (a trailing dot, a full-stop variant, a Unicode spelling) is
//!    refused with `name-not-canonical`: a server may route that spelling
//!    to another virtual host. The connector skips such an address and may
//!    dial another candidate the pass allows on a destination with no
//!    names ([`teapot_allows`]); elsewhere nothing changes.
//!
//! Two rules make the oracle itself differ from a bare `permits_named` call,
//! and are modelled in it rather than excused:
//!
//! - an IPv4-mapped IPv6 address is asked as IPv4 (plan 9.5 step 2); bare
//!   hallpass refuses the mapped form with `embedded-ipv4`;
//! - a name that cannot be read is refused everywhere, even on a destination
//!   that lists no names (plan 9.5: "teapot refuses it everywhere to keep one
//!   rule"); bare hallpass cannot be asked about it at all.
//!
//! # Findings
//!
//! A test marked `#[ignore]` here documents a gap in merged code that this
//! suite found and that was not fixed here; its doc comment says exactly what
//! happens and what should. They run with `--ignored`.
//!
//! Fixed here, small and local (bn-1fe):
//!
//! - a long refusal (a `name-not-listed` line names every listed name) was
//!   cut at `MAX_TEXT` with its `fix:` inside the cut message, so the client
//!   saw no fix. `local_reply::refused` now puts the gate's `; fix: ...` on
//!   its own line; `name-unreadable` and `request-unreadable` got a fix;
//! - the pool closed idle connections in `HashMap` order (`RandomState`,
//!   and a process-wide `UpstreamTls` id in the key), so two runs with one
//!   seed differed by a step; it now closes them oldest first.
//!
//! # Not here
//!
//! Ceilings (the exhausted ceiling, a 20-request race with 19 units left) and
//! revocation during a job are M2 (bone approach: "Window, revocation and
//! ceiling cases are M2"); edited relayed requests cannot be produced through
//! the M1 loop, which runs no request stages (`Stages::default()` in
//! `relay::http1`), so "edited" is covered by originated traffic from a job
//! listener, which the gate treats the same way (`Provenance::Originated`).

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::future::{Future, poll_fn};
use std::net::{IpAddr, SocketAddr};
use std::ops::ControlFlow;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::pin::pin;
use std::sync::Arc;
use std::task::Poll;
use std::time::Duration;

use asupersync::Cx;
use asupersync::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use asupersync::signal::ShutdownController;
use asupersync::time::sleep;
use asupersync::tls::TlsConnector;
use teapot_core::flow::Origin;
use teapot_engine::dispatch::{
    ConnContext, ConnSettings, Connection, Dispatcher, Ended, Handler, MinterSlot,
};
use teapot_engine::gate::load::{self, PassLocation, PassSource};
use teapot_engine::gate::status::GateStatus;
use teapot_engine::gate::watch::{self, RECHECK_PERIOD};
use teapot_engine::gate::{GateSettings, RelayPolicy};
use teapot_engine::listener::{self, ListenerStats, RegionMode, ServeConfig};
use teapot_engine::obs::counters::CountersSnapshot;
use teapot_engine::passthrough::Passthrough;
use teapot_engine::pipeline::provenance::ListenerRole;
use teapot_engine::relay::http1::{ConnInfo as LoopConn, RelayParts, serve_http1};
use teapot_engine::relay::timeouts::RelayTimeouts;
use teapot_engine::stream::ConnStream;
use teapot_engine::tls::client_config::{TrustSettings, UpstreamTls};
use teapot_engine::tls::intercept::Interception;
use teapot_engine::upstream::dial::Dial;
use teapot_engine::upstream::resolve::{PinTable, PinnedFirst, Resolve};
use teapot_lab::clock::LabClock;
use teapot_lab::driver::{Lab, Run as LabRun, name_task};
use teapot_lab::peer::{HttpPeer, Peer};
use teapot_lab::pki::{LabPki, Variant};
use teapot_lab::resolver::{ScriptedResolver, Step};
use teapot_lab::seed_loop::SeedLoop;
use teapot_lab::vnet::{DialRecord, NetStream, VirtualNet};
use teapot_store::backup::GcGate;
use teapot_store::blob::BlobConfig;
use teapot_store::budget::{CaptureHandle, CaptureSupervisor, SupervisorParts, SystemProbes};
use teapot_store::config::budget::BudgetConfig;
use teapot_store::config::ignore::IgnoreHosts;
use teapot_store::open::open_read;
use teapot_store::project::{Acquired, ProjectDir};
use teapot_store::writer::WriterConfig;
use time::OffsetDateTime;

// ---- the world ------------------------------------------------------------------

const PROXY: &str = "127.0.0.1:8080";
/// A job's listener: whatever arrives here is originated (plan 6.5).
const JOB: &str = "127.0.0.1:8090";

/// Names listed on the shared destination `app` (192.0.2.10).
const APP: &str = "app.example.test";
const API: &str = "api.example.test";
/// Resolves to an unlisted address first, then the listed one.
const SPLIT: &str = "split.example.test";
/// `bücher.example.test` in canonical (`xn--`) form.
const BUCHER: &str = "xn--bcher-kva.example.test";
/// Answer scripted per test (DNS rebinding).
const REBIND: &str = "rebind.example.test";
/// Only in the `[hosts]` pins, never in the scripted resolver.
const PINNED: &str = "pinned.example.test";
/// Listed, so that `straße` (`xn--strae-oqa`) is shown to be another name.
const STRASSE_LISTED: &str = "strasse.example.test";
/// Another tenant of the shared address: resolves there, never listed.
const TENANT: &str = "tenant.example.test";
/// On the unrestricted destination `open` (192.0.2.20).
const OPEN: &str = "open.example.test";
/// A third party: resolves to an address the pass does not list.
const THIRD: &str = "third.example.net";

const SHARED_IP: &str = "192.0.2.10";
const OPEN_IP: &str = "192.0.2.20";
const REDIRECT_IP: &str = "192.0.2.30";
const V6_IP: &str = "2001:db8::10";
const UNLISTED_IP: &str = "198.51.100.9";

const FROM: &str = "2029-12-31T00:00:00Z";
const UNTIL: &str = "2030-01-01T01:00:00Z";
/// Thirty seconds after the lab clock's base date.
const UNTIL_SOON: &str = "2030-01-01T00:00:30Z";

const HEADER_TIMEOUT: Duration = Duration::from_secs(5);
/// Long enough to sleep past [`UNTIL_SOON`] on a kept-alive connection.
const IDLE_TIMEOUT: Duration = Duration::from_secs(120);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(9);
const RESPONSE_TIMEOUT: Duration = Duration::from_secs(11);
const UPSTREAM_IDLE: Duration = Duration::from_secs(13);
/// Past [`UNTIL_SOON`] by ten seconds.
const PAST_THE_WINDOW: Duration = Duration::from_secs(40);
/// Lab steps for one scenario: TLS on both legs and long sleeps.
const MAX_STEPS: u64 = 1_000_000;

const OK: &[u8] = b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok";
const REDIRECT: &[u8] =
    b"HTTP/1.1 302 Found\r\nlocation: http://third.example.net/next\r\ncontent-length: 0\r\n\r\n";

fn sock(ip: &str, port: u16) -> SocketAddr {
    SocketAddr::new(ip.parse().expect("ip"), port)
}

fn ip(s: &str) -> IpAddr {
    s.parse().expect("ip")
}

fn addr(s: &str) -> SocketAddr {
    s.parse().expect("addr")
}

/// The pass the standard world uses.
#[derive(Debug, Clone)]
struct PassSpec {
    from: &'static str,
    until: &'static str,
    /// The `names` of destination `app`.
    app_names: Vec<&'static str>,
}

impl Default for PassSpec {
    fn default() -> Self {
        Self {
            from: FROM,
            until: UNTIL,
            app_names: vec![APP, API, SPLIT, BUCHER, REBIND, PINNED, STRASSE_LISTED],
        }
    }
}

impl PassSpec {
    fn text(&self) -> String {
        let names = quoted(&self.app_names);
        format!(
            r#"format = 1
id = "pass-gate-lab"
name = "pass gate lab"

[approval]
owner = "Owner"
reference = "lab"
operator = "tester"
valid_from = "{from}"
valid_until = "{until}"
revoked = false

[[destination]]
label = "app"
address = "{SHARED_IP}"
protocol = "tcp"
ports = [80, 443]
names = [{names}]

[[destination]]
label = "open"
address = "{OPEN_IP}"
protocol = "tcp"
ports = [22, 80, 443]

[[destination]]
label = "redirector"
address = "{REDIRECT_IP}"
protocol = "tcp"
ports = 80

[[destination]]
label = "v6"
address = "{V6_IP}"
protocol = "tcp"
ports = 80
"#,
            from = self.from,
            until = self.until,
        )
    }
}

fn quoted(names: &[&str]) -> String {
    names
        .iter()
        .map(|n| format!("\"{n}\""))
        .collect::<Vec<_>>()
        .join(", ")
}

fn write_pass(path: &Path, text: &str) {
    std::fs::write(path, text).expect("write pass");
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).expect("chmod");
}

/// bn-3qv6: [`write_pass`] for a pass that is on disk before the run, as an
/// operator's pass is: its modification time is a minute ago. Hallpass reads
/// a file modified in the last 250 ms again once 250 ms have passed (a save
/// in progress can leave a valid prefix that grants more), a real sleep
/// outside the lab clock. Every run wrote its pass just before it loaded
/// it, so each run slept 250 ms: the generative test's 400 runs took 100 s.
/// A pass edited during a run is written with [`write_pass`] and still
/// settles as hallpass requires.
fn write_settled_pass(path: &Path, text: &str) {
    write_pass(path, text);
    let a_minute_ago = std::time::SystemTime::now() - Duration::from_secs(60);
    std::fs::File::options()
        .write(true)
        .open(path)
        .and_then(|file| file.set_modified(a_minute_ago))
        .expect("pass modification time");
}

/// TLS: teapot's CA (the minter, trusted by the test clients) and the
/// origins' CA (trusted by the connector). Both made at the lab clock's base
/// date, outside any task, so the bytes repeat per seed.
#[derive(Clone)]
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

/// What lives on the network, and what names mean.
struct World {
    net: VirtualNet,
    resolver: ScriptedResolver,
    pki: Option<Pki>,
}

fn echo() -> Peer {
    Peer::handler(|_cx, conn| async move {
        let mut s = conn.stream;
        let mut buf = vec![0_u8; 1024];
        while let Ok(n) = s.read(&mut buf).await {
            if n == 0 || s.write_all(&buf[..n]).await.is_err() {
                break;
            }
        }
        let _ = s.shutdown().await;
    })
}

fn http_ok() -> Peer {
    Peer::http(HttpPeer::new().respond(OK))
}

/// The standard world: peers on every address and port a case could reach
/// (listed or not), so a wrong dial always shows at a peer.
fn standard_world(seed: u64) -> World {
    let pki = Pki::new(seed);
    let net = VirtualNet::new();
    let https = |name: &str| {
        Peer::http(
            HttpPeer::new()
                .respond(OK)
                .tls(pki.origin.acceptor(name, Variant::Valid).expect("acceptor")),
        )
    };
    net.peer(sock(SHARED_IP, 80), http_ok());
    net.peer(sock(SHARED_IP, 443), https(APP));
    net.peer(sock(SHARED_IP, 8080), http_ok());
    net.peer(sock(SHARED_IP, 22), echo());
    net.peer(sock(OPEN_IP, 80), http_ok());
    net.peer(sock(OPEN_IP, 443), https(OPEN));
    net.peer(sock(OPEN_IP, 22), echo());
    net.peer(
        sock(REDIRECT_IP, 80),
        Peer::http(HttpPeer::new().respond(REDIRECT)),
    );
    net.peer(sock(V6_IP, 80), http_ok());
    net.peer(sock(UNLISTED_IP, 80), http_ok());
    net.peer(sock(UNLISTED_IP, 443), https(THIRD));
    net.peer(sock(UNLISTED_IP, 22), echo());
    let shared = ip(SHARED_IP);
    let resolver = ScriptedResolver::new()
        .script(APP, [Step::answer([shared])])
        .script(API, [Step::answer([shared])])
        .script(BUCHER, [Step::answer([shared])])
        .script("xn--strae-oqa.example.test", [Step::answer([shared])])
        .script(TENANT, [Step::answer([shared])])
        .script(SPLIT, [Step::answer([ip(UNLISTED_IP), shared])])
        .script(OPEN, [Step::answer([ip(OPEN_IP)])])
        .script(THIRD, [Step::answer([ip(UNLISTED_IP)])])
        .script(
            "mapped.example.test",
            [Step::answer([ip("::ffff:198.51.100.9")])],
        )
        .script(
            "mappedopen.example.test",
            [Step::answer([ip("::ffff:192.0.2.20")])],
        )
        .script(
            "nat64.example.test",
            [Step::answer([ip("64:ff9b::c000:214")])],
        );
    World {
        net,
        resolver,
        pki: Some(pki),
    }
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
        let acquired = dir.acquire("pass-gate-test").expect("acquire");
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
            .prepare(
                "SELECT id, state, provenance, scheme, host, port, status, error \
                 FROM flows ORDER BY id",
            )
            .expect("prepare");
        let rows: Vec<(i64, FlowRow)> = stmt
            .query_map((), |r| {
                Ok((
                    r.get(0)?,
                    FlowRow {
                        state: r.get(1)?,
                        provenance: r.get(2)?,
                        scheme: r.get(3)?,
                        host: r.get(4)?,
                        port: r.get(5)?,
                        status: r.get(6)?,
                        error: r.get(7)?,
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
    scheme: Option<String>,
    host: Option<String>,
    port: Option<i64>,
    status: Option<i64>,
    error: Option<String>,
    tags: Vec<String>,
}

impl FlowRow {
    /// True when the flow records a gate refusal with `code`.
    fn refused_with(&self, code: &str) -> bool {
        self.state == "error"
            && self
                .error
                .as_deref()
                .is_some_and(|e| e.contains(&format!("refused ({code})")))
    }
}

// ---- the engine ---------------------------------------------------------------------

/// What pass the engine starts with.
#[derive(Debug, Clone)]
enum PassFile {
    /// No pass: unbound.
    None,
    /// A pass file with this text.
    Text(String),
    /// A pass named on the command line whose file does not exist.
    Missing,
}

#[derive(Debug, Clone)]
struct Setup {
    pass: PassFile,
    relay: RelayPolicy,
    required: bool,
    capture: bool,
    pins: Vec<(&'static str, Vec<IpAddr>)>,
    workers: usize,
    /// `[ignore-hosts]`: hosts relayed as pass-through tunnels (bn-2iq).
    ignore: Vec<&'static str>,
}

impl Default for Setup {
    fn default() -> Self {
        Self {
            pass: PassFile::Text(PassSpec::default().text()),
            relay: RelayPolicy::Block,
            required: false,
            capture: true,
            pins: vec![(PINNED, vec![ip(SHARED_IP)])],
            workers: 2,
            ignore: Vec::new(),
        }
    }
}

impl Setup {
    fn pass(spec: &PassSpec) -> Self {
        Self {
            pass: PassFile::Text(spec.text()),
            ..Self::default()
        }
    }

    fn relay(relay: RelayPolicy) -> Self {
        Self {
            relay,
            ..Self::default()
        }
    }

    fn unbound() -> Self {
        Self {
            pass: PassFile::None,
            relay: RelayPolicy::Allow,
            ..Self::default()
        }
    }
}

/// What a scenario can reach while it runs.
#[derive(Clone)]
struct Ctl {
    net: VirtualNet,
    pass_path: Option<PathBuf>,
    tls: Option<rustls::ClientConfig>,
}

impl Ctl {
    fn client(&self) -> NetStream {
        self.net.client(addr(PROXY)).expect("client")
    }

    fn job_client(&self) -> NetStream {
        self.net.client(addr(JOB)).expect("job client")
    }

    fn connector(&self) -> TlsConnector {
        TlsConnector::new(self.tls.clone().expect("a world with TLS"))
    }

    /// Rewrites the pass file, as the owner would.
    fn rewrite_pass(&self, text: &str) {
        write_pass(self.pass_path.as_deref().expect("a pass"), text);
    }
}

/// What a run gave: the scenario's result, the health counters, the gate's
/// status and (with capture) every flow.
#[derive(Debug, Clone)]
struct Ran<T> {
    out: T,
    counters: CountersSnapshot,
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

/// Runs the engine on `world` with `setup`, the client scenario `scenario`,
/// then shuts down; asserts both listeners stopped quiescent.
#[allow(
    clippy::too_many_lines,
    reason = "builds and tears down one engine in order; splitting it hides the wiring"
)]
fn run_lab<T, F, Fut>(seed: u64, world: &World, setup: Setup, scenario: F) -> LabRun<Ran<T>>
where
    T: Send + 'static,
    F: FnOnce(Cx, Ctl) -> Fut + Send + 'static,
    Fut: Future<Output = T> + Send + 'static,
{
    let store = setup.capture.then(Store::start);
    let capture = store.as_ref().map(Store::handle);
    let dir = tempfile::tempdir().expect("tempdir");
    let location = match &setup.pass {
        PassFile::None => None,
        PassFile::Text(text) => {
            let path = dir.path().join("engagement.pass.toml");
            write_settled_pass(&path, text);
            Some(PassLocation {
                path,
                source: PassSource::Flag,
            })
        }
        PassFile::Missing => Some(PassLocation {
            path: dir.path().join("missing.pass.toml"),
            source: PassSource::Flag,
        }),
    };
    let net = world.net.clone();
    let resolver = world.resolver.clone();
    let pki = world.pki.clone();
    let ignore = IgnoreHosts(setup.ignore.iter().map(|h| (*h).to_owned()).collect());
    let interception = Arc::new(
        Interception::default()
            .with_passthrough(Passthrough::from_config(&ignore).expect("ignore-hosts")),
    );
    let ctl = Ctl {
        net: net.clone(),
        pass_path: location.as_ref().map(|l| l.path.clone()),
        tls: pki
            .as_ref()
            .map(|p| p.teapot.client_config().expect("client config")),
    };
    let run = Lab::new("pass gate")
        .workers(setup.workers)
        .max_steps(MAX_STEPS)
        .run(seed, move |cx| async move {
            let peers = net.start(&cx).expect("peers");
            let main = net.listen(addr(PROXY));
            let job = net.listen(addr(JOB));
            let clock = LabClock::default().shared();
            let settings = GateSettings {
                relay: setup.relay,
                required: setup.required,
            };
            let gate = Arc::new(load::open(location.as_ref(), settings, clock.clone()));
            let tls = pki.as_ref().map(|pki| {
                UpstreamTls::new(
                    clock.clone(),
                    &TrustSettings::only(vec![pki.origin.root().cert_der().to_vec()]),
                )
                .expect("upstream tls")
            });
            let minter = Arc::new(pki.as_ref().map_or_else(MinterSlot::default, |pki| {
                MinterSlot::new(pki.teapot.minter())
            }));
            let pins: PinTable = setup
                .pins
                .iter()
                .map(|(n, a)| ((*n).to_owned(), a.clone()))
                .collect();
            let ctx = Arc::new(
                ConnContext {
                    capture,
                    minter,
                    interception,
                    relay: RelayTimeouts {
                        upstream_response: RESPONSE_TIMEOUT,
                        upstream_idle: UPSTREAM_IDLE,
                        capture_give_up: Duration::from_secs(30),
                    },
                    ..ConnContext::new(
                        clock,
                        Arc::new(PinnedFirst::new(pins, resolver)),
                        Arc::new(net.clone()),
                        ConnSettings {
                            upstream_timeout: CONNECT_TIMEOUT,
                            ..ConnSettings::new(HEADER_TIMEOUT, IDLE_TIMEOUT)
                        },
                    )
                }
                .with_relay(RelayParts {
                    tls,
                    ..RelayParts::new(Arc::clone(&gate), vec![addr(PROXY), addr(JOB)])
                }),
            );
            let counters = Arc::clone(&ctx.counters);
            let shutdown = Arc::new(ShutdownController::new());
            let serve = |name: &'static str, listener: teapot_lab::vnet::NetListener, job: bool| {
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
            // The engine's re-read of the pass (engine.rs, bn-2g9): a change
            // flushes pooled connections the gate no longer admits.
            let mut watch_task = {
                let gate = Arc::clone(&gate);
                let connector = Arc::clone(&ctx.connector);
                let mut rx = shutdown.subscribe();
                let bound = gate.is_bound();
                cx.spawn(move |wcx| async move {
                    name_task(&wcx, "pass-watch");
                    if !bound {
                        return;
                    }
                    let mut run = pin!(watch::run(&wcx, &gate, RECHECK_PERIOD, |_| {
                        gate.flush_disallowed(connector.pool());
                        ControlFlow::Continue(())
                    }));
                    let mut stopped = pin!(async move { rx.wait().await });
                    poll_fn(|task| {
                        if run.as_mut().poll(task).is_ready() {
                            return Poll::Ready(());
                        }
                        stopped.as_mut().poll(task)
                    })
                    .await;
                })
                .expect("spawn watch")
            };
            let out = scenario(cx.clone(), ctl).await;
            // Let connections the client left end by themselves first.
            sleep(cx.now(), Duration::from_millis(50)).await;
            let status = gate.status();
            shutdown.shutdown();
            for task in [&mut main_task, &mut job_task] {
                let report = task.join(&cx).await.expect("serve task").expect("serve");
                assert!(report.quiescent, "{report:?}");
                assert_eq!(report.stragglers, 0);
            }
            watch_task.join(&cx).await.expect("watch task");
            // The pool (idle upstream connections) goes with the context.
            drop(ctx);
            peers.stop(&cx).await;
            Ran {
                out,
                counters: counters.snapshot(),
                gate: status,
                flows: Vec::new(),
            }
        });
    let LabRun { mut output, report } = run;
    if let Some(store) = store {
        output.flows = store.flows();
    }
    drop(dir);
    LabRun { output, report }
}

/// [`run_lab`] on the standard world, without the lab report.
fn run<T, F, Fut>(seed: u64, setup: Setup, scenario: F) -> (Ran<T>, VirtualNet, ScriptedResolver)
where
    T: Send + 'static,
    F: FnOnce(Cx, Ctl) -> Fut + Send + 'static,
    Fut: Future<Output = T> + Send + 'static,
{
    let world = standard_world(seed);
    let ran = run_lab(seed, &world, setup, scenario).output;
    (ran, world.net, world.resolver)
}

// ---- the client -----------------------------------------------------------------------

/// One response as the client read it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Reply {
    status: u16,
    head: String,
    body: String,
}

impl Reply {
    /// The refusal code: the `code:` line of a local reply, else the
    /// `refused (CODE)` of a `CONNECT` refusal.
    fn code(&self) -> Option<String> {
        if let Some(line) = self.body.lines().find_map(|l| l.strip_prefix("code: ")) {
            return Some(line.to_owned());
        }
        let (_, rest) = self.body.split_once("refused (")?;
        rest.split_once(')').map(|(code, _)| code.to_owned())
    }

    fn has_fix(&self) -> bool {
        self.body.contains("fix: ")
    }

    fn header(&self, name: &str) -> Option<String> {
        self.head.lines().skip(1).find_map(|l| {
            let (n, v) = l.split_once(':')?;
            n.eq_ignore_ascii_case(name).then(|| v.trim().to_owned())
        })
    }
}

/// Reads one response: the head, then a `Content-Length` body (or, with
/// none and not `head_only`, to the end of the stream). `None` when the
/// stream ends before a head.
async fn read_reply<S: AsyncRead + Unpin>(stream: &mut S, head_only: bool) -> Option<Reply> {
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
    let length = head.lines().find_map(|l| {
        let (n, v) = l.split_once(':')?;
        n.eq_ignore_ascii_case("content-length")
            .then(|| v.trim().parse::<usize>().ok())
            .flatten()
    });
    if !head_only {
        match length {
            Some(len) => {
                while body.len() < len {
                    match stream.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => body.extend_from_slice(&buf[..n]),
                    }
                }
            }
            None => {
                let _ = stream.read_to_end(&mut body).await;
            }
        }
    }
    Some(Reply {
        status,
        head,
        body: String::from_utf8_lossy(&body).into_owned(),
    })
}

/// A request with these `Host` values (raw bytes, so a test can send any).
fn request(target: &str, hosts: &[&[u8]]) -> Vec<u8> {
    let mut out = format!("GET {target} HTTP/1.1\r\n").into_bytes();
    for host in hosts {
        out.extend_from_slice(b"Host: ");
        out.extend_from_slice(host);
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"\r\n");
    out
}

/// `GET /` with one `Host`.
fn get(host: &str) -> Vec<u8> {
    request("/", &[host.as_bytes()])
}

fn connect(authority: &str) -> Vec<u8> {
    format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n").into_bytes()
}

/// Sends `bytes` on a new client connection and reads one reply.
async fn send_one(ctl: &Ctl, bytes: &[u8]) -> Option<Reply> {
    let mut c = ctl.client();
    c.write_all(bytes).await.expect("write");
    read_reply(&mut c, false).await
}

/// Sends `connect` then, once established, `inner` as plain HTTP inside;
/// the `CONNECT` reply and the inner one.
async fn send_in_connect(ctl: &Ctl, authority: &str, inner: &[u8]) -> (Reply, Option<Reply>) {
    let mut c = ctl.client();
    c.write_all(&connect(authority)).await.expect("write");
    let established = read_reply(&mut c, true).await.expect("connect reply");
    if established.status != 200 {
        return (established, None);
    }
    c.write_all(inner).await.expect("write inner");
    let inner = read_reply(&mut c, false).await;
    (established, inner)
}

/// `CONNECT authority`, TLS with server name `sni` through teapot's leaf,
/// then each of `requests` in turn on the one TLS stream.
async fn send_in_tls(
    ctl: &Ctl,
    authority: &str,
    sni: &str,
    requests: Vec<Vec<u8>>,
) -> (Reply, Vec<Option<Reply>>) {
    let mut c = ctl.client();
    c.write_all(&connect(authority)).await.expect("write");
    let established = read_reply(&mut c, true).await.expect("connect reply");
    if established.status != 200 {
        return (established, Vec::new());
    }
    let mut tls = ctl
        .connector()
        .connect(sni, c)
        .await
        .expect("handshake with teapot's leaf");
    let mut replies = Vec::new();
    for bytes in requests {
        if tls.write_all(&bytes).await.is_err() {
            replies.push(None);
            break;
        }
        replies.push(read_reply(&mut tls, false).await);
    }
    (established, replies)
}

// ---- assertions -----------------------------------------------------------------------

/// The pattern of every "no peer" case (bone, acceptance criteria 2 and 3):
/// the net logged no connection attempt at all, and every peer counts zero
/// bytes received (and sent).
#[track_caller]
fn assert_no_peer(net: &VirtualNet) {
    net.assert_no_dials();
    for peer in net.peer_addrs() {
        let handle = net.handle(peer);
        assert_eq!(handle.bytes_received(), 0, "{peer} received bytes");
        assert_eq!(handle.bytes_sent(), 0, "{peer} sent bytes");
        assert!(handle.connections().is_empty(), "{peer} was connected to");
    }
    net.assert_no_peer_reached();
}

/// A refusal the client can act on: the status, the stable code and a fix.
#[track_caller]
fn assert_refusal(reply: Option<&Reply>, status: u16, code: &str) {
    let reply = reply.expect("a reply");
    assert_eq!(reply.status, status, "{reply:?}");
    assert_eq!(reply.code().as_deref(), Some(code), "{reply:?}");
    if code == "out-of-scope" {
        // The scope refusal's fix is the exact command (bn-1xl).
        assert!(
            reply.body.contains("teapot scope add "),
            "no fix: {reply:?}"
        );
    } else {
        assert!(reply.has_fix(), "no fix: {reply:?}");
    }
}

/// A request whose destination host cannot be read: `400`, the reason
/// named, nothing forwarded.
#[track_caller]
fn assert_unreadable_destination(reply: Option<&Reply>) {
    let reply = reply.expect("a reply");
    assert_eq!(reply.status, 400, "{reply:?}");
    assert_eq!(reply.code().as_deref(), Some("bad-request"), "{reply:?}");
    assert!(
        reply
            .body
            .contains("no destination: the host cannot be read"),
        "{reply:?}"
    );
    assert!(reply.has_fix(), "{reply:?}");
}

/// Exactly the given engine dials, in order.
#[track_caller]
fn assert_dials(net: &VirtualNet, want: &[SocketAddr]) {
    let got: Vec<SocketAddr> = net.dials().iter().map(|d| d.addr).collect();
    assert_eq!(got, want, "{:?}", net.dials());
}

/// The `Host` of every request a peer parsed, per connection.
fn hosts_per_connection(net: &VirtualNet, at: SocketAddr) -> Vec<Vec<String>> {
    net.handle(at)
        .connections()
        .iter()
        .map(|c| {
            c.requests
                .iter()
                .map(|r| r.host.clone().unwrap_or_default())
                .collect()
        })
        .collect()
}

/// One plain request on a new connection, the whole engine around it.
fn one(seed: u64, setup: Setup, bytes: Vec<u8>) -> (Option<Reply>, Ran<()>, VirtualNet) {
    let (ran, net, _) = run(seed, setup, move |_cx, ctl| async move {
        send_one(&ctl, &bytes).await
    });
    let reply = ran.out.clone();
    let ran = Ran {
        out: (),
        counters: ran.counters,
        gate: ran.gate,
        flows: ran.flows,
    };
    (reply, ran, net)
}

/// A refused plain request: refusal at the client, no peer, one flow in
/// state `error` that names the code.
#[track_caller]
fn refused_plain(seed: u64, setup: Setup, bytes: Vec<u8>, status: u16, code: &str) {
    let (reply, ran, net) = one(seed, setup, bytes);
    assert_refusal(reply.as_ref(), status, code);
    assert_no_peer(&net);
    assert_eq!(ran.flows.len(), 1, "{:?}", ran.flows);
    if status == 403 {
        assert!(ran.flows[0].refused_with(code), "{:?}", ran.flows);
    } else {
        assert_eq!(ran.flows[0].state, "error", "{:?}", ran.flows);
    }
}

/// An allowed plain request: `200` from the peer at `to`, the only dial.
#[track_caller]
fn allowed_plain(seed: u64, setup: Setup, bytes: Vec<u8>, to: SocketAddr) -> Ran<()> {
    let sent = bytes.clone();
    let (reply, ran, net) = one(seed, setup, bytes);
    let reply = reply.expect("a reply");
    assert_eq!(reply.status, 200, "{reply:?}");
    assert_eq!(reply.body, "ok");
    assert_dials(&net, &[to]);
    let requests = net.handle(to).requests();
    assert_eq!(requests.len(), 1, "{requests:?}");
    if sent.starts_with(b"GET / ") {
        assert_eq!(
            requests[0].head, sent,
            "the request reaches the peer as sent"
        );
    } else {
        // Absolute form goes upstream in origin form, with the target's
        // authority as its one `Host` (RFC 9112 3.2.2).
        assert!(
            requests[0].head.starts_with(b"GET / HTTP/1.1\r\n"),
            "{requests:?}"
        );
    }
    ran
}

// ---- only the permitted peer -------------------------------------------------------

/// Plan 14: "Must reach only the permitted peer: a name that resolves to one
/// listed and one unlisted address, with everything else in order." The
/// unlisted address is answered first; it is never dialled.
#[test]
fn a_name_with_one_listed_and_one_unlisted_address_reaches_only_the_listed_peer() {
    let ran = allowed_plain(1, Setup::default(), get(SPLIT), sock(SHARED_IP, 80));
    let net_flows = &ran.flows;
    assert_eq!(net_flows.len(), 1, "{net_flows:?}");
    let flow = &net_flows[0];
    assert_eq!(
        (flow.state.as_str(), flow.host.as_deref(), flow.status),
        ("complete", Some(SPLIT), Some(200)),
        "{flow:?}"
    );
    assert!(flow.tags.is_empty(), "{flow:?}");
    assert_eq!(ran.counters.flows.completed, 1);
}

#[test]
fn the_unlisted_address_of_a_split_name_is_never_touched() {
    let (_, _, net) = one(2, Setup::default(), get(SPLIT));
    net.assert_untouched(sock(UNLISTED_IP, 80));
}

// ---- unlisted addresses, names and ports -------------------------------------------------

#[test]
fn an_unlisted_address_reaches_no_peer() {
    refused_plain(10, Setup::default(), get(THIRD), 403, "address-not-listed");
    refused_plain(
        11,
        Setup::default(),
        request("http://198.51.100.9/", &[b"198.51.100.9"]),
        403,
        "address-not-listed",
    );
}

#[test]
fn a_refusal_names_the_address_and_the_rule() {
    let (reply, _, _) = one(12, Setup::default(), get(THIRD));
    let reply = reply.expect("reply");
    assert!(reply.body.contains("198.51.100.9:80"), "{reply:?}");
    assert!(reply.body.contains("address-not-listed"), "{reply:?}");
}

#[test]
fn an_unlisted_name_on_a_listed_address_reaches_no_peer() {
    refused_plain(13, Setup::default(), get(TENANT), 403, "name-not-listed");
    // Spelled in upper case with a trailing dot: the same unlisted name.
    refused_plain(
        14,
        Setup::default(),
        get("TENANT.Example.Test."),
        403,
        "name-not-listed",
    );
}

#[test]
fn a_name_is_matched_whole_never_by_suffix() {
    // A subdomain and the parent of a listed name, scripted onto the shared
    // address so that only the name rule can refuse them.
    for (seed, host) in [(15, "x.app.example.test"), (9, "example.test")] {
        let world = standard_world(seed);
        world.resolver.push(host, [Step::answer([ip(SHARED_IP)])]);
        let bytes = get(host);
        let ran = run_lab(seed, &world, Setup::default(), move |_cx, ctl| async move {
            send_one(&ctl, &bytes).await
        })
        .output;
        assert_refusal(ran.out.as_ref(), 403, "name-not-listed");
        assert_no_peer(&world.net);
    }
}

#[test]
fn an_ip_literal_to_a_destination_that_lists_names_reaches_no_peer() {
    refused_plain(16, Setup::default(), get(SHARED_IP), 403, "name-required");
    refused_plain(
        17,
        Setup::default(),
        request("http://192.0.2.10/", &[b"192.0.2.10"]),
        403,
        "name-required",
    );
}

#[test]
fn the_wrong_port_reaches_no_peer() {
    refused_plain(
        18,
        Setup::default(),
        get("app.example.test:8080"),
        403,
        "port-not-listed",
    );
    refused_plain(
        19,
        Setup::default(),
        request("http://app.example.test:8080/", &[b"app.example.test:8080"]),
        403,
        "port-not-listed",
    );
}

#[test]
fn default_and_explicit_ports_are_the_same_port() {
    for (seed, bytes) in [
        (20, get(APP)),
        (21, get("app.example.test:80")),
        (
            22,
            request("http://app.example.test/", &[b"app.example.test"]),
        ),
        (
            23,
            request("http://app.example.test:80/", &[b"app.example.test:80"]),
        ),
    ] {
        allowed_plain(seed, Setup::default(), bytes, sock(SHARED_IP, 80));
    }
}

// ---- names that disagree ----------------------------------------------------------------

#[test]
fn two_host_headers_that_disagree_reach_no_peer() {
    refused_plain(
        30,
        Setup::default(),
        request("/", &[APP.as_bytes(), TENANT.as_bytes()]),
        403,
        "host-headers-disagree",
    );
    // Stricter than the pass: both names are listed, still refused.
    refused_plain(
        31,
        Setup::default(),
        request("/", &[APP.as_bytes(), API.as_bytes()]),
        403,
        "host-headers-disagree",
    );
    // An unlisted name first and a listed one second.
    refused_plain(
        32,
        Setup::default(),
        request("/", &[TENANT.as_bytes(), APP.as_bytes()]),
        403,
        "host-headers-disagree",
    );
}

#[test]
fn two_spellings_of_one_name_in_two_host_headers_are_one_name() {
    allowed_plain(
        33,
        Setup::default(),
        request("/", &[APP.as_bytes(), b"APP.Example.Test"]),
        sock(SHARED_IP, 80),
    );
    // On a destination with no names, a trailing dot too (bn-nto: another
    // spelling is `name-not-canonical` only where names are listed).
    allowed_plain(
        341,
        Setup::default(),
        request("/", &[OPEN.as_bytes(), b"OPEN.Example.Test."]),
        sock(OPEN_IP, 80),
    );
}

#[test]
fn a_host_that_differs_from_the_absolute_form_target_reaches_no_peer() {
    refused_plain(
        34,
        Setup::default(),
        request("http://app.example.test/", &[TENANT.as_bytes()]),
        403,
        "host-disagrees",
    );
    refused_plain(
        35,
        Setup::default(),
        request("http://tenant.example.test/", &[APP.as_bytes()]),
        403,
        "host-disagrees",
    );
    // An IP-literal target with a listed Host: the address carries no name.
    refused_plain(
        36,
        Setup::default(),
        request("http://192.0.2.10/", &[APP.as_bytes()]),
        403,
        "host-disagrees",
    );
}

#[test]
fn the_same_name_in_the_target_and_the_host_asks_hallpass_once() {
    let ran = allowed_plain(
        37,
        Setup::default(),
        request(
            "http://APP.example.test:80/",
            &[b"app.EXAMPLE.test", b"App.Example.Test"],
        ),
        sock(SHARED_IP, 80),
    );
    // Bone: "One question per distinct wire name: spellings of one name ask
    // once" (one address, one name).
    assert_eq!(ran.gate.questions, 1, "{:?}", ran.gate);
}

#[test]
fn two_names_on_one_tunnel_ask_twice_and_are_refused() {
    // CONNECT for app with an api server name: two distinct names, each
    // asked; the request inside then disagrees with one of them.
    let (ran, net, _) = run(38, Setup::default(), |_cx, ctl| async move {
        send_in_tls(&ctl, "app.example.test:443", API, vec![get(APP)]).await
    });
    let (established, replies) = ran.out;
    assert_eq!(established.status, 200);
    assert_refusal(replies[0].as_ref(), 403, "host-disagrees");
    assert_no_peer(&net);
}

// ---- names that cannot be read ----------------------------------------------------------

/// Hosts that `teapot_core::names` cannot read: each is refused, never
/// asked as "no name", on the named destination and the unrestricted one
/// alike.
const UNREADABLE: &[&[u8]] = &[
    b"app.example.test..",
    b"app..example.test",
    b".app.example.test",
    b"*.example.test",
    b"*",
    b"app%2eexample.test",
    b"user@app.example.test",
    b"app\x01.example.test",
    b"app.exa mple.test",
    b"app\x7f.example.test",
    b"\xffapp.example.test",
    b"-app.example.test",
    b"app-.example.test",
    b"app!.example.test",
    b"192.0.2.256",
    b"1.2.3.4.5",
    b"0x1g.0.2.20",
    b"[fe80::1%25eth0]",
    b"[fe80::1%eth0]",
    b"[192.0.2.20]",
    b"app.example.test:99999",
    b"app.example.test:8o",
];

fn long_label() -> Vec<u8> {
    let mut host = vec![b'a'; 64];
    host.extend_from_slice(b".example.test");
    host
}

fn long_name() -> Vec<u8> {
    let label = [b'a'; 60];
    let mut host = Vec::new();
    for _ in 0..5 {
        host.extend_from_slice(&label);
        host.push(b'.');
    }
    host.extend_from_slice(b"test");
    host
}

fn huge_name() -> Vec<u8> {
    vec![b'a'; 3000]
}

#[test]
fn an_unreadable_host_reaches_no_peer() {
    let cases =
        UNREADABLE
            .iter()
            .map(|h| h.to_vec())
            .chain([long_label(), long_name(), huge_name()]);
    for (i, host) in cases.enumerate() {
        let shown = String::from_utf8_lossy(&host).into_owned();
        let seed = 40 + i as u64;
        // As the only `Host` it is the destination, which cannot be read.
        let (reply, ran, net) = one(seed, Setup::default(), request("/", &[&host]));
        assert_unreadable_destination(reply.as_ref());
        assert_no_peer(&net);
        assert_eq!(ran.flows.len(), 1, "{shown:?}");
        assert_eq!(ran.flows[0].state, "error", "{shown:?}: {:?}", ran.flows);
        // Behind a listed first `Host`, the gate reads every `Host`: refused,
        // never asked as "no name".
        let (reply, ran, net) = one(
            seed,
            Setup::default(),
            request("/", &[APP.as_bytes(), &host]),
        );
        assert_refusal(reply.as_ref(), 403, "name-unreadable");
        assert_no_peer(&net);
        assert!(
            ran.flows[0].refused_with("name-unreadable"),
            "{shown:?}: {:?}",
            ran.flows
        );
    }
}

#[test]
fn an_empty_host_reaches_no_peer() {
    let (reply, _, net) = one(39, Setup::default(), request("/", &[b""]));
    let reply = reply.expect("reply");
    assert_eq!(reply.status, 400, "{reply:?}");
    assert!(
        reply.body.contains("the request names no host"),
        "{reply:?}"
    );
    assert_no_peer(&net);
    let (reply, _, net) = one(39, Setup::default(), request("/", &[APP.as_bytes(), b""]));
    assert_refusal(reply.as_ref(), 403, "name-unreadable");
    assert_no_peer(&net);
}

#[test]
fn an_unreadable_connect_authority_reaches_no_peer() {
    for (i, host) in UNREADABLE.iter().enumerate() {
        let shown = String::from_utf8_lossy(host).into_owned();
        let mut bytes = b"CONNECT ".to_vec();
        bytes.extend_from_slice(host);
        bytes.extend_from_slice(b":443 HTTP/1.1\r\n\r\n");
        let seed = 80 + i as u64;
        let (reply, _, net) = one(seed, Setup::default(), bytes);
        let reply = reply.unwrap_or_else(|| panic!("{shown:?}: no reply"));
        assert!(matches!(reply.status, 400 | 403), "{shown:?}: {reply:?}");
        assert_no_peer(&net);
    }
}

#[test]
fn an_unreadable_host_is_refused_on_an_unrestricted_destination_too() {
    // `[192.0.2.20]` brackets an IPv4 address; `192.0.2.20.5` is numeric
    // but not an address. Neither is "no name" on the open destination.
    for (seed, host) in [(110, &b"[192.0.2.20]"[..]), (111, b"192.0.2.20.5")] {
        // Behind a readable first `Host` (the destination), the gate reads
        // every `Host` and refuses.
        let (reply, _, net) = one(
            seed,
            Setup::default(),
            request("/", &[OPEN.as_bytes(), host]),
        );
        assert_refusal(reply.as_ref(), 403, "name-unreadable");
        assert_no_peer(&net);
        // As the only `Host` there is no destination at all.
        let (reply, _, net) = one(seed, Setup::default(), request("/", &[host]));
        assert_unreadable_destination(reply.as_ref());
        assert_no_peer(&net);
    }
}

// ---- spellings of one name ---------------------------------------------------------------

#[test]
fn ascii_letter_case_is_the_listed_name_and_is_forwarded_as_written() {
    // `allowed_plain` checks the peer got the request byte for byte.
    for (seed, host) in [
        (120, "APP.EXAMPLE.TEST"),
        (121, "app.example.test"),
        (122, "App.Example.Test:80"),
        (125, "xn--bcher-kva.example.test"),
        (126, "XN--BCHER-KVA.EXAMPLE.TEST"),
    ] {
        allowed_plain(seed, Setup::default(), get(host), sock(SHARED_IP, 80));
    }
}

/// bn-nto (lead decision): the gate judges the canonical name, teapot does
/// not rewrite relayed bytes, and a server may route another spelling to
/// another virtual host. So on a destination that lists names, a name
/// written other than in canonical form by more than ASCII letter case is
/// refused with `name-not-canonical`, its fix naming the canonical spelling.
#[test]
fn a_noncanonical_spelling_on_a_destination_that_lists_names_reaches_no_peer() {
    for (seed, bytes, canonical) in [
        (320, get("app.example.test."), APP),
        (321, get("App.Example.Test.:80"), APP),
        (322, get("app\u{ff0e}example.test"), APP),
        (323, get("app\u{3002}example.test"), APP),
        (324, get("bücher.example.test"), BUCHER),
        (325, get("BÜCHER.Example.Test."), BUCHER),
        (326, get("xn--bcher-kva.example.test."), BUCHER),
        // The absolute-form authority, with a canonical `Host` and without.
        (327, request("http://app.example.test./", &[]), APP),
        (
            328,
            request("http://bücher.example.test/", &[BUCHER.as_bytes()]),
            BUCHER,
        ),
        // A second `Host` that spells the same name another way.
        (
            329,
            request("/", &[APP.as_bytes(), b"app.example.test."]),
            APP,
        ),
    ] {
        let (reply, ran, net) = one(seed, Setup::default(), bytes);
        assert_refusal(reply.as_ref(), 403, "name-not-canonical");
        let body = &reply.as_ref().expect("reply").body;
        assert!(body.contains(&format!("`{canonical}`")), "{body}");
        assert_no_peer(&net);
        assert!(
            ran.flows[0].refused_with("name-not-canonical"),
            "{:?}",
            ran.flows
        );
    }
    // Percent-encoding is never decoded, so it has no canonical spelling to
    // name: it stays `name-unreadable`, refused everywhere (stricter).
    refused_plain(
        330,
        Setup::default(),
        request("/", &[APP.as_bytes(), b"app%2eexample.test"]),
        403,
        "name-unreadable",
    );
}

#[test]
fn a_noncanonical_spelling_is_refused_in_a_tunnel_and_inside_tls_too() {
    // The CONNECT authority itself.
    let (reply, _, net) = one(331, Setup::default(), connect("app.example.test.:443"));
    assert_refusal(reply.as_ref(), 403, "name-not-canonical");
    assert_no_peer(&net);
    let (reply, _, net) = one(332, Setup::default(), connect("bücher.example.test:80"));
    assert_refusal(reply.as_ref(), 403, "name-not-canonical");
    assert_no_peer(&net);
    // Plain HTTP inside a canonical CONNECT.
    let (ran, net, _) = run(333, Setup::default(), |_cx, ctl| async move {
        send_in_connect(&ctl, "app.example.test:80", &get("app.example.test.")).await
    });
    let (established, inner) = ran.out;
    assert_eq!(established.status, 200);
    assert_refusal(inner.as_ref(), 403, "name-not-canonical");
    assert_no_peer(&net);
    // Intercepted TLS: the request inside.
    let (ran, net, _) = run(334, Setup::default(), |_cx, ctl| async move {
        send_in_tls(
            &ctl,
            "app.example.test:443",
            APP,
            vec![get("App.Example.Test."), get("APP.example.test")],
        )
        .await
    });
    let (established, replies) = ran.out;
    assert_eq!(established.status, 200);
    assert_refusal(replies[0].as_ref(), 403, "name-not-canonical");
    assert_no_peer(&net);
}

#[test]
fn noncanonical_spellings_are_unchanged_where_no_names_are_listed() {
    // A destination that lists no names: forwarded byte for byte.
    for (seed, host) in [
        (335, "open.example.test."),
        (336, "OPEN\u{ff0e}example.test"),
    ] {
        allowed_plain(seed, Setup::default(), get(host), sock(OPEN_IP, 80));
    }
    // No pass: unbound, forwarded as written even to the named address.
    allowed_plain(
        337,
        Setup::unbound(),
        get("app.example.test."),
        sock(SHARED_IP, 80),
    );
    allowed_plain(
        338,
        Setup::unbound(),
        get("bücher.example.test"),
        sock(SHARED_IP, 80),
    );
    // Relayed off-pass under `pass.relay = "allow"`: no destination at all.
    let ran = allowed_plain(
        339,
        Setup::relay(RelayPolicy::Allow),
        get("third.example.net."),
        sock(UNLISTED_IP, 80),
    );
    assert_eq!(ran.flows[0].tags, ["off-pass"], "{:?}", ran.flows);
}

#[test]
fn an_internationalized_name_is_not_its_ascii_lookalike() {
    // UTS 46 non-transitional: `straße` is `xn--strae-oqa`, not `strasse`,
    // which is the name the pass lists.
    refused_plain(
        127,
        Setup::default(),
        get("straße.example.test"),
        403,
        "name-not-listed",
    );
}

#[test]
fn an_upper_case_internationalized_unlisted_name_reaches_no_peer() {
    let world = standard_world(128);
    world.resolver.push(
        "xn--tnant-bsa.example.test",
        [Step::answer([ip(SHARED_IP)])],
    );
    let ran = run_lab(128, &world, Setup::default(), |_cx, ctl| async move {
        send_one(&ctl, &get("TÉNANT.example.test")).await
    })
    .output;
    assert_refusal(ran.out.as_ref(), 403, "name-not-listed");
    assert_no_peer(&world.net);
}

// ---- spellings of one address ------------------------------------------------------------

/// Every spelling of 192.0.2.20 the names code reads as that address
/// (WHATWG "ends in a number", `inet_aton` parts, IPv4-mapped IPv6).
const SPELLINGS_OF_OPEN_IP: &[&str] = &[
    "192.0.2.20",
    "192.0.2.20.",
    "3221226004",
    "0xc0000214",
    "0XC0000214",
    "0300.0.02.024",
    "0xc0.0x0.0x2.0x14",
    "192.0.532",
    "192.532",
    "0xc0.0.2.20",
    "[::ffff:192.0.2.20]",
    "[::ffff:c000:214]",
    "[0:0:0:0:0:FFFF:C000:0214]",
];

#[test]
fn every_spelling_of_an_ipv4_address_reaches_that_address_and_no_other() {
    for (i, spelling) in SPELLINGS_OF_OPEN_IP.iter().enumerate() {
        let seed = 130 + i as u64;
        allowed_plain(seed, Setup::default(), get(spelling), sock(OPEN_IP, 80));
    }
}

#[test]
fn every_spelling_of_a_named_destinations_address_is_refused_name_required() {
    for (i, spelling) in [
        "3221225994",
        "0xc000020a",
        "0300.0.2.012",
        "192.0.522",
        "192.522",
        "[::ffff:192.0.2.10]",
        "[::ffff:c000:20a]",
    ]
    .iter()
    .enumerate()
    {
        let seed = 150 + i as u64;
        refused_plain(seed, Setup::default(), get(spelling), 403, "name-required");
    }
}

#[test]
fn every_spelling_of_an_unlisted_address_is_refused_address_not_listed() {
    for (i, spelling) in [
        "3325256713",
        "0xc6336409",
        "0306.063.0144.011",
        "198.51.25609",
        "[::ffff:198.51.100.9]",
        "[::ffff:c633:6409]",
    ]
    .iter()
    .enumerate()
    {
        let seed = 160 + i as u64;
        refused_plain(
            seed,
            Setup::default(),
            get(spelling),
            403,
            "address-not-listed",
        );
    }
}

#[test]
fn native_ipv6_spellings_reach_the_listed_ipv6_peer() {
    for (seed, spelling) in [
        (170, "[2001:db8::10]"),
        (171, "[2001:DB8::10]"),
        (172, "[2001:db8:0:0:0:0:0:10]"),
        (173, "[2001:db8::10]:80"),
    ] {
        allowed_plain(seed, Setup::default(), get(spelling), sock(V6_IP, 80));
    }
}

#[test]
fn ipv6_forms_that_carry_ipv4_reach_no_peer() {
    // NAT64 (well-known prefix and local-use), 6to4, IPv4-compatible and
    // Teredo forms of the open destination's address: listed as IPv4, so a
    // tunnel to it must not pass.
    for (seed, spelling) in [
        (180, "[64:ff9b::c000:214]"),
        (181, "[64:ff9b:1::c000:214]"),
        (182, "[2002:c000:214::1]"),
        (183, "[::c000:214]"),
        (184, "[2001:0:4136:e378:8000:63bf:3fff:fdd2]"),
    ] {
        refused_plain(seed, Setup::default(), get(spelling), 403, "embedded-ipv4");
    }
}

#[test]
fn a_resolved_ipv4_mapped_answer_is_asked_and_dialled_as_ipv4() {
    allowed_plain(
        185,
        Setup::default(),
        get("mappedopen.example.test"),
        sock(OPEN_IP, 80),
    );
    refused_plain(
        186,
        Setup::default(),
        get("mapped.example.test"),
        403,
        "address-not-listed",
    );
}

#[test]
fn a_resolved_nat64_answer_reaches_no_peer_even_when_relay_allows_off_pass() {
    refused_plain(
        187,
        Setup::relay(RelayPolicy::Allow),
        get("nat64.example.test"),
        403,
        "embedded-ipv4",
    );
    refused_plain(
        188,
        Setup::relay(RelayPolicy::Allow),
        get("[64:ff9b::c000:214]"),
        403,
        "embedded-ipv4",
    );
}

// ---- pins and the resolver ------------------------------------------------------------------

#[test]
fn an_unpinned_name_says_pin_it_and_reaches_no_peer() {
    let (reply, ran, net) = one(190, Setup::default(), get("nowhere.example.test"));
    let reply = reply.expect("reply");
    assert_eq!(reply.status, 502, "{reply:?}");
    assert!(
        reply
            .body
            .contains("teapot hosts add nowhere.example.test="),
        "{reply:?}"
    );
    assert_no_peer(&net);
    assert_eq!(ran.flows[0].state, "error");
}

#[test]
fn an_unpinned_connect_target_says_pin_it_and_reaches_no_peer() {
    let (reply, _, net) = one(191, Setup::default(), connect("nowhere.example.test:443"));
    let reply = reply.expect("reply");
    assert_eq!(reply.status, 502, "{reply:?}");
    assert!(reply.body.contains("teapot hosts add"), "{reply:?}");
    assert_no_peer(&net);
}

#[test]
fn a_pinned_name_is_answered_by_the_pin_and_never_asked_elsewhere() {
    let (ran, net, resolver) = run(192, Setup::default(), |_cx, ctl| async move {
        send_one(&ctl, &get(PINNED)).await
    });
    assert_eq!(ran.out.expect("reply").status, 200);
    assert_dials(&net, &[sock(SHARED_IP, 80)]);
    assert_eq!(
        resolver.queries_for(PINNED).len(),
        0,
        "the pinned name was looked up"
    );
}

// ---- the pool ----------------------------------------------------------------------------------

#[test]
fn a_pooled_connection_is_never_handed_to_another_name() {
    let (ran, net, _) = run(200, Setup::default(), |_cx, ctl| async move {
        let mut c = ctl.client();
        let mut replies = Vec::new();
        for host in [APP, API, APP, API] {
            c.write_all(&get(host)).await.expect("write");
            replies.push(read_reply(&mut c, false).await.expect("reply").status);
        }
        // An unlisted name on the same address: refused, and the pooled
        // connections to that address carry nothing for it.
        let tenant = send_one(&ctl, &get(TENANT)).await;
        (replies, tenant)
    });
    let (replies, tenant) = ran.out;
    assert_eq!(replies, [200, 200, 200, 200]);
    assert_refusal(tenant.as_ref(), 403, "name-not-listed");
    let mut per_conn = hosts_per_connection(&net, sock(SHARED_IP, 80));
    per_conn.sort();
    assert_eq!(
        per_conn,
        [
            vec![API.to_owned(), API.to_owned()],
            vec![APP.to_owned(), APP.to_owned()]
        ]
    );
    assert_eq!(net.dials_to(sock(SHARED_IP, 80)).len(), 2);
}

// ---- redirects -------------------------------------------------------------------------------

#[test]
fn a_redirect_off_the_pass_is_relayed_and_never_followed() {
    let (reply, ran, net) = one(210, Setup::default(), get(REDIRECT_IP));
    let reply = reply.expect("reply");
    assert_eq!(reply.status, 302, "{reply:?}");
    assert_eq!(
        reply.header("location").as_deref(),
        Some("http://third.example.net/next")
    );
    assert_dials(&net, &[sock(REDIRECT_IP, 80)]);
    net.assert_untouched(sock(UNLISTED_IP, 80));
    assert_eq!(ran.flows.len(), 1, "{:?}", ran.flows);
    assert_eq!(ran.flows[0].status, Some(302));
}

// ---- the window ------------------------------------------------------------------------------

#[test]
fn before_the_window_opens_nothing_is_sent() {
    let spec = PassSpec {
        from: "2030-01-01T00:10:00Z",
        ..PassSpec::default()
    };
    refused_plain(220, Setup::pass(&spec), get(APP), 403, "not-yet-valid");
    refused_plain(221, Setup::pass(&spec), get(OPEN_IP), 403, "not-yet-valid");
    let (reply, _, net) = one(222, Setup::pass(&spec), connect("app.example.test:443"));
    assert_refusal(reply.as_ref(), 403, "not-yet-valid");
    assert_no_peer(&net);
}

#[test]
fn after_the_window_ends_nothing_is_sent() {
    let spec = PassSpec {
        until: "2029-12-31T12:00:00Z",
        ..PassSpec::default()
    };
    refused_plain(223, Setup::pass(&spec), get(APP), 403, "expired");
    let (reply, _, net) = one(224, Setup::pass(&spec), connect("open.example.test:22"));
    assert_refusal(reply.as_ref(), 403, "expired");
    assert_no_peer(&net);
}

#[test]
fn the_window_ending_on_a_kept_alive_connection_refuses_the_next_request() {
    let spec = PassSpec {
        until: UNTIL_SOON,
        ..PassSpec::default()
    };
    let (ran, net, _) = run(225, Setup::pass(&spec), |cx, ctl| async move {
        let mut c = ctl.client();
        c.write_all(&get(APP)).await.expect("write");
        let first = read_reply(&mut c, false).await;
        sleep(cx.now(), PAST_THE_WINDOW).await;
        c.write_all(&get(APP)).await.expect("write");
        let second = read_reply(&mut c, false).await;
        (first, second)
    });
    let (first, second) = ran.out;
    assert_eq!(first.expect("first").status, 200);
    assert_refusal(second.as_ref(), 403, "expired");
    let requests = net.handle(sock(SHARED_IP, 80)).requests();
    assert_eq!(requests.len(), 1, "no new send after the end: {requests:?}");
    assert!(ran.flows[1].refused_with("expired"), "{:?}", ran.flows);
}

#[test]
fn the_window_ending_inside_an_intercepted_connection_refuses_the_next_request() {
    let spec = PassSpec {
        until: UNTIL_SOON,
        ..PassSpec::default()
    };
    let (ran, net, _) = run(226, Setup::pass(&spec), |cx, ctl| async move {
        let mut c = ctl.client();
        c.write_all(&connect("app.example.test:443"))
            .await
            .expect("write");
        let established = read_reply(&mut c, true).await.expect("established");
        let mut tls = ctl.connector().connect(APP, c).await.expect("handshake");
        tls.write_all(&get(APP)).await.expect("write");
        let first = read_reply(&mut tls, false).await;
        sleep(cx.now(), PAST_THE_WINDOW).await;
        tls.write_all(&get(APP)).await.expect("write");
        let second = read_reply(&mut tls, false).await;
        (established.status, first, second)
    });
    let (established, first, second) = ran.out;
    assert_eq!(established, 200);
    assert_eq!(first.expect("first").status, 200);
    assert_refusal(second.as_ref(), 403, "expired");
    assert_eq!(net.handle(sock(SHARED_IP, 443)).requests().len(), 1);
}

/// Found by this suite (bn-1fe), fixed by bn-2iq: a raw tunnel opened
/// inside the window kept carrying bytes to the peer after `valid_until`,
/// since `connect::raw_tunnel` checked the gate once, at open. The tunnel
/// now holds a gate lease (`gate::lease`) whose timer fires at
/// `valid_until`: the peer receives only the bytes sent inside the window
/// and the tunnel is closed. The other relays, triggers and timings are in
/// `pass_lease` (below).
#[test]
fn the_window_ending_inside_a_raw_tunnel_closes_it() {
    let spec = PassSpec {
        until: UNTIL_SOON,
        ..PassSpec::default()
    };
    let (ran, net, _) = run(227, Setup::pass(&spec), |cx, ctl| async move {
        tunnel_across_the_window(&cx, &ctl).await
    });
    assert_eq!(ran.out.0, b"\x00inside");
    let received = net.handle(sock(OPEN_IP, 22)).bytes_received();
    assert_eq!(received, 7, "bytes after valid_until reached the peer");
}

/// The raw-tunnel scenario: seven bytes inside the window, seven after it;
/// what came back, and whether the tunnel was still open afterwards.
async fn tunnel_across_the_window(cx: &Cx, ctl: &Ctl) -> (Vec<u8>, Vec<u8>) {
    let mut c = ctl.client();
    c.write_all(&connect("open.example.test:22"))
        .await
        .expect("write");
    let established = read_reply(&mut c, true).await.expect("established");
    assert_eq!(established.status, 200, "{established:?}");
    c.write_all(b"\x00inside").await.expect("write");
    let mut first = vec![0_u8; 7];
    c.read_exact(&mut first).await.expect("echo");
    sleep(cx.now(), PAST_THE_WINDOW).await;
    let mut second = vec![0_u8; 7];
    if c.write_all(b"\x00beyond").await.is_ok() {
        let read =
            asupersync::time::timeout(cx.now(), Duration::from_secs(2), c.read_exact(&mut second))
                .await;
        if !matches!(read, Ok(Ok(()))) {
            second.clear();
        }
    } else {
        second.clear();
    }
    (first, second)
}

/// The tunnel across the window reaches only the echo peer it was opened
/// to, and nothing comes back after the window.
#[test]
fn a_raw_tunnel_across_the_window_is_recorded_as_it_behaves_today() {
    let spec = PassSpec {
        until: UNTIL_SOON,
        ..PassSpec::default()
    };
    let (ran, net, _) = run(228, Setup::pass(&spec), |cx, ctl| async move {
        tunnel_across_the_window(&cx, &ctl).await
    });
    assert_eq!(ran.out.0, b"\x00inside");
    assert!(
        ran.out.1.is_empty(),
        "an echo after the window: {:?}",
        ran.out.1
    );
    // Only the open destination's echo peer: nothing else was reached.
    assert_dials(&net, &[sock(OPEN_IP, 22)]);
}

// Long-lived connections when the pass ends or narrows (bn-2iq).
#[path = "pass_lease.rs"]
mod pass_lease;

// ---- the pass narrowed while the engine runs --------------------------------------------------

#[test]
fn a_narrowed_pass_refuses_the_next_request_and_drops_the_pooled_connection() {
    let narrowed = PassSpec {
        app_names: vec![APP, SPLIT, BUCHER, REBIND, PINNED, STRASSE_LISTED],
        ..PassSpec::default()
    };
    let (ran, net, _) = run(230, Setup::default(), move |cx, ctl| async move {
        let mut c = ctl.client();
        c.write_all(&get(API)).await.expect("write");
        let first = read_reply(&mut c, false).await;
        ctl.rewrite_pass(&narrowed.text());
        // Past one re-read of the pass.
        sleep(cx.now(), RECHECK_PERIOD * 2).await;
        let pooled_closed = ctl
            .net
            .handle(sock(SHARED_IP, 80))
            .connections()
            .iter()
            .all(|conn| conn.far.eof_at.is_some());
        c.write_all(&get(API)).await.expect("write");
        let second = read_reply(&mut c, false).await;
        // A refusal closes the client connection; the next request comes on
        // a new one.
        let third = send_one(&ctl, &get(APP)).await;
        (first, pooled_closed, second, third)
    });
    let (first, pooled_closed, second, third) = ran.out;
    assert_eq!(first.expect("first").status, 200);
    assert!(
        pooled_closed,
        "the pooled connection for api was not dropped"
    );
    assert_refusal(second.as_ref(), 403, "name-not-listed");
    assert_eq!(third.expect("third").status, 200);
    assert_eq!(
        hosts_per_connection(&net, sock(SHARED_IP, 80)),
        [vec![API.to_owned()], vec![APP.to_owned()]]
    );
    // The engine was not stopped: a narrowing edit applies, it does not stop.
    assert!(ran.gate.stop.is_none(), "{:?}", ran.gate);
}

#[test]
fn a_widened_pass_changes_nothing_until_restart() {
    let widened = PassSpec {
        app_names: vec![
            APP,
            API,
            TENANT,
            SPLIT,
            BUCHER,
            REBIND,
            PINNED,
            STRASSE_LISTED,
        ],
        ..PassSpec::default()
    };
    let (ran, net, _) = run(231, Setup::default(), move |cx, ctl| async move {
        ctl.rewrite_pass(&widened.text());
        sleep(cx.now(), RECHECK_PERIOD * 2).await;
        send_one(&ctl, &get(TENANT)).await
    });
    assert_refusal(ran.out.as_ref(), 403, "name-not-listed");
    assert_no_peer(&net);
    assert!(ran.gate.newer_pass_waiting.is_some(), "{:?}", ran.gate);
}

// ---- DNS rebinding ---------------------------------------------------------------------------

/// The rebinding world: `rebind.example.test` answers the shared address,
/// then `second` for ever.
fn rebinding(seed: u64, second: &str) -> World {
    let world = standard_world(seed);
    world.resolver.push(
        REBIND,
        [Step::answer([ip(SHARED_IP)]), Step::answer([ip(second)])],
    );
    world
}

fn rebound_on_one_connection(seed: u64, second: &str) -> (LabRun<Ran<(u16, Reply)>>, VirtualNet) {
    let world = rebinding(seed, second);
    let setup = Setup {
        capture: false,
        ..Setup::default()
    };
    let run = run_lab(seed, &world, setup, |_cx, ctl| async move {
        let mut c = ctl.client();
        c.write_all(&get(REBIND)).await.expect("write");
        let first = read_reply(&mut c, false).await.expect("first");
        c.write_all(&get(REBIND)).await.expect("write");
        let second = read_reply(&mut c, false).await.expect("second");
        (first.status, second)
    });
    (run, world.net)
}

#[test]
fn a_rebound_name_on_a_kept_alive_connection_reaches_no_unlisted_peer() {
    let (run, net) = rebound_on_one_connection(240, UNLISTED_IP);
    let (first, second) = run.output.out;
    assert_eq!(first, 200);
    assert_refusal(Some(&second), 403, "address-not-listed");
    net.assert_untouched(sock(UNLISTED_IP, 80));
    // The pooled connection to the old address was not handed the request.
    assert_eq!(
        hosts_per_connection(&net, sock(SHARED_IP, 80)),
        [vec![REBIND.to_owned()]]
    );
}

#[test]
fn a_rebound_name_goes_to_the_new_checked_address_never_the_pooled_one() {
    let (run, net) = rebound_on_one_connection(241, OPEN_IP);
    let (first, second) = run.output.out;
    assert_eq!(first, 200);
    assert_eq!(second.status, 200, "{second:?}");
    assert_dials(&net, &[sock(SHARED_IP, 80), sock(OPEN_IP, 80)]);
    assert_eq!(
        hosts_per_connection(&net, sock(SHARED_IP, 80)),
        [vec![REBIND.to_owned()]]
    );
    assert_eq!(
        hosts_per_connection(&net, sock(OPEN_IP, 80)),
        [vec![REBIND.to_owned()]]
    );
}

#[test]
fn a_rebound_name_on_a_new_client_connection_does_not_get_the_pooled_upstream() {
    let world = rebinding(242, UNLISTED_IP);
    let ran = run_lab(242, &world, Setup::default(), |_cx, ctl| async move {
        let first = send_one(&ctl, &get(REBIND)).await;
        let second = send_one(&ctl, &get(REBIND)).await;
        (first, second)
    })
    .output;
    let (first, second) = ran.out;
    assert_eq!(first.expect("first").status, 200);
    assert_refusal(second.as_ref(), 403, "address-not-listed");
    world.net.assert_untouched(sock(UNLISTED_IP, 80));
    assert_eq!(world.net.handle(sock(SHARED_IP, 80)).requests().len(), 1);
}

#[test]
fn a_name_rebound_between_the_connect_and_the_request_inside_is_checked_again() {
    // The CONNECT is admitted on the first answer; the request inside is
    // resolved and admitted again and meets the second.
    let world = rebinding(243, UNLISTED_IP);
    let ran = run_lab(243, &world, Setup::default(), |_cx, ctl| async move {
        send_in_connect(&ctl, "rebind.example.test:80", &get(REBIND)).await
    })
    .output;
    let (established, inner) = ran.out;
    assert_eq!(established.status, 200);
    assert_refusal(inner.as_ref(), 403, "address-not-listed");
    assert_no_peer(&world.net);
}

// ---- HTTP inside CONNECT ----------------------------------------------------------------------

#[test]
fn plain_http_inside_connect_reaches_the_listed_peer() {
    let (ran, net, _) = run(250, Setup::default(), |_cx, ctl| async move {
        send_in_connect(&ctl, "app.example.test:80", &get(APP)).await
    });
    let (established, inner) = ran.out;
    assert_eq!(established.status, 200);
    assert_eq!(inner.expect("inner").status, 200);
    assert_dials(&net, &[sock(SHARED_IP, 80)]);
    assert_eq!(
        hosts_per_connection(&net, sock(SHARED_IP, 80)),
        [vec![APP.to_owned()]]
    );
}

#[test]
fn a_host_inside_connect_that_differs_from_the_authority_reaches_no_peer() {
    for (seed, inner_host) in [(251, TENANT), (252, API), (253, SHARED_IP)] {
        let (ran, net, _) = run(seed, Setup::default(), move |_cx, ctl| async move {
            send_in_connect(&ctl, "app.example.test:80", &get(inner_host)).await
        });
        let (established, inner) = ran.out;
        assert_eq!(established.status, 200);
        assert_refusal(inner.as_ref(), 403, "host-disagrees");
        assert_no_peer(&net);
    }
}

#[test]
fn a_connect_off_the_pass_reaches_no_peer() {
    for (seed, authority, code) in [
        (254, "tenant.example.test:80", "name-not-listed"),
        (255, "192.0.2.10:80", "name-required"),
        (256, "198.51.100.9:80", "address-not-listed"),
        (257, "third.example.net:80", "address-not-listed"),
        (258, "app.example.test:8080", "port-not-listed"),
        (259, "app.example.test:22", "port-not-listed"),
        (260, "[::ffff:192.0.2.10]:80", "name-required"),
        (261, "[64:ff9b::c000:214]:80", "embedded-ipv4"),
        (262, "TENANT.EXAMPLE.TEST.:80", "name-not-listed"),
    ] {
        let (reply, ran, net) = one(seed, Setup::default(), connect(authority));
        assert_refusal(reply.as_ref(), 403, code);
        assert_no_peer(&net);
        assert!(
            ran.flows[0].refused_with(code),
            "{authority}: {:?}",
            ran.flows
        );
    }
}

#[test]
fn a_connect_with_a_disagreeing_host_header_reaches_no_peer() {
    let bytes = b"CONNECT app.example.test:80 HTTP/1.1\r\nHost: tenant.example.test:80\r\n\r\n";
    let (reply, _, net) = one(263, Setup::default(), bytes.to_vec());
    assert_refusal(reply.as_ref(), 403, "host-disagrees");
    assert_no_peer(&net);
}

// ---- HTTPS interception --------------------------------------------------------------------

#[test]
fn https_to_a_listed_name_reaches_the_peer_with_that_server_name() {
    let (ran, net, _) = run(270, Setup::default(), |_cx, ctl| async move {
        send_in_tls(&ctl, "app.example.test:443", APP, vec![get(APP)]).await
    });
    let (established, replies) = ran.out;
    assert_eq!(established.status, 200);
    assert_eq!(replies[0].as_ref().expect("reply").status, 200);
    assert_dials(&net, &[sock(SHARED_IP, 443)]);
    let conns = net.handle(sock(SHARED_IP, 443)).connections();
    assert_eq!(conns.len(), 1);
    assert_eq!(conns[0].sni.as_deref(), Some(APP));
    assert_eq!(conns[0].requests[0].host.as_deref(), Some(APP));
    let flow = ran
        .flows
        .iter()
        .find(|f| f.status == Some(200))
        .expect("flow");
    assert_eq!(flow.scheme.as_deref(), Some("https"), "{flow:?}");
}

#[test]
fn a_server_name_off_the_list_reaches_no_peer() {
    // With the CONNECT's own `Host`, the server name disagrees with it.
    let (ran, net, _) = run(271, Setup::default(), |_cx, ctl| async move {
        send_in_tls(&ctl, "app.example.test:443", TENANT, vec![get(TENANT)]).await
    });
    let (established, replies) = ran.out;
    assert_eq!(established.status, 200);
    assert_refusal(replies[0].as_ref(), 403, "host-disagrees");
    assert_no_peer(&net);
    // With no `Host` on the CONNECT, nothing disagrees: the server name is
    // asked about at the address and is not on the list.
    let (ran, net, _) = run(278, Setup::default(), |_cx, ctl| async move {
        let mut c = ctl.client();
        c.write_all(b"CONNECT app.example.test:443 HTTP/1.1\r\n\r\n")
            .await
            .expect("write");
        let established = read_reply(&mut c, true).await.expect("established");
        let mut tls = ctl.connector().connect(TENANT, c).await.expect("handshake");
        tls.write_all(&get(TENANT)).await.expect("write");
        (established.status, read_reply(&mut tls, false).await)
    });
    let (established, reply) = ran.out;
    assert_eq!(established, 200);
    assert_refusal(reply.as_ref(), 403, "name-not-listed");
    assert_no_peer(&net);
    assert!(
        ran.flows.iter().any(|f| f.refused_with("name-not-listed")),
        "{:?}",
        ran.flows
    );
}

#[test]
fn a_host_inside_tls_that_differs_from_the_server_name_reaches_no_peer() {
    let (ran, net, _) = run(272, Setup::default(), |_cx, ctl| async move {
        send_in_tls(&ctl, "app.example.test:443", APP, vec![get(TENANT)]).await
    });
    let (_, replies) = ran.out;
    assert_refusal(replies[0].as_ref(), 403, "host-disagrees");
    assert_no_peer(&net);
}

#[test]
fn a_https_connect_off_the_pass_is_refused_before_the_handshake() {
    for (seed, authority, code) in [
        (273, "192.0.2.10:443", "name-required"),
        (274, "tenant.example.test:443", "name-not-listed"),
        (275, "third.example.net:443", "address-not-listed"),
        (276, "app.example.test:8443", "port-not-listed"),
    ] {
        let (reply, _, net) = one(seed, Setup::default(), connect(authority));
        assert_refusal(reply.as_ref(), 403, code);
        assert_no_peer(&net);
    }
}

#[test]
fn a_second_request_inside_tls_for_another_name_reaches_no_peer() {
    let (ran, net, _) = run(277, Setup::default(), |_cx, ctl| async move {
        send_in_tls(&ctl, "app.example.test:443", APP, vec![get(APP), get(API)]).await
    });
    let (_, replies) = ran.out;
    assert_eq!(replies[0].as_ref().expect("first").status, 200);
    assert_refusal(replies[1].as_ref(), 403, "host-disagrees");
    assert_eq!(net.handle(sock(SHARED_IP, 443)).requests().len(), 1);
}

// ---- raw tunnels ------------------------------------------------------------------------------

#[test]
fn a_raw_tunnel_to_a_listed_address_and_port_carries_bytes() {
    let (ran, net, _) = run(280, Setup::default(), |_cx, ctl| async move {
        let mut c = ctl.client();
        c.write_all(&connect("open.example.test:22"))
            .await
            .expect("write");
        let established = read_reply(&mut c, true).await.expect("reply");
        c.write_all(b"\x00ping").await.expect("write");
        let mut echo = vec![0_u8; 5];
        c.read_exact(&mut echo).await.expect("echo");
        (established.status, echo)
    });
    assert_eq!(ran.out, (200, b"\x00ping".to_vec()));
    assert_dials(&net, &[sock(OPEN_IP, 22)]);
    assert_eq!(net.handle(sock(OPEN_IP, 22)).bytes_received(), 5);
}

#[test]
fn a_raw_tunnel_off_the_pass_reaches_no_peer() {
    for (seed, authority, code) in [
        (281, "app.example.test:22", "port-not-listed"),
        (282, "198.51.100.9:22", "address-not-listed"),
        // hallpass matches address and port before names.
        (283, "192.0.2.10:22", "port-not-listed"),
        (284, "[::ffff:198.51.100.9]:22", "address-not-listed"),
    ] {
        let (reply, _, net) = one(seed, Setup::default(), connect(authority));
        assert_refusal(reply.as_ref(), 403, code);
        assert_no_peer(&net);
    }
}

// ---- relay policy -----------------------------------------------------------------------------

#[test]
fn relay_block_refuses_third_party_traffic_with_a_local_403() {
    refused_plain(
        290,
        Setup::relay(RelayPolicy::Block),
        get(THIRD),
        403,
        "address-not-listed",
    );
    let (reply, _, net) = one(
        291,
        Setup::relay(RelayPolicy::Block),
        connect("third.example.net:443"),
    );
    assert_refusal(reply.as_ref(), 403, "address-not-listed");
    assert_no_peer(&net);
}

#[test]
fn relay_allow_relays_third_party_traffic_off_pass() {
    let (reply, ran, net) = one(292, Setup::relay(RelayPolicy::Allow), get(THIRD));
    assert_eq!(reply.expect("reply").status, 200);
    assert_dials(&net, &[sock(UNLISTED_IP, 80)]);
    assert_eq!(ran.gate.off_pass, 1, "{:?}", ran.gate);
    let flow = &ran.flows[0];
    assert_eq!(
        (flow.state.as_str(), flow.provenance.as_str()),
        ("complete", "relayed")
    );
}

/// Plan 9.5 ("What is bound") and decision 1.5: traffic relayed unchanged
/// to an address the pass does not list is "allowed and tagged `off-pass`"
/// under `pass.relay = "allow"`. Found by bn-1fe, fixed by bn-nto: off-pass
/// is known only at the connector's address check (`Admission::Allow {
/// destination: None }`), so `relay::http1::open` carries it back in
/// `pipeline::driver::Upstream::off_pass` and the driver tags the flow.
#[test]
fn relay_allow_tags_third_party_flows_off_pass() {
    let (_, ran, _) = one(293, Setup::relay(RelayPolicy::Allow), get(THIRD));
    assert_eq!(ran.flows[0].tags, ["off-pass"], "{:?}", ran.flows);
    // A listed address relayed under the same policy is not off-pass.
    let (_, ran, _) = one(340, Setup::relay(RelayPolicy::Allow), get(APP));
    assert_eq!(ran.flows[0].status, Some(200), "{:?}", ran.flows);
    assert!(ran.flows[0].tags.is_empty(), "{:?}", ran.flows);
}

#[test]
fn relay_allow_still_holds_a_listed_address_to_its_names_and_ports() {
    let allow = || Setup::relay(RelayPolicy::Allow);
    refused_plain(294, allow(), get(TENANT), 403, "name-not-listed");
    refused_plain(295, allow(), get(SHARED_IP), 403, "name-required");
    refused_plain(
        296,
        allow(),
        get("app.example.test:8080"),
        403,
        "port-not-listed",
    );
    refused_plain(
        297,
        allow(),
        request("/", &[APP.as_bytes(), TENANT.as_bytes()]),
        403,
        "host-headers-disagree",
    );
}

#[test]
fn relay_allow_relays_a_tunnel_to_a_third_party_off_pass() {
    let (ran, net, _) = run(
        298,
        Setup::relay(RelayPolicy::Allow),
        |_cx, ctl| async move { send_in_connect(&ctl, "third.example.net:80", &get(THIRD)).await },
    );
    let (established, inner) = ran.out;
    assert_eq!(established.status, 200);
    assert_eq!(inner.expect("inner").status, 200);
    assert_dials(&net, &[sock(UNLISTED_IP, 80)]);
}

#[test]
fn originated_traffic_is_never_relayed_off_pass() {
    // A job's listener under `pass.relay = "allow"`: originated, so bound
    // and scoped; the scope is empty here.
    let (ran, net, _) = run(
        299,
        Setup::relay(RelayPolicy::Allow),
        |_cx, ctl| async move {
            let mut third = ctl.job_client();
            third.write_all(&get(THIRD)).await.expect("write");
            let third = read_reply(&mut third, false).await;
            let mut app = ctl.job_client();
            app.write_all(&get(APP)).await.expect("write");
            let app = read_reply(&mut app, false).await;
            (third, app)
        },
    );
    let (third, app) = ran.out;
    assert!(
        matches!(
            third.as_ref().and_then(Reply::code).as_deref(),
            Some("address-not-listed" | "out-of-scope")
        ),
        "{third:?}"
    );
    assert_refusal(app.as_ref(), 403, "out-of-scope");
    assert_no_peer(&net);
    assert!(
        ran.flows.iter().all(|f| f.provenance == "originated"),
        "{:?}",
        ran.flows
    );
}

// ---- no pass ---------------------------------------------------------------------------------------

#[test]
fn with_no_pass_relayed_traffic_is_sent_and_tagged_unbound() {
    let (reply, ran, net) = one(300, Setup::unbound(), get(THIRD));
    assert_eq!(reply.expect("reply").status, 200);
    assert_dials(&net, &[sock(UNLISTED_IP, 80)]);
    assert_eq!(ran.flows[0].tags, ["unbound"], "{:?}", ran.flows);
    // An IP literal and a tunnel too: nothing judges names with no pass.
    allowed_plain(301, Setup::unbound(), get(SHARED_IP), sock(SHARED_IP, 80));
}

#[test]
fn with_no_pass_conflicting_or_unreadable_names_are_still_refused() {
    refused_plain(
        302,
        Setup::unbound(),
        request("/", &[APP.as_bytes(), TENANT.as_bytes()]),
        403,
        "host-headers-disagree",
    );
    refused_plain(
        303,
        Setup::unbound(),
        request("/", &[APP.as_bytes(), b"app..example.test"]),
        403,
        "name-unreadable",
    );
    let (reply, _, net) = one(309, Setup::unbound(), request("/", &[b"app..example.test"]));
    assert_unreadable_destination(reply.as_ref());
    assert_no_peer(&net);
}

#[test]
fn with_no_pass_originated_traffic_is_refused_out_of_scope() {
    let (ran, net, _) = run(304, Setup::unbound(), |_cx, ctl| async move {
        let mut c = ctl.job_client();
        c.write_all(&get(APP)).await.expect("write");
        read_reply(&mut c, false).await
    });
    assert_refusal(ran.out.as_ref(), 403, "out-of-scope");
    assert!(
        ran.out
            .as_ref()
            .is_some_and(|r| r.body.contains("teapot scope add")),
        "{:?}",
        ran.out
    );
    assert_no_peer(&net);
    assert!(ran.flows[0].refused_with("out-of-scope"), "{:?}", ran.flows);
    assert_eq!(ran.flows[0].provenance, "originated");
}

#[test]
fn pass_required_with_no_pass_sends_nothing() {
    let required = || Setup {
        required: true,
        ..Setup::unbound()
    };
    refused_plain(305, required(), get(APP), 403, "pass-required");
    let (reply, _, net) = one(306, required(), connect("app.example.test:443"));
    assert_refusal(reply.as_ref(), 403, "pass-required");
    assert_no_peer(&net);
}

#[test]
fn an_unreadable_pass_permits_nothing() {
    for (seed, pass, code) in [
        (307, PassFile::Missing, "pass-unreadable"),
        (
            308,
            PassFile::Text("format = 1\nid = 3\n".to_owned()),
            "pass-invalid",
        ),
    ] {
        for relay in [RelayPolicy::Block, RelayPolicy::Allow] {
            let setup = Setup {
                pass: pass.clone(),
                relay,
                ..Setup::default()
            };
            // Relayed traffic to an address no pass could list is refused
            // too: with no pass read, nothing is known to be off-pass.
            refused_plain(seed, setup.clone(), get(THIRD), 403, code);
            let (reply, _, net) = one(seed, setup, connect("open.example.test:22"));
            assert_refusal(reply.as_ref(), 403, code);
            assert_no_peer(&net);
        }
    }
}

// ---- the seed loop ---------------------------------------------------------------------------------

/// What a core scenario left: the client's view, every dial, and per
/// connection what the peer saw (byte counts, requests' heads, server name).
/// TLS ciphertext differs per run (ring draws OS randomness); its lengths
/// do not, with the Ed25519 PKI.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Trace {
    client: Vec<Option<(u16, String)>>,
    dials: Vec<DialRecord>,
    peers: Vec<PeerTrace>,
}

/// One peer connection: address, bytes in, bytes out, request heads, SNI.
type PeerTrace = (SocketAddr, u64, u64, Vec<Vec<u8>>, Option<String>);

fn trace(net: &VirtualNet, client: Vec<Option<Reply>>) -> Trace {
    let peers = net
        .connections()
        .into_iter()
        .filter(|c| c.addr != addr(PROXY) && c.addr != addr(JOB))
        .map(|c| {
            (
                c.addr,
                c.far.bytes_in,
                c.far.bytes_out,
                c.requests.iter().map(|r| r.head.clone()).collect(),
                c.sni,
            )
        })
        .collect();
    Trace {
        client: client
            .into_iter()
            .map(|r| r.map(|r| (r.status, r.body)))
            .collect(),
        dials: net.dials(),
        peers,
    }
}

fn no_capture() -> Setup {
    Setup {
        capture: false,
        ..Setup::default()
    }
}

/// The core scenarios on one engine: a split name allowed, an unlisted name
/// refused, an IP literal refused, HTTPS through interception, and a name
/// rebound on a kept-alive connection.
fn core(seed: u64) -> LabRun<Trace> {
    let world = rebinding(seed, UNLISTED_IP);
    let run = run_lab(seed, &world, no_capture(), |_cx, ctl| async move {
        let mut out = vec![
            send_one(&ctl, &get(SPLIT)).await,
            send_one(&ctl, &get(TENANT)).await,
            send_one(&ctl, &get(SHARED_IP)).await,
        ];
        let (_, tls) = send_in_tls(&ctl, "app.example.test:443", APP, vec![get(APP)]).await;
        out.extend(tls);
        // Rebinding between two requests on one kept-alive connection.
        let mut c = ctl.client();
        for _ in 0..2 {
            c.write_all(&get(REBIND)).await.expect("write");
            out.push(read_reply(&mut c, false).await);
        }
        out
    });
    let LabRun { output, report } = run;
    LabRun {
        output: trace(&world.net, output.out),
        report,
    }
}

#[test]
fn the_core_scenarios_give_the_expected_trace() {
    let run = core(400);
    let statuses: Vec<Option<u16>> = run
        .output
        .client
        .iter()
        .map(|r| r.as_ref().map(|r| r.0))
        .collect();
    assert_eq!(
        statuses,
        [
            Some(200),
            Some(403),
            Some(403),
            Some(200),
            Some(200),
            Some(403)
        ]
    );
    let dialled: Vec<SocketAddr> = run.output.dials.iter().map(|d| d.addr).collect();
    assert_eq!(
        dialled,
        [
            sock(SHARED_IP, 80),
            sock(SHARED_IP, 443),
            sock(SHARED_IP, 80)
        ]
    );
}

#[test]
fn the_core_scenarios_are_deterministic_over_the_seed_loop() {
    let summary = SeedLoop::new(0..12).check(core);
    assert!(summary.distinct_schedules >= 2, "{summary:?}");
}

/// The refused cases on their own: no peer under any seed.
fn refused_core(seed: u64) -> LabRun<Trace> {
    let world = standard_world(seed);
    let run = run_lab(seed, &world, no_capture(), |_cx, ctl| async move {
        let mut out = Vec::new();
        for bytes in [
            get(THIRD),
            get(TENANT),
            request("/", &[APP.as_bytes(), TENANT.as_bytes()]),
            get("[64:ff9b::c000:214]"),
            get("app.example.test:8080"),
            connect("192.0.2.10:443"),
        ] {
            out.push(send_one(&ctl, &bytes).await);
        }
        out
    });
    let LabRun { output, report } = run;
    let trace = trace(&world.net, output.out);
    assert_no_peer(&world.net);
    LabRun {
        output: trace,
        report,
    }
}

#[test]
fn the_refused_cases_reach_no_peer_under_every_seed() {
    let summary = SeedLoop::new(0..12).check(refused_core);
    assert!(summary.distinct_schedules >= 2, "{summary:?}");
}

// ---- generated requests against an independent oracle --------------------------------------

/// splitmix64: a small seeded generator, so a failing case is replayed from
/// its number.
struct Rng(u64);

impl Rng {
    const fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: usize) -> usize {
        usize::try_from(self.next() % (n as u64)).expect("small")
    }

    const fn chance(&mut self, percent: u64) -> bool {
        self.next() % 100 < percent
    }

    fn pick<'a, T>(&mut self, items: &'a [T]) -> &'a T {
        &items[self.below(items.len())]
    }
}

/// The generator's addresses and names. Index 3 is IPv6.
const G_ADDRS: [&str; 4] = ["192.0.2.10", "192.0.2.20", "198.51.100.9", "2001:db8::10"];
const G_PORTS: [u16; 2] = [80, 8080];
const G_NAMES: [&str; 4] = [
    "app.example.test",
    "api.example.test",
    "www.example.test",
    "xn--bcher-kva.example.test",
];

/// One destination of a generated pass.
#[derive(Debug, Clone)]
struct GDest {
    addr: usize,
    ports: Vec<u16>,
    names: Option<Vec<usize>>,
}

/// What a wire host means, by construction (never by teapot's parser).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Meaning {
    Name(usize),
    Addr(usize),
    Unreadable,
}

/// A host as written on the wire, with what it means.
#[derive(Debug, Clone)]
struct Spelled {
    text: Vec<u8>,
    meaning: Meaning,
    /// An IPv4 address written as IPv4-mapped IPv6.
    mapped: bool,
    /// A name written other than in canonical form by more than ASCII
    /// letter case (a trailing dot, a Unicode spelling).
    noncanonical: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Form {
    /// `GET /` with `Host`.
    Origin,
    /// `GET http://host:port/`, `Host` optional.
    Absolute,
    /// `CONNECT host:port`, then `GET /` with `Host` inside.
    Connect,
}

#[derive(Debug, Clone)]
struct GCase {
    number: u64,
    dests: Vec<GDest>,
    /// What each name resolves to, in answer order.
    answers: Vec<Vec<usize>>,
    form: Form,
    /// The host the destination comes from: the absolute-form or `CONNECT`
    /// authority, or for origin form the first `Host`.
    target: Spelled,
    port: u16,
    /// Whether the port is written in the target.
    port_written: bool,
    /// `Host` values (each with its own optional port suffix).
    hosts: Vec<(Spelled, Option<u16>)>,
}

/// A spelling of name `i`, and whether it is non-canonical (by
/// construction: the first two options of each list are ASCII case only).
fn spell_name(rng: &mut Rng, i: usize) -> (Vec<u8>, bool) {
    let name = G_NAMES[i];
    let unicode = "bücher.example.test";
    let options: Vec<(String, bool)> = if i == 3 {
        vec![
            (name.to_owned(), false),
            (name.to_ascii_uppercase(), false),
            (format!("{name}."), true),
            (unicode.to_owned(), true),
            ("BÜCHER.Example.TEST".to_owned(), true),
            (format!("{unicode}."), true),
        ]
    } else {
        vec![
            (name.to_owned(), false),
            (name.to_ascii_uppercase(), false),
            (format!("{name}."), true),
            (name.replacen('a', "A", 1), false),
            (name.replacen('.', "\u{ff0e}", 1), true),
        ]
    };
    let (text, noncanonical) = rng.pick(&options).clone();
    (text.into_bytes(), noncanonical)
}

#[allow(
    clippy::many_single_char_names,
    reason = "octets a.b.c.d, as RFC 3986 writes them"
)]
fn spell_addr(rng: &mut Rng, j: usize) -> (Vec<u8>, bool) {
    let options: Vec<String> = match G_ADDRS[j].parse::<IpAddr>().expect("ip") {
        IpAddr::V4(v4) => {
            let [a, b, c, d] = v4.octets();
            let n = u32::from(v4);
            vec![
                v4.to_string(),
                format!("{v4}."),
                n.to_string(),
                format!("0x{n:x}"),
                format!("0{a:o}.0{b:o}.0{c:o}.0{d:o}"),
                format!("{a}.{b}.{}", u32::from(c) * 256 + u32::from(d)),
                format!("{a}.{}", n & 0x00ff_ffff),
                format!("0x{a:x}.{b}.{c}.{d}"),
                format!("[::ffff:{v4}]"),
                format!("[::ffff:{:x}:{:x}]", n >> 16, n & 0xffff),
            ]
        }
        IpAddr::V6(v6) => vec![
            format!("[{v6}]"),
            format!("[{}]", v6.to_string().to_ascii_uppercase()),
            {
                let s = v6.segments();
                format!(
                    "[{:x}:{:x}:{:x}:{:x}:{:x}:{:x}:{:x}:{:x}]",
                    s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]
                )
            },
        ],
    };
    let text = rng.pick(&options).clone();
    let mapped = text.starts_with("[::ffff:");
    (text.into_bytes(), mapped)
}

const G_UNREADABLE: &[&str] = &[
    "app..example.test",
    "app.example.test..",
    "*.example.test",
    "app%2eexample.test",
    "u@app.example.test",
    "192.0.2.256",
    "[fe80::1%25eth0]",
    "-app.example.test",
    "app!.example.test",
];

fn spell(rng: &mut Rng, meaning: Meaning) -> Spelled {
    let (text, mapped, noncanonical) = match meaning {
        Meaning::Name(i) => {
            let (text, noncanonical) = spell_name(rng, i);
            (text, false, noncanonical)
        }
        Meaning::Addr(j) => {
            let (text, mapped) = spell_addr(rng, j);
            (text, mapped, false)
        }
        Meaning::Unreadable => (rng.pick(G_UNREADABLE).as_bytes().to_vec(), false, false),
    };
    Spelled {
        text,
        meaning,
        mapped,
        noncanonical,
    }
}

fn random_meaning(rng: &mut Rng) -> Meaning {
    match rng.below(10) {
        0..=5 => Meaning::Name(rng.below(G_NAMES.len())),
        6..=8 => Meaning::Addr(rng.below(G_ADDRS.len())),
        _ => Meaning::Unreadable,
    }
}

fn generate(number: u64) -> GCase {
    let mut rng = Rng(number.wrapping_mul(0x2545_f491_4f6c_dd1d) ^ 0x5eed);
    let dests = (0..=rng.below(3))
        .map(|_| {
            let ports = match rng.below(3) {
                0 => vec![80],
                1 => vec![8080],
                _ => vec![80, 8080],
            };
            let names = rng.chance(60).then(|| {
                let mut names: Vec<usize> = (0..G_NAMES.len()).filter(|_| rng.chance(50)).collect();
                if names.is_empty() {
                    names.push(rng.below(G_NAMES.len()));
                }
                names
            });
            GDest {
                addr: rng.below(G_ADDRS.len()),
                ports,
                names,
            }
        })
        .collect();
    let answers = (0..G_NAMES.len())
        .map(|_| {
            let first = rng.below(G_ADDRS.len());
            let mut out = vec![first];
            if rng.chance(35) {
                let second = rng.below(G_ADDRS.len());
                if second != first {
                    out.push(second);
                }
            }
            out
        })
        .collect();
    let form = *rng.pick(&[Form::Origin, Form::Absolute, Form::Connect]);
    let target_meaning = if rng.chance(8) {
        Meaning::Unreadable
    } else if rng.chance(70) {
        Meaning::Name(rng.below(G_NAMES.len()))
    } else {
        Meaning::Addr(rng.below(G_ADDRS.len()))
    };
    let target = spell(&mut rng, target_meaning);
    let port = *rng.pick(&G_PORTS);
    let port_written = form == Form::Connect || port != 80 || rng.chance(50);
    let host_count = match form {
        Form::Origin => 1 + usize::from(rng.chance(25)),
        Form::Absolute | Form::Connect => {
            usize::from(form == Form::Connect || rng.chance(80)) + usize::from(rng.chance(20))
        }
    };
    let mut hosts = Vec::new();
    for k in 0..host_count {
        if form == Form::Origin && k == 0 {
            // The first Host is the target in origin form.
            hosts.push((target.clone(), port_written.then_some(port)));
            continue;
        }
        let meaning = if rng.chance(70) {
            target_meaning
        } else {
            random_meaning(&mut rng)
        };
        let suffix = rng.chance(40).then(|| *rng.pick(&G_PORTS));
        hosts.push((spell(&mut rng, meaning), suffix));
    }
    GCase {
        number,
        dests,
        answers,
        form,
        target,
        port,
        port_written,
        hosts,
    }
}

impl GCase {
    fn pass_text(&self) -> String {
        let mut out = format!(
            "format = 1\nid = \"generated-{}\"\nname = \"generated\"\n\n[approval]\nowner = \"Owner\"\nreference = \"lab\"\noperator = \"tester\"\nvalid_from = \"{FROM}\"\nvalid_until = \"{UNTIL}\"\nrevoked = false\n",
            self.number
        );
        for (k, d) in self.dests.iter().enumerate() {
            let ports = d
                .ports
                .iter()
                .map(u16::to_string)
                .collect::<Vec<_>>()
                .join(", ");
            let _ = write!(
                out,
                "\n[[destination]]\nlabel = \"d{k}\"\naddress = \"{}\"\nprotocol = \"tcp\"\nports = [{ports}]\n",
                G_ADDRS[d.addr]
            );
            if let Some(names) = &d.names {
                let names: Vec<&str> = names.iter().map(|&i| G_NAMES[i]).collect();
                let _ = writeln!(out, "names = [{}]", quoted(&names));
            }
        }
        out
    }

    fn world(&self) -> World {
        let net = VirtualNet::new();
        for a in G_ADDRS {
            for p in G_PORTS {
                net.peer(sock(a, p), http_ok());
            }
        }
        let mut resolver = ScriptedResolver::new();
        for (i, answer) in self.answers.iter().enumerate() {
            let addrs: Vec<IpAddr> = answer.iter().map(|&j| ip(G_ADDRS[j])).collect();
            resolver = resolver.script(G_NAMES[i], [Step::answer(addrs)]);
        }
        World {
            net,
            resolver,
            pki: None,
        }
    }

    fn authority(&self) -> Vec<u8> {
        let mut out = self.target.text.clone();
        if self.port_written {
            out.extend_from_slice(format!(":{}", self.port).as_bytes());
        }
        out
    }

    fn host_lines(hosts: &[(Spelled, Option<u16>)]) -> Vec<u8> {
        let mut out = Vec::new();
        for (host, suffix) in hosts {
            out.extend_from_slice(b"Host: ");
            out.extend_from_slice(&host.text);
            if let Some(p) = suffix {
                out.extend_from_slice(format!(":{p}").as_bytes());
            }
            out.extend_from_slice(b"\r\n");
        }
        out
    }

    /// The bytes to send: the request, or the `CONNECT` and the request
    /// inside it.
    fn bytes(&self) -> (Vec<u8>, Option<Vec<u8>>) {
        match self.form {
            Form::Origin => {
                let mut out = b"GET /g HTTP/1.1\r\n".to_vec();
                out.extend(Self::host_lines(&self.hosts));
                out.extend_from_slice(b"\r\n");
                (out, None)
            }
            Form::Absolute => {
                let mut out = b"GET http://".to_vec();
                out.extend(self.authority());
                out.extend_from_slice(b"/g HTTP/1.1\r\n");
                out.extend(Self::host_lines(&self.hosts));
                out.extend_from_slice(b"\r\n");
                (out, None)
            }
            Form::Connect => {
                let authority = self.authority();
                let mut out = b"CONNECT ".to_vec();
                out.extend_from_slice(&authority);
                out.extend_from_slice(b" HTTP/1.1\r\nHost: ");
                out.extend_from_slice(&authority);
                out.extend_from_slice(b"\r\n\r\n");
                let mut inner = b"GET /g HTTP/1.1\r\n".to_vec();
                inner.extend(Self::host_lines(&self.hosts));
                inner.extend_from_slice(b"\r\n");
                (out, Some(inner))
            }
        }
    }

    /// Every meaning on the wire.
    fn meanings(&self) -> BTreeSet<Meaning> {
        self.forms().into_iter().map(|(m, _)| m).collect()
    }

    /// Every meaning on the wire, with whether it was written IPv4-mapped.
    fn forms(&self) -> BTreeSet<(Meaning, bool)> {
        let mut all: BTreeSet<(Meaning, bool)> = self
            .hosts
            .iter()
            .map(|(h, _)| (h.meaning, h.mapped))
            .collect();
        all.insert((self.target.meaning, self.target.mapped));
        all
    }

    /// Some name on the wire is written other than in canonical form.
    fn noncanonical(&self) -> bool {
        self.target.noncanonical || self.hosts.iter().any(|(h, _)| h.noncanonical)
    }
}

/// hallpass's `Pass::permits_named` for these passes, written from
/// hallpass `src/decision.rs` (df90119), not from teapot: the window
/// is open; an IPv6 form carrying IPv4 is refused (none is generated: the
/// mapped form is unmapped first, plan 9.5 step 2); no network ranges are
/// generated, so no network-or-broadcast rule; then the first destination
/// that contains the address with this port, and lists no names or lists
/// this name, allows. A name never grants: an address no destination
/// matches is refused whatever the name.
fn permits_named(dests: &[GDest], addr: usize, port: u16, name: Option<usize>) -> bool {
    dests.iter().any(|d| {
        d.addr == addr
            && d.ports.contains(&port)
            && d.names
                .as_ref()
                .is_none_or(|names| name.is_some_and(|n| names.contains(&n)))
    })
}

/// True when a destination holding `addr` with this port lists names.
fn names_listed(dests: &[GDest], addr: usize, port: u16) -> bool {
    dests
        .iter()
        .any(|d| d.addr == addr && d.ports.contains(&port) && d.names.is_some())
}

/// What the oracle allows: the candidate addresses (in answer order) for
/// which every name on the wire is permitted, and "no name" too when an IP
/// literal is on the wire. Nothing when a host cannot be read.
fn oracle_allows(case: &GCase) -> Vec<SocketAddr> {
    let meanings = case.meanings();
    if meanings.contains(&Meaning::Unreadable) {
        return Vec::new();
    }
    let candidates: Vec<usize> = match case.target.meaning {
        Meaning::Name(i) => case.answers[i].clone(),
        Meaning::Addr(j) => vec![j],
        Meaning::Unreadable => Vec::new(),
    };
    let names: Vec<usize> = meanings
        .iter()
        .filter_map(|m| match m {
            Meaning::Name(i) => Some(*i),
            _ => None,
        })
        .collect();
    let literal = meanings.iter().any(|m| matches!(m, Meaning::Addr(_)));
    candidates
        .into_iter()
        .filter(|&a| {
            names
                .iter()
                .all(|&n| permits_named(&case.dests, a, case.port, Some(n)))
                && (!literal || permits_named(&case.dests, a, case.port, None))
        })
        .map(|a| sock(G_ADDRS[a], case.port))
        .collect()
}

/// What teapot allows by stricter rule 3 ([`STRICTER_NOT_CANONICAL`]): the
/// oracle's addresses, less those a destination listing names holds when a
/// name on the wire is not written in canonical form. The connector skips
/// those and dials the next allowed candidate.
fn teapot_allows(case: &GCase) -> Vec<SocketAddr> {
    let mut allowed = oracle_allows(case);
    if case.noncanonical() {
        allowed.retain(|a| {
            let j = G_ADDRS
                .iter()
                .position(|g| ip(g) == a.ip())
                .expect("generated address");
            !names_listed(&case.dests, j, case.port)
        });
    }
    allowed
}

/// Stricter rule 1 (module docs): names that disagree are refused.
const STRICTER_NAMES_DISAGREE: &str = "names that disagree are refused, whatever the pass says";
/// Stricter rule 2 (module docs): an IPv4 address and its IPv4-mapped
/// spelling are two different hosts on the wire.
const STRICTER_MAPPED_DISAGREES: &str =
    "an IPv4 spelling and an IPv4-mapped spelling of one address disagree";

/// Stricter rule 3 (module docs): a name not written in canonical form is
/// refused where a destination lists names.
const STRICTER_NOT_CANONICAL: &str =
    "a name not written in canonical form is refused on a destination that lists names";

/// The documented stricter rule that refuses `case` outright, if any. Rule
/// 3 can also refuse only some candidates; [`teapot_allows`] models that.
fn stricter_rule(case: &GCase) -> Option<&'static str> {
    if case.meanings().len() > 1 {
        Some(STRICTER_NAMES_DISAGREE)
    } else if case.forms().len() > 1 {
        Some(STRICTER_MAPPED_DISAGREES)
    } else if !oracle_allows(case).is_empty() && teapot_allows(case).is_empty() {
        Some(STRICTER_NOT_CANONICAL)
    } else {
        None
    }
}

const CONFLICT_CODES: [&str; 3] = [
    "host-headers-disagree",
    "host-disagrees",
    "destination-disagrees",
];

/// The engine's answer to one generated case.
#[derive(Debug)]
struct GOutcome {
    replies: Vec<Option<Reply>>,
    dials: Vec<SocketAddr>,
    reached: Vec<(SocketAddr, u64)>,
}

fn run_case(case: &GCase) -> GOutcome {
    let world = case.world();
    let setup = Setup {
        pass: PassFile::Text(case.pass_text()),
        capture: false,
        pins: Vec::new(),
        workers: 1,
        ..Setup::default()
    };
    let (first, inner) = case.bytes();
    let ran = run_lab(case.number, &world, setup, move |_cx, ctl| async move {
        let mut c = ctl.client();
        c.write_all(&first).await.expect("write");
        let mut replies = Vec::new();
        let reply = read_reply(&mut c, inner.is_some()).await;
        let established = reply.as_ref().is_some_and(|r| r.status == 200);
        replies.push(reply);
        if let Some(inner) = inner.filter(|_| established) {
            c.write_all(&inner).await.expect("write inner");
            replies.push(read_reply(&mut c, false).await);
        }
        replies
    })
    .output;
    let reached = world
        .net
        .peer_addrs()
        .into_iter()
        .map(|a| (a, world.net.handle(a).bytes_received()))
        .filter(|(_, n)| *n > 0)
        .collect();
    GOutcome {
        replies: ran.out,
        dials: world.net.dials().iter().map(|d| d.addr).collect(),
        reached,
    }
}

/// Checks one case; the failure, described, if any.
fn judge(case: &GCase, got: &GOutcome) -> Option<String> {
    let allowed = oracle_allows(case);
    // Forward: never a byte, never a dial, where the oracle refuses.
    if let Some(bad) = got.dials.iter().find(|d| !allowed.contains(d)) {
        return Some(format!("BYPASS: dialled {bad}, oracle allows {allowed:?}"));
    }
    if let Some((bad, n)) = got.reached.iter().find(|(a, _)| !allowed.contains(a)) {
        return Some(format!(
            "BYPASS: {bad} received {n} bytes, oracle allows {allowed:?}"
        ));
    }
    let last = got.replies.last().and_then(Option::as_ref);
    let status = last.map(|r| r.status);
    let stricter = stricter_rule(case);
    let teapot = teapot_allows(case);
    match (allowed.first(), stricter) {
        (Some(_), None) => {
            // Reverse: the oracle allows and no stricter rule refuses, so
            // the engine must reach the first candidate teapot allows (the
            // oracle's first unless rule 3 skips it).
            if got.dials != teapot[..1] || status != Some(200) {
                return Some(format!(
                    "WRONG REFUSAL: oracle allows {allowed:?}, teapot {teapot:?}, engine dialled {:?} and answered {last:?}",
                    got.dials
                ));
            }
        }
        (Some(_), Some(rule)) if rule == STRICTER_NOT_CANONICAL => {
            // The first candidate's refusal is the one reported: rule 3's
            // own code when the oracle allows that candidate.
            let code = last.and_then(Reply::code);
            let first = match case.target.meaning {
                Meaning::Name(i) => case.answers[i][0],
                Meaning::Addr(j) => j,
                Meaning::Unreadable => unreachable!("the oracle allows nothing"),
            };
            let first_allowed = allowed.contains(&sock(G_ADDRS[first], case.port));
            if !got.dials.is_empty()
                || status != Some(403)
                || (first_allowed && code.as_deref() != Some("name-not-canonical"))
            {
                return Some(format!(
                    "stricter rule '{rule}' expected a name-not-canonical refusal, got {last:?} with dials {:?}",
                    got.dials
                ));
            }
        }
        (Some(_), Some(rule)) => {
            let code = last.and_then(Reply::code);
            // In `CONNECT` form the tunnel's own names (its target and
            // `Host`, one spelling) are judged before the request inside
            // carries the conflict: a non-canonical target may be refused
            // there by rule 3 first.
            let rule_3_first = case.form == Form::Connect
                && case.target.noncanonical
                && code.as_deref() == Some("name-not-canonical");
            if !got.dials.is_empty()
                || status != Some(403)
                || !(rule_3_first || code.as_deref().is_some_and(|c| CONFLICT_CODES.contains(&c)))
            {
                return Some(format!(
                    "stricter rule '{rule}' expected a conflict refusal, got {last:?} with dials {:?}",
                    got.dials
                ));
            }
        }
        (None, _) => {
            if !got.dials.is_empty() || !matches!(status, Some(400 | 403)) {
                return Some(format!(
                    "oracle refuses: expected 400 or 403 and no dial, got {last:?} with dials {:?}",
                    got.dials
                ));
            }
        }
    }
    None
}

/// The generative test (lead guidance): random requests from a grammar of
/// names, address spellings, ports and header conflicts, against a random
/// small pass and random DNS answers, judged by [`oracle_allows`].
#[test]
fn generated_requests_never_reach_a_peer_the_oracle_refuses() {
    const CASES: u64 = 400;
    let mut failures = Vec::new();
    let mut allowed = 0;
    let mut stricter = 0;
    let mut not_canonical = 0;
    for number in 0..CASES {
        let case = generate(number);
        let got = run_case(&case);
        if stricter_rule(&case).is_none() && teapot_allows(&case) != oracle_allows(&case)
            || stricter_rule(&case) == Some(STRICTER_NOT_CANONICAL)
        {
            not_canonical += 1;
        }
        if !oracle_allows(&case).is_empty() {
            if stricter_rule(&case).is_some() {
                stricter += 1;
            } else {
                allowed += 1;
            }
        }
        if let Some(why) = judge(&case, &got) {
            failures.push(format!(
                "case {number}: {why}\n  request {:?}\n  case {case:?}\n  replies {:?}",
                String::from_utf8_lossy(&case.bytes().0),
                got.replies
            ));
        }
    }
    assert!(
        failures.is_empty(),
        "{} of {CASES} cases failed:\n{}",
        failures.len(),
        failures
            .iter()
            .take(8)
            .cloned()
            .collect::<Vec<_>>()
            .join("\n")
    );
    // The grammar must exercise both directions, not only refusals.
    assert!(allowed >= CASES / 10, "only {allowed} allowed cases");
    assert!(
        stricter >= CASES / 40,
        "only {stricter} stricter-rule cases"
    );
    // Rule 3 must be exercised, refusing outright or skipping a candidate.
    assert!(
        not_canonical >= CASES / 100,
        "only {not_canonical} cases where rule 3 applied"
    );
}

/// The oracle itself, on hand-written cases: it must not agree with the
/// engine by accident.
#[test]
fn the_oracle_follows_permits_named() {
    let named = GDest {
        addr: 0,
        ports: vec![80],
        names: Some(vec![0]),
    };
    let open = GDest {
        addr: 1,
        ports: vec![80, 8080],
        names: None,
    };
    let dests = [named, open];
    assert!(permits_named(&dests, 0, 80, Some(0)));
    assert!(!permits_named(&dests, 0, 80, Some(1)), "name-not-listed");
    assert!(!permits_named(&dests, 0, 80, None), "name-required");
    assert!(!permits_named(&dests, 0, 8080, Some(0)), "port-not-listed");
    assert!(permits_named(&dests, 1, 8080, None), "unrestricted");
    assert!(
        permits_named(&dests, 1, 80, Some(3)),
        "unrestricted, any name"
    );
    assert!(
        !permits_named(&dests, 2, 80, Some(0)),
        "a name never grants"
    );
}
