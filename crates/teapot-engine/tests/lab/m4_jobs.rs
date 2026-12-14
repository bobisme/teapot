//! The job listener and crawl containment suite of bn-1u4m (M4,
//! notes/m4-layout.md): refusals of every kind reach no peer; own traffic
//! outside budgets; revocation, window end and stop mid-crawl; budgets and
//! the pass ceiling; three challenges stop one host.
//!
//! # What the feature bones test already, and what is here
//!
//! - `job_listener.rs` (bn-241n), one seed each: an off-scope third-party
//!   fetch, a redirect off scope followed by the browser, an off-pass host
//!   with `pass.relay = allow`, an off-scope `CONNECT`, a request inside a
//!   tunnel judged again, an absolute-form target that disagrees with
//!   `Host`, a rule that moves a request off its `Host`, an unreadable
//!   destination host, the own-traffic `CONNECT`s of `accounts.google.com`
//!   and `android.clients.google.com` (never dialled, outside every budget,
//!   not in the site map or params, refused though the pass lists their
//!   address), the `job-budget` 403, every way a job ends closing its
//!   listener (a late connection is refused at the socket), a client that
//!   stops reading, the connection cap, the loop guard.
//! - `crawl_http.rs` (bn-32p3): `--max-requests` and `teapot stop` on the
//!   HTTP crawl, a redirect loop, the hostile origin.
//! - `challenge.rs` (bn-175c): three challenges stop a host, with a loop
//!   standing in for the crawl. `jobs.rs` (bn-1woy): the request and time
//!   budgets, `teapot stop`, refusals cost nothing, `max-refused`.
//! - `crawl_browser.rs` (bn-11yf): the browser's process and profile on
//!   every path (its fake issues no request). The real Chromium on the
//!   testbed SPA (the lead comment moved here from bn-2x2x) is
//!   `crates/teapot/tests/cli/crawl_browser.rs`
//!   (`real_chromium_crawls_the_testbed_spa_as_alice_and_refuses_the_off_scope_fetch`,
//!   ignored, headless): not repeated here.
//! - `m4_outcomes.rs` (bn-3e49): `authz compare` and the retry rules: not
//!   repeated here.
//!
//! This file adds every case of the bone's criteria that nobody had, on
//! virtual time over 20 seeds, each seed run twice with the same trace
//! (what every peer received, every dial, every stored flow, the units)
//! and the same schedule ([`SeedLoop`]).
//!
//! # The world
//!
//! One engine per run: a real pass file (a `requests` ceiling, a pass
//! destination named by name), the stop path, the window, a metered
//! allocator, `Jobs`, a real store, the session stage and the challenge
//! stage on every listener, and both job paths:
//!
//! - the browser's request path: a job's listener (`JobListener::serve_on`
//!   on a virtual listener, the production `listener::serve` loop). The
//!   fake browser is the test client: it sends on the job's listener what
//!   a page would make Chromium send (a script fetch, a redirect followed,
//!   a `CONNECT`, a WebSocket upgrade, a burst of fetches);
//! - the HTTP crawl: `crawl::http::run_in_job` in a job, every request
//!   through `SessionSend` over the replay client.
//!
//! Every assertion about what was sent is made at a peer: a peer sits on
//! every address a case could reach and records every request it parsed,
//! with its virtual time ([`PeerHandle::requests`]), and the network
//! records every dial. "Refused" means no dial and no byte at the peer
//! and the entry in the job's refused list with its reason. What teapot
//! says is read only to tell which branch it took.

use std::fmt::Write as _;
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::ops::ControlFlow;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::pin::pin;
use std::sync::Arc;
use std::time::Duration;

use asupersync::Cx;
use asupersync::io::{AsyncReadExt, AsyncWriteExt};
use asupersync::signal::ShutdownController;
use asupersync::time::sleep;
use hallpass::StateDir;
use serde_json::json;
use teapot_api::commands::crawl::{CrawlReport, CrawlSettings};
use teapot_api::commands::sessions::{SessionSource, SessionUsed};
use teapot_core::cookie::CookieRequest;
use teapot_core::crawl::Options;
use teapot_core::flow::Origin;
use teapot_core::html::Url;
use teapot_core::scope::{Scope, ScopeEntry};
use teapot_core::session::{OriginPattern, Session, SessionName};
use teapot_engine::allocator::{Allocator, SpendOn, StateDirSpender};
use teapot_engine::capture::bus::{BusConfig, EventBus};
use teapot_engine::challenge::{ChallengeStage, Challenges};
use teapot_engine::clock::SharedClock;
use teapot_engine::crawl::http::{CrawlEnv, CrawlFailure, CrawlPlan, Live, blank, run_in_job};
use teapot_engine::dispatch::{ConnContext, ConnSettings, Dispatcher, MinterSlot};
use teapot_engine::gate::load::{self, PassLocation, PassSource};
use teapot_engine::gate::scope::ScopeSnapshot;
use teapot_engine::gate::watch::{self, RECHECK_PERIOD};
use teapot_engine::gate::window::{RequestTime, Window};
use teapot_engine::gate::{Gate, GateSettings, RelayPolicy};
use teapot_engine::jobs::listener::{JobListener, REFUSED_HEADER};
use teapot_engine::jobs::{
    JobHandle, JobOutcome, JobRecords, JobSpec, JobState, Jobs, JobsParts, MemoryRecords,
};
use teapot_engine::listener::{self, ListenerStats, RegionMode, ServeConfig};
use teapot_engine::obs::counters::Counters;
use teapot_engine::pipeline::stage::{Stage, StageSlot, Stages};
use teapot_engine::relay::http1::RelayParts;
use teapot_engine::relay::loop_guard::OwnListeners;
use teapot_engine::relay::timeouts::RelayTimeouts;
use teapot_engine::replay::{ReplayClient, ReplayParts, ReplaySettings};
use teapot_engine::sessions::stage::SessionStage;
use teapot_engine::sessions::{SessionSend, Sessions};
use teapot_engine::stop::{StopController, StopReason};
use teapot_lab::clock::LabClock;
use teapot_lab::driver::{Lab, Run as LabRun, name_task};
use teapot_lab::peer::{Peer, PeerConn, RequestRecord};
use teapot_lab::pki::LabPki;
use teapot_lab::resolver::{ScriptedResolver, Step};
use teapot_lab::seed_loop::SeedLoop;
use teapot_lab::vnet::{NetStream, VirtualNet};
use teapot_store::backup::GcGate;
use teapot_store::blob::BlobConfig;
use teapot_store::budget::{CaptureHandle, CaptureSupervisor, SupervisorParts, SystemProbes};
use teapot_store::config::budget::BudgetConfig;
use teapot_store::config::challenge::ChallengeConfig;
use teapot_store::config::jobs::JobLimits;
use teapot_store::jobs::JobCounters;
use teapot_store::open::{open_read, open_write};
use teapot_store::project::{Acquired, ProjectDir};
use teapot_store::sitemap::{Builder, NodeQuery, apply_batch, nodes};
use teapot_store::writer::WriterConfig;
use time::OffsetDateTime;

// ---- the addresses ------------------------------------------------------------------

const PROXY: &str = "127.0.0.1:8080";
/// Job A's listener (the fake browser's `--proxy-server`).
const JOB: &str = "127.0.0.1:8090";
/// Job B's listener.
const JOB_B: &str = "127.0.0.1:8091";

/// In scope, on the pass by name (ports 80 and 443).
const APP: &str = "app.example.test";
const APP_IP: &str = "192.0.2.10";
/// In scope, on the pass by address: the other host of a crawl.
const SHOP: &str = "shop.example.test";
const SHOP_IP: &str = "192.0.2.20";
/// In scope, on the pass by address; every answer is a challenge.
const WAF: &str = "waf.example.test";
const WAF_IP: &str = "192.0.2.60";
/// In scope, on the pass only by this name (`names = [NAMED]`).
const NAMED: &str = "named.example.test";
const NAMED_IP: &str = "192.0.2.50";
/// In scope; resolves to `NAMED_IP`, but the pass does not name it.
const ALIAS: &str = "alias.example.test";
/// In scope; answers `NAMED_IP` once, then an address off the pass.
const REBIND: &str = "named-rebind.example.test";
/// In scope, not on the pass.
const OFFPASS: &str = "offpass.example.test";
const OFFPASS_IP: &str = "203.0.113.7";
/// Where `REBIND` moves to: off the pass.
const MOVED_IP: &str = "203.0.113.9";
/// Off scope.
const THIRD: &str = "third.example.net";
const THIRD_IP: &str = "198.51.100.9";
/// An off-scope IPv6 address (a peer listens there).
const THIRD_V6: &str = "2001:db8::9";
/// Where every own-traffic host resolves; on the pass.
const GOOGLE_IP: &str = "198.51.100.20";
/// A port of the app not in scope (scope lists 80 and 443).
const ODD_PORT: u16 = 8081;

/// Every case is small; a hang guard, not a measure.
const MAX_STEPS: u64 = 30_000_000;
/// The seeds of every case, each run twice.
const SEEDS: std::ops::Range<u64> = 0..20;
/// The pass's `requests` ceiling.
const CEILING: u64 = 200;
const HEADER_TIMEOUT: Duration = Duration::from_secs(30);
/// The pass's end in the window cases: 20 s into the run.
const SHORT_UNTIL: &str = "2030-01-01T00:00:20Z";
const UNTIL: &str = "2030-01-01T01:00:00Z";
/// How long a `/slow...` page thinks.
const SLOW: Duration = Duration::from_millis(200);

const TIME: RequestTime = RequestTime {
    connect: Duration::from_secs(1),
    head: Duration::from_secs(2),
    body_idle: Duration::from_secs(2),
};

fn sock(ip: &str, port: u16) -> SocketAddr {
    SocketAddr::new(ip.parse::<IpAddr>().expect("ip"), port)
}

fn addr(s: &str) -> SocketAddr {
    s.parse().expect("addr")
}

fn ip(s: &str) -> IpAddr {
    s.parse().expect("ip")
}

/// The scope: the app on 80 and 443 only, the other in-scope hosts on any
/// port, the third party not at all.
fn scope() -> Scope {
    let mut s = Scope::default();
    for text in [
        "app.example.test:80",
        "app.example.test:443",
        SHOP,
        WAF,
        NAMED,
        ALIAS,
        REBIND,
        OFFPASS,
        // So that the own-traffic rule is what refuses them.
        "accounts.google.com",
        "android.clients.google.com",
        "clients2.google.com",
        "update.googleapis.com",
        "safebrowsing.googleapis.com",
        "optimizationguide-pa.googleapis.com",
        "clientservices.googleapis.com",
        "www.google.com",
    ] {
        let entry = ScopeEntry::parse(text).unwrap_or_else(|e| panic!("{text}: {e}"));
        assert_eq!(s.add(entry), Ok(true));
    }
    s
}

/// The own-traffic table's hosts (`browser::own_traffic::TABLE`).
const OWN_HOSTS: [&str; 8] = [
    "clients2.google.com",
    "android.clients.google.com",
    "update.googleapis.com",
    "safebrowsing.googleapis.com",
    "optimizationguide-pa.googleapis.com",
    "clientservices.googleapis.com",
    "accounts.google.com",
    "www.google.com",
];

/// The pass: the app by name, the shop, the WAF host and the Google
/// address by address, `NAMED_IP` only for `NAMED`; not the off-pass
/// host, not where `REBIND` moves to, not the third party.
fn pass_text(until: &str, ceiling: u64) -> String {
    let own_names = OWN_HOSTS
        .iter()
        .map(|h| format!("\"{h}\""))
        .collect::<Vec<_>>()
        .join(", ");
    format!(
        r#"format = 1
id = "m4-jobs-lab"
name = "m4 jobs lab"

[approval]
owner = "Owner"
reference = "lab"
operator = "tester"
valid_from = "2029-12-31T00:00:00Z"
valid_until = "{until}"
revoked = false

[[destination]]
label = "app"
address = "{APP_IP}"
protocol = "tcp"
ports = [80, 443, {ODD_PORT}]
names = ["{APP}"]

[[destination]]
label = "shop"
address = "{SHOP_IP}"
protocol = "tcp"
ports = 80

[[destination]]
label = "waf"
address = "{WAF_IP}"
protocol = "tcp"
ports = 80

[[destination]]
label = "named"
address = "{NAMED_IP}"
protocol = "tcp"
ports = 80
names = ["{NAMED}", "{REBIND}"]

[[destination]]
label = "google"
address = "{GOOGLE_IP}"
protocol = "tcp"
ports = [80, 443]
names = [{own_names}]

[ceilings]
requests = {ceiling}
"#
    )
}

// ---- the peers ------------------------------------------------------------------------

/// A path segment of letters only, different for each `i` (no shape folds
/// two of them), as `crates/teapot/tests/cli/crawl.rs` does.
fn word(i: usize) -> String {
    let letters = b"bcdfghjklm";
    format!(
        "page{}{}",
        char::from(letters[i / 10 % 10]),
        char::from(letters[i % 10])
    )
}

fn answer(status: &str, headers: &[(&str, &str)], body: &str) -> Vec<u8> {
    let mut head = format!("HTTP/1.1 {status}\r\nConnection: close\r\n");
    for (n, v) in headers {
        let _ = write!(head, "{n}: {v}\r\n");
    }
    let _ = write!(head, "Content-Length: {}\r\n\r\n{body}", body.len());
    head.into_bytes()
}

fn html(body: &str) -> Vec<u8> {
    answer(
        "200 OK",
        &[("Content-Type", "text/html")],
        &format!("<html><body>{body}</body></html>"),
    )
}

fn links(hrefs: impl IntoIterator<Item = String>) -> String {
    let mut out = String::new();
    for h in hrefs {
        out.push_str("<a href=\"");
        out.push_str(&h);
        out.push_str("\">x</a>");
    }
    out
}

/// What `host` answers for `target`, after how long.
fn route(host: &str, target: &str) -> (Duration, Vec<u8>) {
    let now = Duration::ZERO;
    // The challenge platform's own script, image and fetch: answered.
    if host == WAF && target.starts_with("/cdn-cgi/") {
        return (
            now,
            answer("200 OK", &[("Content-Type", "text/javascript")], "ok"),
        );
    }
    if host == WAF {
        return (
            now,
            answer(
                "403 Forbidden",
                &[("cf-mitigated", "challenge"), ("Content-Type", "text/html")],
                "challenge",
            ),
        );
    }
    if host == THIRD && target == "/bounce" {
        return (
            now,
            answer(
                "302 Found",
                &[("Location", "http://app.example.test/back")],
                "",
            ),
        );
    }
    if host != APP {
        return (now, html("ok"));
    }
    match target {
        // An HTML page with an off-scope script, an off-scope link, a
        // redirect chain in -> off -> in, an off-pass link, a link to a
        // port off scope, and the other in-scope host.
        "/mixed" => (
            now,
            html(&format!(
                "<script src=\"http://{THIRD}/lib.js\"></script>\
                 <img src=\"http://{THIRD}/pixel.gif\">{}",
                links([
                    format!("http://{THIRD}/elsewhere"),
                    "/chain".to_owned(),
                    format!("http://{OFFPASS}/x"),
                    format!("http://{APP}:{ODD_PORT}/odd"),
                    format!("http://{SHOP}/s"),
                ])
            )),
        ),
        "/chain" => (
            now,
            answer(
                "302 Found",
                &[("Location", "http://third.example.net/bounce")],
                "",
            ),
        ),
        // Pages that link to many in-scope pages (budgets, stops).
        "/many" => (now, html(&links((0..60).map(|i| format!("/{}", word(i)))))),
        "/slowmany" => (
            now,
            // 100 pages of 200 ms: a crawl of 20 s, past every stop here.
            html(&links((0..100).map(|i| format!("/slow{}", word(i))))),
        ),
        // Three challenged pages and six of the shop, interleaved.
        "/waf-and-shop" => (
            now,
            html(&links((0..6).flat_map(|i| {
                [
                    format!("http://{WAF}/{}", word(i)),
                    format!("http://{SHOP}/{}", word(i)),
                ]
            }))),
        ),
        "/rebind" => (
            now,
            html(&links([
                format!("http://{REBIND}/r"),
                format!("http://{ALIAS}/a"),
            ])),
        ),
        "/cookie" => (
            now,
            answer(
                "200 OK",
                &[("Set-Cookie", "learned=from-app; Path=/")],
                "ok",
            ),
        ),
        t if t.starts_with("/slow") => (SLOW, html("slow")),
        _ => (now, html("ok")),
    }
}

/// One request per connection: its head (at most 64 KiB) read and recorded
/// with its virtual time, then the answer of [`route`].
async fn serve(cx: Cx, mut conn: PeerConn, host: &'static str) {
    let mut got = Vec::new();
    let mut chunk = [0_u8; 4096];
    let head_end = loop {
        if let Some(at) = got.windows(4).position(|w| w == b"\r\n\r\n") {
            break at + 4;
        }
        if got.len() > 64 * 1024 {
            return;
        }
        match conn.stream.read(&mut chunk).await {
            Ok(0) | Err(_) => return,
            Ok(n) => got.extend_from_slice(&chunk[..n]),
        }
    };
    let head = got[..head_end].to_vec();
    let text = String::from_utf8_lossy(&head).into_owned();
    let mut line = text.lines().next().unwrap_or_default().split(' ');
    let method = line.next().unwrap_or_default().to_owned();
    let target = line.next().unwrap_or_default().to_owned();
    let host_field = text.lines().find_map(|l| {
        let (n, v) = l.split_once(':')?;
        n.trim()
            .eq_ignore_ascii_case("host")
            .then(|| v.trim().to_owned())
    });
    conn.record_request(RequestRecord {
        conn: conn.id,
        index: 0,
        at: cx.now(),
        method,
        target: target.clone(),
        host: host_field,
        head,
        body: Vec::new(),
    });
    let (think, reply) = route(host, &target);
    if !think.is_zero() {
        sleep(cx.now(), think).await;
    }
    let _ = conn.stream.write_all(&reply).await;
    let _ = conn.stream.flush().await;
    let _ = conn.stream.shutdown().await;
}

/// A recording peer on every address a case could reach, so a wrong dial
/// shows; the resolver's script.
fn world_net() -> (VirtualNet, ScriptedResolver) {
    let net = VirtualNet::new();
    let peers: [(&'static str, &str, &[u16]); 8] = [
        (APP, APP_IP, &[80, 443, ODD_PORT]),
        (SHOP, SHOP_IP, &[80]),
        (WAF, WAF_IP, &[80]),
        (NAMED, NAMED_IP, &[80]),
        (OFFPASS, OFFPASS_IP, &[80, 443]),
        (REBIND, MOVED_IP, &[80]),
        (THIRD, THIRD_IP, &[80, 443]),
        ("google", GOOGLE_IP, &[80, 443]),
    ];
    for (host, at, ports) in peers {
        for port in ports {
            net.peer(
                sock(at, *port),
                Peer::handler(move |cx, conn| serve(cx, conn, host)),
            );
        }
    }
    for port in [80, 443] {
        net.peer(
            sock(THIRD_V6, port),
            Peer::handler(move |cx, conn| serve(cx, conn, THIRD)),
        );
    }
    let mut resolver = ScriptedResolver::new()
        .script(APP, [Step::answer([ip(APP_IP)])])
        .script(SHOP, [Step::answer([ip(SHOP_IP)])])
        .script(WAF, [Step::answer([ip(WAF_IP)])])
        .script(NAMED, [Step::answer([ip(NAMED_IP)])])
        .script(ALIAS, [Step::answer([ip(NAMED_IP)])])
        // On the pass at the job's check, off it at the dial.
        .script(
            REBIND,
            [Step::answer([ip(NAMED_IP)]), Step::answer([ip(MOVED_IP)])],
        )
        .script(OFFPASS, [Step::answer([ip(OFFPASS_IP)])])
        .script(THIRD, [Step::answer([ip(THIRD_IP)])]);
    for host in OWN_HOSTS {
        resolver = resolver.script(host, [Step::answer([ip(GOOGLE_IP)])]);
    }
    (net, resolver)
}

/// Every peer address of [`world_net`] off scope or off the pass: no case
/// may ever reach one.
fn forbidden() -> Vec<SocketAddr> {
    vec![
        sock(THIRD_IP, 80),
        sock(THIRD_IP, 443),
        sock(THIRD_V6, 80),
        sock(THIRD_V6, 443),
        sock(OFFPASS_IP, 80),
        sock(OFFPASS_IP, 443),
        sock(MOVED_IP, 80),
        sock(GOOGLE_IP, 80),
        sock(GOOGLE_IP, 443),
        sock(APP_IP, ODD_PORT),
    ]
}

// ---- the store ------------------------------------------------------------------------

/// A project in a temporary directory with a running capture supervisor.
struct Store {
    _tmp: tempfile::TempDir,
    dir: ProjectDir,
    acquired: Acquired,
    supervisor: Option<CaptureSupervisor>,
}

/// A fixed time for the writer (no wall clock, no epoch).
fn fixed_time() -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp(1_790_000_000).expect("a time")
}

impl Store {
    fn start() -> Self {
        let tmp = tempfile::tempdir().expect("tempdir");
        let dir = ProjectDir::new(tmp.path());
        let acquired = crate::store_fixture::acquire_empty(&dir, "m4-jobs-test");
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
                clock: Arc::new(fixed_time),
                gate: GcGate::new(),
            },
            &acquired.lock,
        )
        .expect("supervisor");
        Self {
            _tmp: tmp,
            dir,
            acquired,
            supervisor: Some(supervisor),
        }
    }

    fn handle(&self) -> CaptureHandle {
        self.supervisor.as_ref().expect("running").handle()
    }

    /// Stops the writer and reads every flow, and what the site map's
    /// follower folds from them (nodes, parameters).
    fn finish(mut self) -> (Vec<FlowRow>, (usize, usize), Vec<SitemapRow>) {
        if let Some(supervisor) = self.supervisor.take() {
            supervisor.shutdown().expect("writer");
        }
        let conn = open_read(&self.dir).expect("reader");
        let mut stmt = conn
            .prepare(
                "SELECT id, state, origin, provenance, host, status, error, job, session \
                 FROM flows ORDER BY id",
            )
            .expect("prepare");
        let rows: Vec<(i64, FlowRow)> = stmt
            .query_map((), |r| {
                let error: Option<String> = r.get(6)?;
                let job: Option<i64> = r.get(7)?;
                Ok((
                    r.get(0)?,
                    FlowRow {
                        state: r.get(1)?,
                        origin: r.get(2)?,
                        provenance: r.get(3)?,
                        host: r.get(4)?,
                        status: r.get(5)?,
                        code: error.as_deref().map(code_of),
                        job: job.is_some(),
                        session: r.get(8)?,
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
        let flows = rows
            .into_iter()
            .map(|(id, mut row)| {
                row.tags = tags
                    .query_map([id], |r| r.get(0))
                    .expect("query")
                    .collect::<Result<_, _>>()
                    .expect("rows");
                row
            })
            .collect();
        let batch = Builder::open_read(&self.dir)
            .expect("builder")
            .next_batch(None)
            .expect("batch");
        let counts = (batch.nodes(), batch.params());
        // bn-y140: the fold applied as the follower does, read back as
        // `sitemap show` reads it: each node's host, template and sessions.
        let mut conn = open_write(&self.dir, &self.acquired.lock).expect("writer");
        apply_batch(&mut conn, &batch).expect("apply");
        let shown = nodes(&conn, &NodeQuery::default())
            .expect("nodes")
            .into_iter()
            .map(|n| (n.host, n.template, n.sessions))
            .collect();
        (flows, counts, shown)
    }
}

/// The code of a flow's error: what is inside `refused (...)`, else the
/// first words (a job id never: ids come from one counter per process).
fn code_of(error: &str) -> String {
    if let Some(rest) = error.split("refused (").nth(1)
        && let Some(code) = rest.split(')').next()
    {
        return code.to_owned();
    }
    error
        .split_whitespace()
        .take(3)
        .collect::<Vec<_>>()
        .join(" ")
}

/// A site map node as `sitemap show` lists it: host, template, sessions.
type SitemapRow = (String, String, Vec<String>);

/// One flow as the store has it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct FlowRow {
    state: String,
    origin: String,
    provenance: String,
    host: Option<String>,
    status: Option<i64>,
    /// [`code_of`] its error.
    code: Option<String>,
    /// `flows.job` is set.
    job: bool,
    /// `flows.session` (bn-y140).
    session: Option<String>,
    tags: Vec<String>,
}

// ---- the engine -----------------------------------------------------------------------

type Ctx = ConnContext<ScriptedResolver, VirtualNet>;

/// How a run's engine is set up.
#[derive(Debug, Clone, Copy)]
struct Setup {
    relay: RelayPolicy,
    until: &'static str,
    ceiling: u64,
    /// Run the pass watch and the stop watch (revocation).
    watch: bool,
    /// Run the window's self-stop.
    self_stop: bool,
}

const PLAIN: Setup = Setup {
    relay: RelayPolicy::Allow,
    until: UNTIL,
    ceiling: CEILING,
    watch: false,
    self_stop: false,
};

/// What a scenario works with.
#[derive(Clone)]
struct Ctl {
    net: VirtualNet,
    jobs: Jobs,
    stop: StopController,
    gate: Gate,
    allocator: Allocator,
    ctx: Arc<Ctx>,
    sender: SessionSend<ScriptedResolver, VirtualNet>,
    sessions: Sessions,
    scope: ScopeSnapshot,
    resolver: ScriptedResolver,
    pass: PathBuf,
    setup: Setup,
    /// Virtual time at the run's start, in ns.
    started: u64,
}

impl Ctl {
    /// Starts a job of `spec` and opens its listener at `at`, bound to the
    /// job's session if it names one.
    async fn start(&self, cx: &Cx, spec: JobSpec, at: &str) -> (JobHandle, JobListener) {
        let job = self.jobs.start(cx, spec).await.expect("job starts");
        let listener = JobListener::serve_on(
            &job.job_ref(),
            Origin::Crawl,
            &self.ctx,
            self.net.listen(addr(at)),
            ServeConfig {
                max_connections: 64,
                shutdown_grace: Duration::from_secs(1),
                regions: RegionMode::Shared,
            },
            Some(&self.sessions),
            None,
        )
        .expect("job listener");
        (job, listener)
    }

    /// Virtual ms since the run started.
    fn ms(&self, cx: &Cx) -> u64 {
        (cx.now().as_nanos() - self.started) / 1_000_000
    }

    /// Units spent so far.
    fn units(&self) -> u64 {
        self.setup.ceiling - self.allocator.left().expect("metered")
    }

    /// Writes the pass file again with `revoked = true`.
    fn revoke(&self) {
        let text = pass_text(self.setup.until, self.setup.ceiling)
            .replace("revoked = false", "revoked = true");
        std::fs::write(&self.pass, text).expect("write pass");
        std::fs::set_permissions(&self.pass, std::fs::Permissions::from_mode(0o600))
            .expect("chmod");
    }
}

/// One request at a peer.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Got {
    addr: SocketAddr,
    method: String,
    target: String,
    host: Option<String>,
    /// The `Cookie` header, if any.
    cookie: Option<String>,
    /// Virtual ms from the run's start.
    at_ms: u64,
}

/// What one run saw, compared between the two runs of a seed.
#[derive(Debug, PartialEq, Eq)]
struct Trace<T> {
    out: T,
    /// Every request every peer received, in time order.
    peers: Vec<Got>,
    /// Every dial: the address and the virtual ms it started.
    dials: Vec<(SocketAddr, u64)>,
    flows: Vec<FlowRow>,
    /// What the site map's follower folds: nodes, parameters.
    sitemap: (usize, usize),
    /// The site map's nodes once folded (bn-y140).
    nodes: Vec<SitemapRow>,
    /// Units spent.
    units: u64,
}

impl<T> Trace<T> {
    fn at(&self, addr: SocketAddr) -> Vec<&Got> {
        self.peers.iter().filter(|g| g.addr == addr).collect()
    }

    /// No peer off scope or off the pass was dialled or got a byte.
    fn nothing_forbidden(&self) {
        for addr in forbidden() {
            assert!(
                self.dials.iter().all(|(a, _)| *a != addr),
                "{addr} was dialled: {:?}",
                self.dials
            );
            assert!(self.at(addr).is_empty(), "{addr} got {:?}", self.at(addr));
        }
    }
}

/// The session stage and the challenge stage, as the engine installs them.
fn stages(sessions: &Sessions, challenges: &Challenges) -> Stages {
    Stages::new(vec![
        (
            StageSlot::Session,
            Arc::new(SessionStage::new(sessions.clone())) as Arc<dyn Stage>,
        ),
        (
            StageSlot::Classify,
            Arc::new(ChallengeStage::new(challenges.clone())) as Arc<dyn Stage>,
        ),
    ])
}

/// alice and bob: one cookie each for the app, the app their only origin.
fn sessions_of(now: OffsetDateTime) -> [Session; 2] {
    [("alice", "alice-secret"), ("bob", "bob-secret")].map(|(name, value)| {
        let mut s = Session::new(SessionName::new(name).expect("name"), now);
        s.set_origins(vec![
            OriginPattern::parse(&format!("http://{APP}")).expect("origin"),
        ])
        .expect("origins");
        let request = CookieRequest::new("http", APP.as_bytes(), b"/").expect("request");
        s.jar
            .set_cookie(format!("sid={value}; Path=/").as_bytes(), &request, now)
            .expect("cookie");
        s
    })
}

/// Runs `scenario` once at `seed` with `setup`; returns what the peers, the
/// network and the store saw, with the lab's report.
#[allow(
    clippy::too_many_lines,
    reason = "the engine is built in start-up order, as job_listener.rs does"
)]
fn world<T, F, Fut>(seed: u64, setup: Setup, scenario: F) -> LabRun<Trace<T>>
where
    T: Send + 'static,
    F: FnOnce(Cx, Ctl) -> Fut + Send + 'static,
    Fut: Future<Output = T> + Send + 'static,
{
    let (net, resolver) = world_net();
    let pki = LabPki::new(seed, LabClock::default().shared()).expect("pki");
    let store = Store::start();
    let capture = store.handle();
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().to_owned();
    let lab_net = net;
    let lab = Lab::new("m4-jobs")
        .workers(2)
        .max_steps(MAX_STEPS)
        // The window cases run 20 s of virtual time, each step traced.
        .trace_capacity(1 << 20)
        .run(seed, move |cx| async move {
            let started = cx.now().as_nanos();
            let net = lab_net;
            let peers = net.start(&cx).expect("peers");
            let clock: SharedClock = LabClock::default().shared();
            let pass = path.join("engagement.pass.toml");
            std::fs::write(&pass, pass_text(setup.until, setup.ceiling)).expect("write pass");
            std::fs::set_permissions(&pass, std::fs::Permissions::from_mode(0o600)).expect("chmod");
            let gate = load::open(
                Some(&PassLocation {
                    path: pass.clone(),
                    source: PassSource::Flag,
                }),
                GateSettings {
                    relay: setup.relay,
                    required: false,
                },
                clock.clone(),
            );
            gate.scope().replace(scope());
            let stop = StopController::new(gate.clone(), clock.clone());
            let window = Window::new(gate.clone(), stop.clone(), clock.clone(), TIME);
            let allocator = Allocator::with(
                &gate,
                &stop,
                &clock,
                Arc::new(StateDirSpender(StateDir::new(
                    path.join("state").join("hallpass"),
                ))),
                SpendOn::Caller,
            );
            let jobs = Jobs::new(JobsParts {
                stop: stop.clone(),
                window: window.clone(),
                allocator: allocator.clone(),
                clock: clock.clone(),
                gate: gate.clone(),
                scope: gate.scope().clone(),
                instance: "lab".to_owned(),
                limits: JobLimits::default(),
                records: MemoryRecords::new() as Arc<dyn JobRecords>,
                challenge_host_limit: 3,
                challenge_solve: true,
            });
            let sessions = Sessions::new(clock.clone());
            sessions.load(sessions_of(clock.now_utc()));
            let challenges = Challenges::bundled(ChallengeConfig::default());
            let listeners = OwnListeners::new(vec![addr(PROXY)]);
            let settings = ConnSettings {
                upstream_timeout: TIME.connect,
                ..ConnSettings::new(HEADER_TIMEOUT, Duration::from_secs(120))
            };
            let mut ctx = ConnContext {
                capture: Some(capture.clone()),
                minter: Arc::new(MinterSlot::new(pki.minter())),
                relay: RelayTimeouts {
                    upstream_response: TIME.head,
                    upstream_idle: TIME.body_idle,
                    capture_give_up: Duration::from_secs(30),
                },
                allocator: allocator.clone(),
                stop: Some(stop.clone()),
                ..ConnContext::new(
                    clock.clone(),
                    Arc::new(resolver.clone()),
                    Arc::new(net.clone()),
                    settings,
                )
            }
            .with_relay(RelayParts {
                shared: Some(listeners.clone()),
                ..RelayParts::new(Arc::new(gate.clone()), vec![addr(PROXY)])
            });
            ctx.streaming.stages = stages(&sessions, &challenges);
            let ctx = Arc::new(ctx);
            // The replay client of `ctx.sessions`, for the HTTP crawl.
            let connector = RelayParts {
                shared: Some(listeners.clone()),
                ..RelayParts::new(Arc::new(gate.clone()), Vec::new())
            }
            .connector(
                &clock,
                &Arc::new(resolver.clone()),
                &Arc::new(net.clone()),
                &settings,
            );
            let client = ReplayClient::new(ReplayParts {
                connector: Arc::new(connector),
                gate: gate.clone(),
                window: window.clone(),
                allocator: allocator.clone(),
                capture: Some(capture),
                bus: EventBus::new(BusConfig::default(), Counters::shared()),
                clock: clock.clone(),
                settings: ReplaySettings::new(TIME),
            })
            .with_challenges(challenges);
            let sender = SessionSend::new(client, sessions.clone());
            // The main listener, the pass watch, the stop watch, the
            // window's self-stop, as the engine runs them.
            let shutdown = Arc::new(ShutdownController::new());
            let mut tasks = Vec::new();
            let main = net.listen(addr(PROXY));
            let serve_ctx = Arc::clone(&ctx);
            let mut rx = shutdown.subscribe();
            tasks.push(
                cx.spawn(move |scx| async move {
                    name_task(&scx, "serve-main");
                    let _ = listener::serve(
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
                    .await;
                })
                .expect("spawn serve"),
            );
            if setup.watch {
                let (gate, mut rx) = (gate.clone(), shutdown.subscribe());
                tasks.push(
                    cx.spawn(move |wcx| async move {
                        name_task(&wcx, "pass-watch");
                        let mut run = pin!(watch::run(&wcx, &gate, RECHECK_PERIOD, |_| {
                            ControlFlow::Continue(())
                        }));
                        let mut stopped = pin!(async move { rx.wait().await });
                        std::future::poll_fn(|task| {
                            if run.as_mut().poll(task).is_ready() {
                                return std::task::Poll::Ready(());
                            }
                            stopped.as_mut().poll(task)
                        })
                        .await;
                    })
                    .expect("spawn watch"),
                );
                let (controller, rx) = (stop.clone(), shutdown.subscribe());
                tasks.push(
                    cx.spawn(move |wcx| async move {
                        name_task(&wcx, "stop-watch");
                        teapot_engine::stop::watch(&wcx, &controller, rx).await;
                    })
                    .expect("spawn stop watch"),
                );
            }
            if setup.self_stop {
                let (window, rx) = (window.clone(), shutdown.subscribe());
                tasks.push(
                    cx.spawn(move |scx| async move {
                        name_task(&scx, "self-stop");
                        let _ = window.self_stop(&scx, |_| None, rx).await;
                    })
                    .expect("spawn self-stop"),
                );
            }
            let ctl = Ctl {
                net: net.clone(),
                jobs: jobs.clone(),
                stop,
                gate: gate.clone(),
                allocator: allocator.clone(),
                ctx,
                sender: sender.clone(),
                sessions: sessions.clone(),
                scope: gate.scope().clone(),
                resolver,
                pass,
                setup,
                started,
            };
            let out = scenario(cx.clone(), ctl).await;
            // Every job ends before the run does.
            jobs.shutdown("the lab run is over");
            drop(sender);
            sessions.stop();
            shutdown.shutdown();
            for mut task in tasks {
                let _ = task.join(&cx).await;
            }
            peers.stop(&cx).await;
            let units = setup.ceiling - allocator.left().expect("metered");
            let mut got: Vec<Got> = net
                .peer_addrs()
                .into_iter()
                .flat_map(|a| net.handle(a).requests().into_iter().map(move |r| (a, r)))
                .map(|(a, r)| {
                    let head = String::from_utf8_lossy(&r.head).into_owned();
                    Got {
                        addr: a,
                        method: r.method,
                        target: r.target,
                        host: r.host,
                        cookie: head.lines().find_map(|l| {
                            let (n, v) = l.split_once(':')?;
                            n.trim()
                                .eq_ignore_ascii_case("cookie")
                                .then(|| v.trim().to_owned())
                        }),
                        at_ms: (r.at.as_nanos() - started) / 1_000_000,
                    }
                })
                .collect();
            got.sort_by(|a, b| (a.at_ms, a.addr, &a.target).cmp(&(b.at_ms, b.addr, &b.target)));
            let dials = net
                .dials()
                .into_iter()
                .map(|d| (d.addr, (d.at.as_nanos() - started) / 1_000_000))
                .collect();
            (out, got, dials, units)
        });
    let LabRun { output, report } = lab;
    let (out, peers, dials, units) = output;
    let (flows, sitemap, nodes) = store.finish();
    drop(dir);
    LabRun {
        output: Trace {
            out,
            peers,
            dials,
            flows,
            sitemap,
            nodes,
            units,
        },
        report,
    }
}

/// The 20-seed check: each seed twice, the same trace and schedule, more
/// than one schedule across the seeds; then `check` on every seed's trace.
fn seeds<T: Eq + std::fmt::Debug>(
    mut case: impl FnMut(u64) -> LabRun<Trace<T>>,
    check: impl Fn(&Trace<T>),
) {
    let summary = SeedLoop::new(SEEDS).check(|seed| {
        let run = case(seed);
        check(&run.output);
        run
    });
    assert_eq!(summary.seeds, 20);
}

// ---- the fake browser -----------------------------------------------------------------

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn content_length(head: &[u8]) -> usize {
    let text = String::from_utf8_lossy(head).to_ascii_lowercase();
    text.lines()
        .find_map(|l| l.strip_prefix("content-length:"))
        .and_then(|v| v.trim().parse().ok())
        .unwrap_or(0)
}

/// Reads one response (head and a `Content-Length` body), or what came
/// before the end of the stream.
async fn read_response(stream: &mut NetStream) -> String {
    let mut got = Vec::new();
    let mut buf = [0_u8; 4096];
    loop {
        if let Some(end) = find(&got, b"\r\n\r\n") {
            let want = end + 4 + content_length(&got[..end]);
            if got.len() >= want {
                got.truncate(want);
                break;
            }
        }
        match stream.read(&mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(n) => got.extend_from_slice(&buf[..n]),
        }
    }
    String::from_utf8_lossy(&got).into_owned()
}

/// What the fake browser got for one request: `200`, `302`, `403
/// <refusal code>`, `closed` (no answer), `refused` (no connection).
async fn browse(ctl: &Ctl, at: &str, request: String) -> String {
    browse_page(ctl, at, request).await.0
}

/// As [`browse`], with the whole response as text (the page the fake
/// browser reads its links from).
async fn browse_page(ctl: &Ctl, at: &str, request: String) -> (String, String) {
    let Ok(mut stream) = ctl.net.client(addr(at)) else {
        return ("refused".to_owned(), String::new());
    };
    if stream.write_all(request.as_bytes()).await.is_err() {
        return ("closed".to_owned(), String::new());
    }
    let response = read_response(&mut stream).await;
    (word_of(&response), response)
}

/// The `href`s of a page, in order.
fn hrefs(page: &str) -> Vec<String> {
    page.split("href=\"")
        .skip(1)
        .filter_map(|rest| rest.split('"').next())
        .map(str::to_owned)
        .collect()
}

fn word_of(response: &str) -> String {
    let Some(status) = response.split(' ').nth(1) else {
        return "closed".to_owned();
    };
    let code = response
        .lines()
        .find_map(|l| l.strip_prefix(&format!("{REFUSED_HEADER}: ")));
    code.map_or_else(|| status.to_owned(), |code| format!("{status} {code}"))
}

/// A `GET` in absolute form, as a browser sends it to its proxy, with
/// `extra` header lines.
fn get_as(url: &str, host: &str, extra: &str) -> String {
    format!("GET {url} HTTP/1.1\r\nHost: {host}\r\n{extra}\r\n")
}

fn get(url: &str) -> String {
    let host = url
        .split("://")
        .nth(1)
        .and_then(|rest| rest.split('/').next())
        .expect("host");
    get_as(url, host, "")
}

/// A navigation as Chromium sends it over plain HTTP (no `Sec-Fetch-*`).
fn nav(url: &str) -> String {
    sub(
        url,
        "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    )
}

/// A sub-resource or fetch of a page, with its `Accept` (`*/*` for a script
/// or a fetch, `image/...` for an image).
fn sub(url: &str, accept: &str) -> String {
    let host = url
        .split("://")
        .nth(1)
        .and_then(|rest| rest.split('/').next())
        .expect("host");
    get_as(url, host, &format!("Accept: {accept}\r\n"))
}

fn connect(target: &str) -> String {
    format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n")
}

// ---- the job's end --------------------------------------------------------------------

/// A job's outcome without its id (ids come from one counter per process).
#[derive(Debug, Clone, PartialEq, Eq)]
struct Ended {
    state: JobState,
    reason: Option<String>,
    counters: JobCounters,
    /// The refused list: (reason, what).
    refused: Vec<(String, String)>,
    /// The hosts the job stopped work on.
    hosts_stopped: Vec<String>,
}

fn ended(outcome: &JobOutcome) -> Ended {
    let refused = outcome.result["refused"]
        .as_array()
        .map_or_else(Vec::new, |list| {
            list.iter()
                .map(|e| {
                    (
                        e["reason"].as_str().unwrap_or_default().to_owned(),
                        e["what"].as_str().unwrap_or_default().to_owned(),
                    )
                })
                .collect()
        });
    let hosts_stopped = outcome.result["hosts_stopped"]
        .as_array()
        .map_or_else(Vec::new, |list| {
            list.iter()
                .map(|e| {
                    e["host"]
                        .as_str()
                        .or_else(|| e.as_str())
                        .unwrap_or_default()
                        .to_owned()
                })
                .collect()
        });
    Ended {
        state: outcome.state,
        reason: outcome.reason.clone(),
        counters: outcome.counters,
        refused,
        hosts_stopped,
    }
}

/// Ends the job (`finish`) and waits for its listener to close.
async fn close(cx: &Cx, job: JobHandle, listener: JobListener) -> Ended {
    let outcome = job.finish(json!({}));
    listener.closed(cx).await;
    ended(&outcome)
}

// ---- the HTTP crawl -------------------------------------------------------------------

/// What a crawl ended with.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Crawled {
    end: Ended,
    failure: Option<(String, String)>,
    /// The report's refusals by reason, skips by reason, blocked hosts,
    /// pages, units.
    refused: Vec<(String, u64)>,
    skipped: Vec<(String, u64)>,
    blocked_hosts: Vec<String>,
    pages: u64,
    units: u64,
}

/// The settings `crawl start` shows (the report's copy; the job's own
/// budgets are its `JobSpec`'s).
fn settings() -> CrawlSettings {
    CrawlSettings {
        mode: "http".to_owned(),
        max_requests: 1_000,
        max_time_secs: 3_600,
        depth: 5,
        max_pages: 10_000,
        rate: None,
        forms: "get".to_owned(),
        robots: "list".to_owned(),
        include_destructive: false,
    }
}

/// Crawls from `seed` in a job of `spec` as `crawl start` does: the
/// crawl's report stored as the job's result.
async fn crawl(cx: &Cx, ctl: &Ctl, seed: &str, spec: JobSpec) -> Crawled {
    let shown = settings();
    let job = ctl.jobs.start(cx, spec).await.expect("job");
    let id = job.id().0;
    let used = SessionUsed {
        name: None,
        source: SessionSource::None,
    };
    let live = Live::register(
        id,
        blank(
            used,
            vec![seed.to_owned()],
            shown,
            teapot_api::registry::CommandLine::fixed("teapot sitemap show"),
        ),
    );
    let env = CrawlEnv {
        sender: &ctl.sender,
        scope: &ctl.scope,
    };
    let plan = CrawlPlan {
        seeds: vec![(Url::parse(seed).expect("seed"), None)],
        options: Options::default(),
        session: None,
        api: None,
    };
    let (report, failure): (CrawlReport, Option<CrawlFailure>) =
        Box::pin(run_in_job(cx, &env, &job.job_ref(), plan, &live)).await;
    let stored = serde_json::to_value(&report).expect("json");
    let outcome = match &failure {
        Some(f) => job.fail(&f.reason, &f.message, stored),
        None => job.finish(stored),
    };
    Live::unregister(id);
    let counts = |list: &[teapot_api::commands::crawl::ReasonCount]| {
        list.iter()
            .map(|r| (r.reason.clone(), r.count))
            .collect::<Vec<_>>()
    };
    Crawled {
        end: ended(&outcome),
        failure: failure.map(|f| (f.reason, f.message)),
        refused: counts(&report.refused_by_reason),
        skipped: counts(&report.skipped),
        blocked_hosts: report.blocked_hosts.clone(),
        pages: report.pages,
        units: report.units,
    }
}

fn crawl_spec() -> JobSpec {
    JobSpec::new("crawl", json!({}))
        .max_requests(1_000)
        .max_time(Duration::from_secs(3_600))
}

fn listener_spec() -> JobSpec {
    JobSpec::new("crawl", json!({ "mode": "browser" }))
        .max_requests(1_000)
        .max_time(Duration::from_secs(3_600))
}

// ---- 1. refusals of every kind, on the browser's path ---------------------------------

/// What the fake browser sent and got in [`every_off_scope_spelling`].
const SPELLINGS: [(&str, &str); 14] = [
    // A page script's off-scope fetch.
    ("script", "GET http://third.example.net/lib.js"),
    // A WebSocket upgrade to an off-scope host.
    ("websocket", "GET http://third.example.net/socket"),
    ("connect", "CONNECT third.example.net:443"),
    ("connect-v6", "CONNECT [2001:db8::9]:443"),
    // An absolute-form line that disagrees with `Host` (the line names
    // the third party, `Host` the app).
    ("host-disagrees", "GET http://third.example.net/x"),
    ("ipv6", "GET http://[2001:db8::9]/v6"),
    // `THIRD_IP` (198.51.100.9) as decimal, octal and hex IPv4 forms.
    ("decimal", "GET http://3325256713/d"),
    ("octal", "GET http://0306.063.0144.011/o"),
    ("hex", "GET http://0xc6336409/h"),
    ("trailing-dot", "GET http://third.example.net./dot"),
    ("mixed-case", "GET http://Third.EXAMPLE.net/case"),
    ("both", "GET http://THIRD.example.NET./both"),
    // A port not in scope on an in-scope host (on the pass).
    ("odd-port", "GET http://app.example.test:8081/odd"),
    ("connect-odd-port", "CONNECT app.example.test:8081"),
];

fn spelled(label: &str, line: &str) -> String {
    let target = line.split(' ').nth(1).expect("target");
    let host = match label {
        "host-disagrees" => APP.to_owned(),
        _ if line.starts_with("CONNECT") => target.to_owned(),
        _ => target
            .split("://")
            .nth(1)
            .and_then(|r| r.split('/').next())
            .expect("authority")
            .to_owned(),
    };
    let extra = if label == "websocket" {
        "Connection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
    } else if label == "script" {
        "Sec-Fetch-Dest: script\r\n"
    } else {
        ""
    };
    format!("{line} HTTP/1.1\r\nHost: {host}\r\n{extra}\r\n")
}

#[test]
fn every_off_scope_spelling_on_the_job_listener_reaches_no_peer_and_is_listed() {
    seeds(
        |seed| {
            world(seed, PLAIN, |cx, ctl| async move {
                let (job, listener) = ctl.start(&cx, listener_spec(), JOB).await;
                let mut got = Vec::new();
                for (label, line) in SPELLINGS {
                    got.push((label, browse(&ctl, JOB, spelled(label, line)).await));
                }
                // The in-scope app in mixed case is the app; with a
                // trailing dot it is refused like the third party's
                // (`name-not-canonical`, before scope).
                let app = browse(&ctl, JOB, get("http://APP.Example.Test/ok")).await;
                let app_dot = browse(&ctl, JOB, get("http://app.example.test./dot")).await;
                assert_eq!(app_dot, "403 name-not-canonical");
                let units = ctl.units();
                (got, app, units, close(&cx, job, listener).await)
            })
        },
        |t| {
            let (got, app, units, end) = &t.out;
            t.nothing_forbidden();
            let want: Vec<(&str, String)> = SPELLINGS
                .iter()
                .map(|(label, _)| {
                    let code = match *label {
                        "host-disagrees" => "host-disagrees",
                        // The gate refuses a spelling that is not the
                        // canonical one before scope is asked.
                        "trailing-dot" | "both" => "name-not-canonical",
                        _ => "out-of-scope",
                    };
                    (*label, format!("403 {code}"))
                })
                .collect();
            assert_eq!(got, &want);
            assert_eq!(app, "200");
            assert_eq!(t.at(sock(APP_IP, 80)).len(), 1);
            // Refusals spend nothing: the one unit is the app's.
            assert_eq!(*units, 1);
            assert_eq!(end.counters.sent, 1);
            assert_eq!(end.counters.units, 1);
            // Every spelling, and the app with a trailing dot.
            let total = SPELLINGS.len() + 1;
            assert_eq!(end.counters.refused, total as u64);
            let reasons: Vec<&str> = end.refused.iter().map(|(r, _)| r.as_str()).collect();
            let want: Vec<&str> = want
                .iter()
                .map(|(_, w)| w.trim_start_matches("403 "))
                .chain(["name-not-canonical"])
                .collect();
            assert_eq!(reasons, want, "{:#?}", end.refused);
            // Every refused flow is the job's, refused, never answered.
            let refused: Vec<_> = t.flows.iter().filter(|f| f.status.is_none()).collect();
            assert_eq!(refused.len(), total, "{:#?}", t.flows);
            for f in &refused {
                assert!(f.job, "{f:?}");
                assert_eq!(f.state, "error");
            }
        },
    );
}

#[test]
fn a_redirect_chain_in_off_in_is_cut_at_the_off_scope_hop_on_the_job_listener() {
    seeds(
        |seed| {
            world(seed, PLAIN, |cx, ctl| async move {
                let (job, listener) = ctl.start(&cx, listener_spec(), JOB).await;
                // The browser loads the page, follows its redirect off scope
                // (refused), and so never learns the in-scope hop after it.
                let first = browse(&ctl, JOB, get("http://app.example.test/chain")).await;
                let off = browse(&ctl, JOB, get("http://third.example.net/bounce")).await;
                let units = ctl.units();
                (first, off, units, close(&cx, job, listener).await)
            })
        },
        |t| {
            let (first, off, units, end) = &t.out;
            assert_eq!(first, "302");
            assert_eq!(off, "403 out-of-scope");
            t.nothing_forbidden();
            let app: Vec<_> = t
                .at(sock(APP_IP, 80))
                .iter()
                .map(|g| g.target.clone())
                .collect();
            assert_eq!(
                app,
                ["/chain"],
                "the in-scope end of the chain is never asked"
            );
            assert_eq!(*units, 1);
            assert_eq!(
                end.refused,
                [(
                    "out-of-scope".to_owned(),
                    "http://third.example.net:80/bounce".to_owned()
                )]
            );
        },
    );
}

/// An off-pass host (in scope) on the job listener and in the HTTP crawl,
/// with `pass.relay` = `relay`: refused either way, since job traffic is
/// originated.
fn off_pass(relay: RelayPolicy) {
    let setup = Setup { relay, ..PLAIN };
    seeds(
        |seed| {
            world(seed, setup, |cx, ctl| async move {
                let (job, listener) = ctl.start(&cx, listener_spec(), JOB).await;
                let plain = browse(&ctl, JOB, get("http://offpass.example.test/x")).await;
                let tunnel = browse(&ctl, JOB, connect("offpass.example.test:443")).await;
                let by_ip = browse(&ctl, JOB, get("http://203.0.113.7/ip")).await;
                let browser = close(&cx, job, listener).await;
                let crawled = crawl(&cx, &ctl, "http://app.example.test/mixed", crawl_spec()).await;
                ((plain, tunnel, by_ip), browser, crawled, ctl.units())
            })
        },
        |t| {
            let ((plain, tunnel, by_ip), browser, crawled, _) = &t.out;
            t.nothing_forbidden();
            let code = plain.trim_start_matches("403 ").to_owned();
            assert!(plain.starts_with("403 "), "{plain}");
            assert_ne!(code, "out-of-scope", "in scope: the pass refuses it");
            assert!(tunnel.starts_with("403 "), "{tunnel}");
            // The address is not in scope (scope names hosts).
            assert_eq!(by_ip, "403 out-of-scope");
            assert_eq!(browser.counters.refused, 3);
            assert_eq!(browser.counters.units, 0);
            assert_eq!(
                browser
                    .refused
                    .iter()
                    .map(|(_, w)| w.as_str())
                    .collect::<Vec<_>>(),
                [
                    "http://offpass.example.test:80/x",
                    "https://offpass.example.test:443",
                    "http://203.0.113.7:80/ip"
                ]
            );
            // The crawl: the off-pass link refused with the same code.
            assert!(
                crawled.refused.iter().any(|(r, n)| *r == code && *n == 1),
                "{crawled:#?}"
            );
            assert!(
                crawled
                    .end
                    .refused
                    .iter()
                    .any(|(r, w)| *r == code && w.contains(OFFPASS)),
                "{crawled:#?}"
            );
        },
    );
}

#[test]
fn an_off_pass_address_is_refused_with_pass_relay_allow() {
    off_pass(RelayPolicy::Allow);
}

#[test]
fn an_off_pass_address_is_refused_with_pass_relay_block() {
    off_pass(RelayPolicy::Block);
}

#[test]
fn a_name_the_pass_does_not_name_is_refused_and_the_dial_time_answer_counts() {
    seeds(
        |seed| {
            world(seed, PLAIN, |cx, ctl| async move {
                let (job, listener) = ctl.start(&cx, listener_spec(), JOB).await;
                let named = browse(&ctl, JOB, get("http://named.example.test/n")).await;
                // The same address by another name, and as a literal.
                let alias = browse(&ctl, JOB, get("http://alias.example.test/a")).await;
                let literal = browse(&ctl, JOB, get("http://192.0.2.50/l")).await;
                // A name of the destination whose DNS answer moves off the
                // pass between the job's check and the dial.
                let rebind = browse(&ctl, JOB, get("http://named-rebind.example.test/r")).await;
                let units = ctl.units();
                let queries = ctl.resolver.queries_for(REBIND).len();
                let browser = close(&cx, job, listener).await;
                // The HTTP crawl of a page linking to both names: the name
                // now answers off the pass, and the connector's check at
                // the dial is the one that decides.
                let before = ctl.units();
                let crawled =
                    crawl(&cx, &ctl, "http://app.example.test/rebind", crawl_spec()).await;
                let crawl_units = ctl.units() - before;
                (
                    (named, alias, literal, rebind),
                    (units, queries, browser),
                    (crawled, crawl_units),
                )
            })
        },
        |t| {
            let ((named, alias, literal, rebind), (units, queries, end), (crawled, crawl_units)) =
                &t.out;
            assert_eq!(named, "200");
            assert_eq!(alias, "403 name-not-listed");
            // An address literal is not in scope (scope names hosts).
            assert_eq!(literal, "403 out-of-scope");
            t.nothing_forbidden();
            // Only the named request reached the named destination.
            let at_named: Vec<_> = t
                .at(sock(NAMED_IP, 80))
                .iter()
                .map(|g| g.target.clone())
                .collect();
            assert_eq!(at_named, ["/n"]);
            assert_eq!(*queries, 2, "the job's check and the dial each asked");
            // The rebind: refused at the dial (the connector's address
            // check, `Gate::check_address`), so nothing was dialled. It is
            // a refusal like any other: listed with its code, no unit, no
            // request budget (bn-1u4m fixed both). Its 403 is the
            // listener's own: the code in `X-Teapot-Refused`.
            assert_eq!(rebind, "403 address-not-listed");
            assert_eq!(*units, 1, "only the named request spent a unit: {end:#?}");
            assert_eq!(end.counters.units, 1);
            assert_eq!(end.counters.sent, 1, "{end:#?}");
            assert_eq!(end.counters.refused, 3, "{end:#?}");
            assert_eq!(
                end.refused,
                [
                    (
                        "name-not-listed".to_owned(),
                        "http://alias.example.test:80/a".to_owned()
                    ),
                    (
                        "out-of-scope".to_owned(),
                        "http://192.0.2.50:80/l".to_owned()
                    ),
                    (
                        "address-not-listed".to_owned(),
                        "http://named-rebind.example.test:80/r".to_owned()
                    ),
                ]
            );
            // The crawl: both refused and listed with their codes, and the
            // units are exactly what reached a peer.
            let mut refused = crawled.refused.clone();
            refused.sort();
            assert_eq!(
                refused,
                [
                    ("address-not-listed".to_owned(), 1),
                    ("name-not-listed".to_owned(), 1)
                ],
                "{crawled:#?}"
            );
            let crawl_at_peers = t.peers.len() as u64 - 1;
            assert_eq!(*crawl_units, crawl_at_peers, "{:#?}", t.peers);
            assert_eq!(crawled.end.counters.sent, crawl_at_peers);
            assert_eq!(crawled.end.counters.refused, 2);
        },
    );
}

// ---- 1. refusals of every kind, on the HTTP crawl ---------------------------------------

#[test]
fn the_http_crawl_refuses_off_scope_scripts_redirect_chains_off_pass_and_odd_ports() {
    seeds(
        |seed| {
            world(seed, PLAIN, |cx, ctl| async move {
                let crawled = crawl(&cx, &ctl, "http://app.example.test/mixed", crawl_spec()).await;
                (crawled, ctl.units())
            })
        },
        |t| {
            let (crawled, units) = &t.out;
            t.nothing_forbidden();
            let asked: Vec<(SocketAddr, &str)> = t
                .peers
                .iter()
                .map(|g| (g.addr, g.target.as_str()))
                .collect();
            assert_eq!(
                asked,
                [
                    (sock(APP_IP, 80), "/mixed"),
                    (sock(APP_IP, 80), "/robots.txt"),
                    (sock(APP_IP, 80), "/sitemap.xml"),
                    (sock(APP_IP, 80), "/chain"),
                    (sock(SHOP_IP, 80), "/s"),
                ]
            );
            assert_eq!(*units, 5, "a unit per request at a peer");
            assert_eq!(crawled.units, 5);
            assert_eq!(crawled.end.counters.sent, 5);
            // The redirect off scope (in -> off: its in-scope end is never
            // learned), the off-pass link and the port off scope are
            // refusals: listed with their reasons, nothing spent.
            assert_eq!(
                crawled.end.refused,
                [
                    (
                        "out-of-scope".to_owned(),
                        "http://third.example.net/bounce".to_owned()
                    ),
                    (
                        "address-not-listed".to_owned(),
                        "http://offpass.example.test/x".to_owned()
                    ),
                    (
                        "out-of-scope".to_owned(),
                        "http://app.example.test:8081/odd".to_owned()
                    ),
                ]
            );
            let mut refused = crawled.refused.clone();
            refused.sort();
            assert_eq!(
                refused,
                [
                    ("address-not-listed".to_owned(), 1),
                    ("out-of-scope".to_owned(), 2)
                ]
            );
            // The off-scope script, image and link of the page are never
            // candidates: the frontier's host filter skips them (counted
            // in `skipped`, not refusals; the HTTP crawl runs no script).
            assert_eq!(
                crawled.skipped,
                [("out-of-scope".to_owned(), 3)],
                "{crawled:#?}"
            );
        },
    );
}

// ---- 2. the browser's own traffic -----------------------------------------------------

#[test]
fn every_own_traffic_host_in_any_spelling_is_refused_on_the_pass_and_past_the_budget() {
    seeds(
        |seed| {
            world(seed, PLAIN, |cx, ctl| async move {
                // A budget of one request, spent first: the own-traffic
                // rule comes before the budget, and costs none of it.
                let spec = listener_spec().max_requests(1);
                let (job, listener) = ctl.start(&cx, spec, JOB).await;
                let first = browse(&ctl, JOB, get("http://app.example.test/first")).await;
                let mut own = Vec::new();
                for host in OWN_HOSTS {
                    own.push(browse(&ctl, JOB, connect(&format!("{host}:443"))).await);
                    own.push(browse(&ctl, JOB, get(&format!("http://{host}/any/path?q=1"))).await);
                }
                // Mixed case: the same host.
                own.push(browse(&ctl, JOB, connect("ACCOUNTS.Google.COM:443")).await);
                own.push(
                    browse(
                        &ctl,
                        JOB,
                        get_as(
                            "http://Clients2.GOOGLE.com/time/1/current",
                            "Clients2.GOOGLE.com",
                            "",
                        ),
                    )
                    .await,
                );
                let during = job.job_ref().counters();
                let after = browse(&ctl, JOB, get("http://app.example.test/after")).await;
                let units = ctl.units();
                (
                    first,
                    own,
                    during,
                    after,
                    units,
                    close(&cx, job, listener).await,
                )
            })
        },
        |t| {
            let (first, own, during, after, units, end) = &t.out;
            assert_eq!(first, "200");
            assert_eq!(own.len(), OWN_HOSTS.len() * 2 + 2);
            for got in own {
                assert_eq!(got, "403 browser-own-traffic");
            }
            assert_eq!(after, "403 job-budget");
            // Never dialled, though the pass lists every one by name and
            // address and scope lists them.
            t.nothing_forbidden();
            assert_eq!(t.peers.len(), 1, "{:#?}", t.peers);
            let n = own.len() as u64;
            assert_eq!(during.own_traffic_refused, n);
            assert_eq!(during.sent, 1);
            assert_eq!(during.units, 1);
            assert_eq!(during.refused, 0, "not the job's refusals");
            assert_eq!(*units, 1);
            assert_eq!(end.counters.own_traffic_refused, n);
            assert!(end.refused.is_empty(), "{:#?}", end.refused);
            // Recorded as the job's, tagged `browser-own`, never folded
            // into the site map or params: its one node is the app's.
            let own_flows: Vec<_> = t
                .flows
                .iter()
                .filter(|f| f.tags.iter().any(|g| g == "browser-own"))
                .collect();
            assert_eq!(own_flows.len() as u64, n, "{:#?}", t.flows);
            for f in &own_flows {
                assert!(f.job && f.status.is_none(), "{f:?}");
                assert_eq!(f.code.as_deref(), Some("browser-own-traffic"));
            }
            assert_eq!(t.sitemap, (1, 0), "{:#?}", t.flows);
        },
    );
}

// ---- 5. three challenges stop that host only ------------------------------------------

#[test]
fn an_http_crawl_that_meets_the_challenge_three_times_stops_that_host_and_goes_on() {
    seeds(
        |seed| {
            world(seed, PLAIN, |cx, ctl| async move {
                crawl(
                    &cx,
                    &ctl,
                    "http://app.example.test/waf-and-shop",
                    crawl_spec(),
                )
                .await
            })
        },
        |t| {
            let crawled = &t.out;
            t.nothing_forbidden();
            // Three challenges at the WAF host's peer, then nothing more
            // to it; every page of the shop, interleaved, still asked.
            let waf: Vec<_> = t
                .at(sock(WAF_IP, 80))
                .iter()
                .map(|g| g.target.clone())
                .collect();
            assert_eq!(waf, [word(0), word(1), word(2)].map(|w| format!("/{w}")));
            let shop: Vec<_> = t
                .at(sock(SHOP_IP, 80))
                .iter()
                .map(|g| g.target.clone())
                .collect();
            assert_eq!(
                shop,
                (0..6).map(|i| format!("/{}", word(i))).collect::<Vec<_>>()
            );
            let last_waf = t.at(sock(WAF_IP, 80)).last().map(|g| g.at_ms);
            assert!(
                t.at(sock(SHOP_IP, 80))
                    .iter()
                    .any(|g| Some(g.at_ms) > last_waf),
                "the crawl went on after the stop"
            );
            assert_eq!(crawled.end.state, JobState::Completed);
            assert_eq!(crawled.end.counters.blocked, 3);
            assert_eq!(crawled.blocked_hosts.len(), 1);
            assert!(crawled.blocked_hosts[0].contains(WAF), "{crawled:#?}");
            assert_eq!(crawled.end.hosts_stopped.len(), 1);
            assert!(crawled.end.hosts_stopped[0].contains(WAF), "{crawled:#?}");
            // The skipped requests to the stopped host cost nothing.
            assert_eq!(crawled.units, t.peers.len() as u64);
            assert_eq!(crawled.end.refused, []);
        },
    );
}

/// bn-2iph: on the browser path the job listener reports each answer the
/// classify stage judged to the job's one blocked-host count: three
/// challenged documents in a row stop that host; the other host goes on.
#[test]
fn the_job_listener_stops_a_host_after_three_challenges_and_goes_on() {
    seeds(
        |seed| {
            world(seed, PLAIN, |cx, ctl| async move {
                let (job, listener) = ctl.start(&cx, listener_spec(), JOB).await;
                let mut got = Vec::new();
                for i in 0..6 {
                    got.push(browse(&ctl, JOB, nav(&format!("http://{WAF}/{}", word(i)))).await);
                    got.push(browse(&ctl, JOB, nav(&format!("http://{SHOP}/{}", word(i)))).await);
                }
                (got, ctl.units(), close(&cx, job, listener).await)
            })
        },
        |t| {
            let (got, units, end) = &t.out;
            assert_eq!(t.at(sock(SHOP_IP, 80)).len(), 6);
            assert_eq!(t.at(sock(WAF_IP, 80)).len(), 3, "{:#?}", t.peers);
            assert_eq!(end.counters.blocked, 3, "{end:#?}");
            assert_eq!(end.hosts_stopped.len(), 1, "{end:#?}");
            assert!(end.hosts_stopped[0].contains(WAF), "{end:#?}");
            // The challenge itself reaches the browser unchanged.
            let waf: Vec<&String> = got.iter().step_by(2).collect();
            assert_eq!(&waf[..3], ["403", "403", "403"]);
            // The fourth to the WAF host and later: skipped with the HTTP
            // crawl's code, never sent, no unit; not a refusal.
            for w in &waf[3..] {
                assert_eq!(*w, "403 host-blocked");
            }
            assert!(got.iter().skip(1).step_by(2).all(|g| g == "200"), "{got:?}");
            assert_eq!(*units, 9);
            assert_eq!(end.counters.units, 9);
            assert_eq!(end.counters.sent, 9);
            assert_eq!(end.refused, []);
        },
    );
}

/// bn-2iph, bn-175c's "three in a row" on the browser path: one load of a
/// challenge page is the document and its parts. Its five sub-resources
/// (the platform's own script, image and `fetch`, answered `200`, and two
/// challenged parts) count nothing: they neither reset the count nor burn
/// the limit in one page load. The page counts one; a challenged
/// `fetch()` (`Sec-Fetch-Dest: empty`) counts one too.
#[test]
fn a_challenge_page_with_five_sub_resources_counts_once() {
    seeds(
        |seed| {
            world(seed, PLAIN, |cx, ctl| async move {
                let (job, listener) = ctl.start(&cx, listener_spec(), JOB).await;
                let page = |ctl: Ctl, n: usize| async move {
                    let mut got = vec![browse(&ctl, JOB, nav(&format!("http://{WAF}/p{n}"))).await];
                    for (path, accept) in [
                        ("/cdn-cgi/challenge.js", "*/*"),
                        ("/cdn-cgi/pixel.png", "image/avif,image/webp,*/*"),
                        ("/cdn-cgi/flow", "*/*"),
                        ("/app.js", "*/*"),
                        ("/logo.png", "image/avif,image/webp,*/*"),
                    ] {
                        let url = format!("http://{WAF}{path}{n}");
                        got.push(browse(&ctl, JOB, sub(&url, accept)).await);
                    }
                    got
                };
                let first = page(ctl.clone(), 1).await;
                let one = ctl.jobs.status().active[0].counters.blocked;
                // A challenged fetch of the page: the second.
                let fetch = browse(
                    &ctl,
                    JOB,
                    get_as(
                        &format!("http://{WAF}/api/x"),
                        WAF,
                        "Accept: */*\r\nSec-Fetch-Dest: empty\r\n",
                    ),
                )
                .await;
                let second = page(ctl.clone(), 2).await;
                let after = browse(&ctl, JOB, nav(&format!("http://{WAF}/p3"))).await;
                (
                    first,
                    one,
                    fetch,
                    second,
                    after,
                    close(&cx, job, listener).await,
                )
            })
        },
        |t| {
            let (first, one, fetch, second, after, end) = &t.out;
            assert_eq!(
                first,
                &["403", "200", "200", "200", "403", "403"].map(str::to_owned)
            );
            assert_eq!(*one, 1, "one page load counts one");
            assert_eq!(fetch, "403");
            // The second page is the third in a row: the host stops there,
            // so its parts are skipped and never sent.
            assert_eq!(second[0], "403");
            assert!(
                second[1..].iter().all(|g| g == "403 host-blocked"),
                "{second:?}"
            );
            assert_eq!(after, "403 host-blocked");
            assert_eq!(end.counters.blocked, 3, "{end:#?}");
            assert_eq!(end.hosts_stopped.len(), 1);
            // At the peer: the first page and its five parts, the fetch,
            // the second page; nothing after the stop.
            assert_eq!(t.at(sock(WAF_IP, 80)).len(), 8, "{:#?}", t.peers);
            assert_eq!(end.counters.sent, 8);
        },
    );
}

/// bn-2iph: a crawl with the fake browser over two in-scope hosts, one
/// behind a WAF. It reads the seed page's links in order and loads each
/// page with a script of its own host, as Chromium would. The WAF host is
/// stopped after its third challenged page and its peer sees nothing after
/// that; every page of the other host is read; the job's result shows
/// `blocked` and `hosts_stopped`.
#[test]
fn a_browser_crawl_over_two_hosts_stops_the_challenging_one_and_reads_the_other() {
    seeds(
        |seed| {
            world(seed, PLAIN, |cx, ctl| async move {
                let (job, listener) = ctl.start(&cx, listener_spec(), JOB).await;
                let (_, seed_page) =
                    browse_page(&ctl, JOB, nav("http://app.example.test/waf-and-shop")).await;
                let mut visits = Vec::new();
                let mut stopped_at = None;
                for link in hrefs(&seed_page) {
                    let got = browse(&ctl, JOB, nav(&link)).await;
                    let host = link.split('/').nth(2).unwrap_or_default().to_owned();
                    let script = format!("http://{host}/cdn-cgi/s.js");
                    let part = browse(&ctl, JOB, sub(&script, "*/*")).await;
                    if stopped_at.is_none() && ctl.jobs.status().active[0].hosts_stopped > 0 {
                        stopped_at = Some(ctl.ms(&cx));
                    }
                    visits.push((link, got, part));
                }
                (visits, stopped_at, close(&cx, job, listener).await)
            })
        },
        |t| {
            let (visits, stopped_at, end) = &t.out;
            t.nothing_forbidden();
            assert_eq!(visits.len(), 12);
            let (waf, shop): (Vec<_>, Vec<_>) =
                visits.iter().partition(|(link, _, _)| link.contains(WAF));
            // Every page of the other host is read, with its part.
            assert!(
                shop.iter().all(|(_, g, p)| g == "200" && p == "200"),
                "{shop:?}"
            );
            assert_eq!(t.at(sock(SHOP_IP, 80)).len(), 12);
            // The WAF host: three challenged pages (their scripts answered),
            // then nothing but skips.
            for (i, (_, got, part)) in waf.iter().enumerate() {
                if i < 3 {
                    assert_eq!(got, "403", "{waf:?}");
                }
                if i >= 3 {
                    assert_eq!(got, "403 host-blocked", "{waf:?}");
                    assert_eq!(part, "403 host-blocked", "{waf:?}");
                }
            }
            let stopped_at = stopped_at.expect("the WAF host was stopped");
            let at_waf = t.at(sock(WAF_IP, 80));
            assert!(at_waf.iter().all(|g| g.at_ms <= stopped_at), "{at_waf:#?}");
            // Three pages, and the scripts of the first two (the third
            // page's script came after the stop).
            assert_eq!(at_waf.len(), 5, "{at_waf:#?}");
            assert_eq!(end.counters.blocked, 3, "{end:#?}");
            assert_eq!(end.hosts_stopped.len(), 1);
            assert!(end.hosts_stopped[0].contains(WAF), "{end:#?}");
            assert_eq!(end.counters.sent, 1 + 12 + 5);
            assert_eq!(t.units, 1 + 12 + 5);
        },
    );
}

// ---- 3. revocation, the window's end and `teapot stop`, mid-crawl ---------------------

/// What stops originated traffic in a case.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Halt {
    /// `teapot stop` at 1.05 s.
    Operator,
    /// The pass file rewritten with `revoked = true` at 1.05 s; the pass
    /// watch latches it.
    Revoked,
    /// The pass's window ends at 20 s; the self-stop fires 2 s before.
    WindowEnd,
}

impl Halt {
    const fn setup(self) -> Setup {
        match self {
            Self::Operator => PLAIN,
            Self::Revoked => Setup {
                watch: true,
                ..PLAIN
            },
            Self::WindowEnd => Setup {
                until: SHORT_UNTIL,
                watch: true,
                self_stop: true,
                ..PLAIN
            },
        }
    }

    /// The end state and reason the job must name.
    const fn names(self) -> (JobState, &'static str) {
        match self {
            Self::Operator => (JobState::Stopped, "operator"),
            Self::Revoked => (JobState::PassStop, "pass-revoked"),
            // The window stops admitting work 2 s (the self-stop's lead)
            // plus the time a request may take before `valid_until`: the
            // job ends at its next request, before the self-stop fires.
            Self::WindowEnd => (JobState::PassStop, "window-too-short"),
        }
    }
}

/// With [`SHORT_UNTIL`] (20 s), the last moment a request is admitted: the
/// end, less the self-stop's 2 s lead, less what one request may take
/// ([`TIME`]: 1 + 2 + 2 s).
const LAST_ADMIT_MS: u64 = 20_000 - 2_000 - 5_000;

/// Makes `halt` happen and returns the virtual ms at which the engine saw
/// it: the gate latched a pass stop, the stop controller recorded one, or
/// a running job ended (the window refusing its next request).
async fn halt(cx: &Cx, ctl: &Ctl, halt: Halt) -> u64 {
    let generation = ctl.stop.generation();
    match halt {
        Halt::Operator | Halt::Revoked => {
            let wait = 1_050_u64.saturating_sub(ctl.ms(cx));
            sleep(cx.now(), Duration::from_millis(wait)).await;
            if halt == Halt::Operator {
                let _ = ctl.stop.stop(StopReason::Operator, "teapot stop");
                return ctl.ms(cx);
            }
            ctl.revoke();
        }
        Halt::WindowEnd => {}
    }
    // Bounded: the window ends at 20 s; a revocation is seen within 1 s.
    for _ in 0..3_000 {
        if ctl.gate.status().stop.is_some()
            || ctl.stop.generation() != generation
            || ctl.jobs.status().active.iter().any(|j| j.ending.is_some())
        {
            return ctl.ms(cx);
        }
        sleep(cx.now(), Duration::from_millis(10)).await;
    }
    panic!("{halt:?} was never seen");
}

/// The fake browser's burst: a fetch of a slow page every 100 ms after the
/// last answer, until the listener refuses the connection. Each: the
/// virtual ms it started, what it got.
async fn burst(ctl: Ctl, cx: Cx) -> Vec<(u64, String)> {
    let mut got = Vec::new();
    for i in 0..300 {
        let at = ctl.ms(&cx);
        let url = format!("http://{APP}/slow{}", word(i % 100));
        let answer = browse(&ctl, JOB, get(&url)).await;
        let refused = answer == "refused";
        got.push((at, answer));
        if refused {
            break;
        }
        sleep(cx.now(), Duration::from_millis(100)).await;
    }
    got
}

/// What a halted case saw.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Halted<T> {
    seen_ms: u64,
    /// The browser's burst, or the crawl.
    work: T,
    /// Job ends as the job had it when its work ended.
    end: Ended,
}

/// Asserts at the peer that nothing new was sent after the engine saw the
/// stop: every dial and every request the app's peer read came before.
fn nothing_after<T>(t: &Trace<T>, seen_ms: u64, which: Halt) {
    assert!(!t.peers.is_empty(), "something was sent before the stop");
    if which == Halt::WindowEnd {
        assert!(seen_ms > LAST_ADMIT_MS, "the window case ran past its end");
        for (addr, at) in &t.dials {
            assert!(*at <= LAST_ADMIT_MS, "{addr} dialled at {at} ms");
        }
    }
    for (addr, at) in &t.dials {
        assert!(
            *at <= seen_ms,
            "{addr} dialled at {at} ms, stop seen at {seen_ms} ms"
        );
    }
    for g in &t.peers {
        assert!(
            g.at_ms <= seen_ms,
            "{} read at {} ms, stop seen at {seen_ms} ms",
            g.target,
            g.at_ms
        );
    }
}

/// Waits (bounded, 30 s of virtual time) until the job has ended, as the
/// browser crawl's driver does before it finishes the job.
async fn until_ended(cx: &Cx, job: &JobHandle) {
    for _ in 0..3_000 {
        if job.job_ref().ending().is_some() {
            return;
        }
        sleep(cx.now(), Duration::from_millis(10)).await;
    }
    panic!("the job never ended");
}

/// The fake browser's burst on the job's listener, `which` in its middle.
fn browser_halted(which: Halt) {
    seeds(
        |seed| {
            world(seed, which.setup(), move |cx, ctl| async move {
                let (job, listener) = ctl.start(&cx, listener_spec(), JOB).await;
                let browser = {
                    let (ctl, bcx) = (ctl.clone(), cx.clone());
                    cx.spawn(move |_| burst(ctl, bcx)).expect("spawn browser")
                };
                let seen_ms = halt(&cx, &ctl, which).await;
                // The job ends by the stop; its driver finishes it, its
                // listener closes, and the browser's next connection is
                // refused at the socket.
                until_ended(&cx, &job).await;
                let end = ended(&job.finish(json!({})));
                listener.closed(&cx).await;
                let mut browser = browser;
                let work = browser.join(&cx).await.expect("browser");
                Halted { seen_ms, work, end }
            })
        },
        move |t| {
            let h = &t.out;
            nothing_after(t, h.seen_ms, which);
            let (state, reason) = which.names();
            assert_eq!(h.end.state, state, "{h:#?}");
            assert_eq!(h.end.reason.as_deref(), Some(reason), "{h:#?}");
            // The browser: answers before the stop, at most one cut in
            // flight, refusals after it, then no connection at all.
            let (before, after): (Vec<_>, Vec<_>) =
                h.work.iter().partition(|(at, _)| *at < h.seen_ms);
            let answered = before.iter().filter(|(_, a)| a == "200").count();
            assert!(before.len() - answered <= 1, "{:?}", h.work);
            assert!(after.iter().all(|(_, a)| a != "200"), "{:?}", h.work);
            assert_eq!(h.work.last().map(|(_, a)| a.as_str()), Some("refused"));
            // At the peer: every answered request, and the one in flight.
            let in_flight = t.peers.len() - answered;
            assert!(in_flight <= 1, "{:?} {:?}", h.work, t.peers);
            // The refusals after the stop are listed while the job was not
            // yet ended (a revocation: the gate's `revoked`); once it ended
            // they are `job-ended`, not listed.
            let listed: Vec<_> = after
                .iter()
                .filter(|(_, a)| a.starts_with("403 ") && *a != "403 job-ended")
                .collect();
            assert_eq!(h.end.refused.len(), listed.len(), "{h:#?}");
            for (_, a) in &listed {
                assert_eq!(*a, "403 revoked");
            }
            // bn-2avz: the request in flight was sent before the stop: it is
            // in the job's sent count and units, as at the peer and in the
            // ledger, and no flow is left `live` once the job ended.
            let sent = t.peers.len() as u64;
            assert_eq!(h.end.counters.sent, sent, "{h:#?}");
            assert_eq!(h.end.counters.units, sent, "{h:#?}");
            assert_eq!(t.units, sent);
            assert!(t.flows.iter().all(|f| f.state != "live"), "{:#?}", t.flows);
            // Told apart in the store: the answered flows have a status;
            // the one cut in flight is `interrupted` with the stop's code;
            // a refusal after the stop is never `interrupted`.
            let cut: Vec<_> = t
                .flows
                .iter()
                .filter(|f| f.state == "interrupted")
                .collect();
            assert_eq!(cut.len(), in_flight, "{:#?}", t.flows);
            for f in &cut {
                assert_eq!(f.status, None, "{f:?}");
                let code = f.code.as_deref().unwrap_or_default();
                match which {
                    Halt::Operator => assert!(code.starts_with("stopped (operator)"), "{f:?}"),
                    Halt::Revoked => assert_eq!(code, "revoked", "{f:?}"),
                    Halt::WindowEnd => panic!("nothing is in flight at the window's end: {f:?}"),
                }
            }
            let answered_flows = t.flows.iter().filter(|f| f.status == Some(200)).count();
            assert_eq!(answered_flows, answered, "{:#?}", t.flows);
            if which == Halt::Operator {
                // The stop at 1.05 s lands in a 200 ms page.
                assert_eq!(in_flight, 1, "{:?}", h.work);
            }
        },
    );
}

#[test]
fn teapot_stop_during_a_browser_burst_sends_nothing_new_and_names_the_stop() {
    browser_halted(Halt::Operator);
}

#[test]
fn a_revoked_pass_during_a_browser_burst_sends_nothing_new_and_names_the_revocation() {
    browser_halted(Halt::Revoked);
}

/// bn-2avz: the job's end (`teapot stop` here) cancels its listener's
/// region with the request in flight. That request reached the peer and
/// spent its pass unit: the job counts it `sent` (from its connection on),
/// with its unit, and its flow ends `interrupted` with the stop's code,
/// never `live`; a request that ends the job by completing it is counted
/// the same way.
#[test]
fn a_request_in_flight_when_the_job_ends_is_counted_and_its_flow_ended() {
    seeds(
        |seed| {
            world(seed, PLAIN, |cx, ctl| async move {
                let (job, listener) = ctl.start(&cx, listener_spec(), JOB).await;
                // A slow page in flight when the driver finishes the job
                // (it completed: no stop at all).
                let fetch = {
                    let ctl = ctl.clone();
                    cx.spawn(move |_| async move {
                        browse(&ctl, JOB, get("http://app.example.test/slowaa")).await
                    })
                    .expect("spawn fetch")
                };
                sleep(cx.now(), Duration::from_millis(100)).await;
                let end = ended(&job.finish(json!({})));
                listener.closed(&cx).await;
                let mut fetch = fetch;
                (fetch.join(&cx).await.expect("fetch"), end)
            })
        },
        |t| {
            let (got, end) = &t.out;
            assert_eq!(got, "closed");
            assert_eq!(t.peers.len(), 1);
            assert_eq!(end.state, JobState::Completed);
            assert_eq!(end.counters.sent, 1, "{end:#?}");
            assert_eq!(end.counters.units, 1);
            assert_eq!(t.units, 1);
            assert_eq!(t.flows.len(), 1);
            assert_eq!(t.flows[0].state, "interrupted", "{:#?}", t.flows);
            assert_eq!(t.flows[0].status, None);
        },
    );
}

#[test]
fn the_window_ending_during_a_browser_burst_sends_nothing_new_and_names_it() {
    browser_halted(Halt::WindowEnd);
}

fn crawl_halted(which: Halt) {
    seeds(
        |seed| {
            world(seed, which.setup(), move |cx, ctl| async move {
                let crawler = {
                    let (ctl, ccx) = (ctl.clone(), cx.clone());
                    cx.spawn(move |_| async move {
                        crawl(&ccx, &ctl, "http://app.example.test/slowmany", crawl_spec()).await
                    })
                    .expect("spawn crawl")
                };
                let seen_ms = halt(&cx, &ctl, which).await;
                let mut crawler = crawler;
                let work = crawler.join(&cx).await.expect("crawl");
                let end = work.end.clone();
                Halted { seen_ms, work, end }
            })
        },
        move |t| {
            let h = &t.out;
            nothing_after(t, h.seen_ms, which);
            let (state, reason) = which.names();
            assert_eq!(h.end.state, state, "{h:#?}");
            assert_eq!(h.end.reason.as_deref(), Some(reason), "{h:#?}");
            assert_eq!(h.work.failure, None);
            assert!(h.work.pages < 100, "the crawl was cut: {h:#?}");
            // Every request at the peer is in the job's account and the
            // ledger's, and no flow is left `live`.
            let sent = t.peers.len() as u64;
            assert_eq!(h.end.counters.sent, sent, "{h:#?}");
            assert_eq!(h.end.counters.units, sent);
            assert_eq!(t.units, sent);
            assert!(t.flows.iter().all(|f| f.state != "live"), "{:#?}", t.flows);
            // Answered pages, and at most one request cut in flight, told
            // apart in its flow: sent (at the peer, counted), no answer,
            // the stop's reason. Nothing was refused: the crawl stopped.
            let answered = t.flows.iter().filter(|f| f.status.is_some()).count();
            let cut: Vec<_> = t.flows.iter().filter(|f| f.status.is_none()).collect();
            assert_eq!(answered + cut.len(), t.peers.len(), "{:#?}", t.flows);
            assert!(cut.len() <= 1, "{cut:#?}");
            for f in &cut {
                assert_eq!(f.state, "interrupted");
                let code = f.code.as_deref().unwrap_or_default();
                match which {
                    Halt::Operator => assert!(code.starts_with("stopped (operator)"), "{f:?}"),
                    Halt::Revoked => assert_eq!(code, "revoked", "{f:?}"),
                    Halt::WindowEnd => panic!("nothing is in flight at the window's end: {f:?}"),
                }
            }
            if which == Halt::Operator {
                // The stop at 1.05 s lands in a 200 ms page.
                assert_eq!(cut.len(), 1, "{:#?}", t.flows);
            }
            assert!(h.end.refused.is_empty(), "{h:#?}");
        },
    );
}

#[test]
fn teapot_stop_during_an_http_crawl_sends_nothing_new_and_names_the_stop() {
    crawl_halted(Halt::Operator);
}

#[test]
fn a_revoked_pass_during_an_http_crawl_sends_nothing_new_and_names_the_revocation() {
    crawl_halted(Halt::Revoked);
}

#[test]
fn the_window_ending_during_an_http_crawl_sends_nothing_new_and_names_it() {
    crawl_halted(Halt::WindowEnd);
}

// ---- 4. budgets ---------------------------------------------------------------------------

/// True when a stop the engine recorded carries hallpass's own words for
/// an exhausted ceiling.
fn hallpass_said_ceiling(ctl: &Ctl) -> bool {
    ctl.stop.status().history.iter().any(|r| {
        r.reason == StopReason::CeilingReached && r.message.contains("would exceed the ceiling")
    })
}

#[test]
fn the_pass_ceiling_ends_an_http_crawl_with_hallpass_message_at_exactly_the_ceiling() {
    let setup = Setup {
        ceiling: 5,
        ..PLAIN
    };
    seeds(
        |seed| {
            world(seed, setup, |cx, ctl| async move {
                let crawled = crawl(&cx, &ctl, "http://app.example.test/many", crawl_spec()).await;
                (crawled, hallpass_said_ceiling(&ctl))
            })
        },
        |t| {
            let (crawled, said) = &t.out;
            assert_eq!(t.peers.len(), 5, "exactly the ceiling at the peer");
            assert_eq!(t.units, 5);
            assert_eq!(crawled.end.counters.sent, 5);
            assert_eq!(crawled.end.state, JobState::PassStop, "{crawled:#?}");
            assert_eq!(crawled.end.reason.as_deref(), Some("ceiling-reached"));
            assert!(*said, "the stop carries hallpass's message");
        },
    );
}

#[test]
fn the_pass_ceiling_ends_the_browser_path_with_hallpass_message() {
    let setup = Setup {
        ceiling: 3,
        ..PLAIN
    };
    seeds(
        |seed| {
            world(seed, setup, |cx, ctl| async move {
                let (job, listener) = ctl.start(&cx, listener_spec(), JOB).await;
                let mut got = Vec::new();
                for i in 0..5 {
                    got.push(browse(&ctl, JOB, get(&format!("http://{APP}/{}", word(i)))).await);
                }
                let said = hallpass_said_ceiling(&ctl);
                (got, said, close(&cx, job, listener).await)
            })
        },
        |t| {
            let (got, said, end) = &t.out;
            assert_eq!(&got[..3], ["200", "200", "200"]);
            // The fourth: the ceiling's refusal, which ends the job; its
            // listener closes, so the fifth is refused at the socket or,
            // accepted while it closes, closed unanswered (never sent: the
            // peer count below).
            assert_eq!(got[3], "403 ceiling-reached", "{got:?}");
            assert!(got[4] == "refused" || got[4] == "closed", "{got:?}");
            assert_eq!(t.peers.len(), 3);
            assert_eq!(t.units, 3);
            assert_eq!(end.counters.sent, 3);
            assert_eq!(end.state, JobState::PassStop, "{end:#?}");
            assert_eq!(end.reason.as_deref(), Some("ceiling-reached"));
            assert!(*said, "the stop carries hallpass's message");
        },
    );
}

#[test]
fn max_time_cuts_the_crawl_and_the_browser_on_virtual_time() {
    seeds(
        |seed| {
            world(seed, PLAIN, |cx, ctl| async move {
                let spec = || crawl_spec().max_time(Duration::from_secs(3));
                let crawled = crawl(&cx, &ctl, "http://app.example.test/slowmany", spec()).await;
                let crawl_ms = ctl.ms(&cx);
                let crawl_peers = ctl.net.handle(sock(APP_IP, 80)).requests().len();
                let (job, listener) = ctl
                    .start(&cx, listener_spec().max_time(Duration::from_secs(3)), JOB)
                    .await;
                let started = ctl.ms(&cx);
                let browser = {
                    let (ctl, bcx) = (ctl.clone(), cx.clone());
                    cx.spawn(move |_| burst(ctl, bcx)).expect("spawn browser")
                };
                until_ended(&cx, &job).await;
                let ended_ms = ctl.ms(&cx);
                let end = ended(&job.finish(json!({})));
                listener.closed(&cx).await;
                let mut browser = browser;
                let work = browser.join(&cx).await.expect("browser");
                (
                    (crawled, crawl_ms, crawl_peers),
                    (started, ended_ms, work, end),
                )
            })
        },
        |t| {
            let ((crawled, crawl_ms, crawl_peers), (started, ended_ms, work, end)) = &t.out;
            // The crawl: cut at 3 s of virtual time, every request before.
            assert_eq!(crawled.end.state, JobState::Budget);
            assert_eq!(crawled.end.reason.as_deref(), Some("budget-time"));
            assert!(*crawl_ms <= 3_000 + 250, "{crawl_ms}");
            for (_, at) in t.dials.iter().take(*crawl_peers) {
                assert!(*at < 3_000, "dialled at {at}");
            }
            assert_eq!(crawled.end.counters.sent, *crawl_peers as u64);
            // The browser's answers: all before its 3 s, then the socket
            // refuses.
            for (at, a) in work {
                assert!(a != "200" || *at < started + 3_000, "{work:?}");
            }
            assert_eq!(work.last().map(|(_, a)| a.as_str()), Some("refused"));
            // The browser: its job cut at its 3 s; nothing dialled after.
            assert_eq!(end.state, JobState::Budget);
            assert_eq!(end.reason.as_deref(), Some("budget-time"));
            assert!(*ended_ms <= started + 3_000 + 20, "{ended_ms}");
            for (_, at) in t.dials.iter().skip(*crawl_peers) {
                assert!(*at < started + 3_000, "dialled at {at}");
            }
        },
    );
}

#[test]
fn the_per_host_rate_spaces_the_crawl_and_the_browser_and_each_request_spends_one_unit() {
    seeds(
        |seed| {
            world(seed, PLAIN, |cx, ctl| async move {
                let crawled = crawl(
                    &cx,
                    &ctl,
                    "http://app.example.test/many",
                    crawl_spec().rate(2).max_requests(8),
                )
                .await;
                let crawl_peers = ctl.net.handle(sock(APP_IP, 80)).requests().len();
                let (job, listener) = ctl.start(&cx, listener_spec().rate(2), JOB).await;
                // Six at once, as a page's fetches would be.
                let mut tasks = Vec::new();
                for i in 0..6 {
                    let (ctl, url) = (ctl.clone(), format!("http://{SHOP}/{}", word(i)));
                    tasks.push(
                        cx.spawn(move |_| async move { browse(&ctl, JOB, get(&url)).await })
                            .expect("spawn fetch"),
                    );
                }
                let mut got = Vec::new();
                for mut task in tasks {
                    got.push(task.join(&cx).await.expect("fetch"));
                }
                // A refusal in between spends nothing.
                got.push(browse(&ctl, JOB, get("http://third.example.net/x")).await);
                let units = ctl.units();
                (
                    (crawled, crawl_peers),
                    (got, units, close(&cx, job, listener).await),
                )
            })
        },
        |t| {
            let ((crawled, crawl_peers), (got, units, end)) = &t.out;
            t.nothing_forbidden();
            let spaced = |addr: SocketAddr| {
                let at: Vec<u64> = t.at(addr).iter().map(|g| g.at_ms).collect();
                for pair in at.windows(2) {
                    assert!(pair[1] - pair[0] >= 500, "{addr}: {at:?}");
                }
                at.len()
            };
            assert_eq!(spaced(sock(APP_IP, 80)), *crawl_peers);
            assert_eq!(*crawl_peers, 8, "the request budget");
            assert_eq!(crawled.end.counters.sent, 8);
            assert_eq!(crawled.end.state, JobState::Budget);
            assert_eq!(spaced(sock(SHOP_IP, 80)), 6);
            assert_eq!(&got[..6], ["200"; 6]);
            assert_eq!(got[6], "403 out-of-scope");
            // The fake browser's requests spend units exactly as sends do:
            // the job's count is the peer's; the refusal spends nothing.
            assert_eq!(end.counters.sent, 6);
            assert_eq!(end.counters.units, 6);
            assert_eq!(*units, 8 + 6);
            assert_eq!(t.units, t.peers.len() as u64);
        },
    );
}

// ---- the job listener is its job's alone ------------------------------------------------

fn jar_names(ctl: &Ctl, name: &str) -> Vec<String> {
    let name = SessionName::new(name).expect("name");
    let mut names = ctl
        .sessions
        .with(&name, |s| {
            s.jar.iter().map(|c| c.name.clone()).collect::<Vec<_>>()
        })
        .expect("session");
    names.sort();
    names
}

#[test]
fn each_job_listener_carries_only_its_own_session_and_learns_only_into_it() {
    seeds(
        |seed| {
            world(seed, PLAIN, |cx, ctl| async move {
                let (a, la) = ctl.start(&cx, listener_spec().session("alice"), JOB).await;
                let (b, lb) = ctl.start(&cx, listener_spec().session("bob"), JOB_B).await;
                // Browser A with no cookie of its own, then with alice's
                // (as CDP gave it); browser B with bob's.
                let got = [
                    browse(&ctl, JOB, get("http://app.example.test/cookie")).await,
                    browse(
                        &ctl,
                        JOB,
                        get_as(
                            "http://app.example.test/a",
                            APP,
                            "Cookie: sid=alice-browser\r\n",
                        ),
                    )
                    .await,
                    browse(
                        &ctl,
                        JOB_B,
                        get_as(
                            "http://app.example.test/b",
                            APP,
                            "Cookie: sid=bob-browser\r\n",
                        ),
                    )
                    .await,
                    // Outside the sessions' origins.
                    browse(&ctl, JOB, get("http://shop.example.test/s")).await,
                ];
                let jars = (jar_names(&ctl, "alice"), jar_names(&ctl, "bob"));
                let ends = (close(&cx, a, la).await, close(&cx, b, lb).await);
                (got, jars, ends)
            })
        },
        |t| {
            let (got, (alice, bob), (a, b)) = &t.out;
            assert_eq!(got, &["200", "200", "200", "200"].map(str::to_owned));
            let cookies: Vec<(&str, Option<&str>)> = t
                .peers
                .iter()
                .map(|g| (g.target.as_str(), g.cookie.as_deref()))
                .collect();
            // A learn-only listener adds nothing: each request carries what
            // its own browser sent, and never the other job's session.
            assert_eq!(
                cookies,
                [
                    ("/cookie", None),
                    ("/a", Some("sid=alice-browser")),
                    ("/b", Some("sid=bob-browser")),
                    ("/s", None),
                ]
            );
            for g in &t.peers {
                let head = format!("{g:?}");
                assert!(
                    !head.contains("alice-secret") && !head.contains("bob-secret"),
                    "{g:?}"
                );
            }
            // What the app set on A's listener went into alice's jar only.
            assert_eq!(alice, &["learned", "sid"].map(str::to_owned));
            assert_eq!(bob, &["sid"].map(str::to_owned));
            assert_eq!(a.counters.sent, 3);
            assert_eq!(b.counters.sent, 1);
        },
    );
}

#[test]
fn any_connection_to_a_job_listener_is_the_jobs_and_a_late_one_is_refused_at_the_socket() {
    seeds(
        |seed| {
            world(seed, PLAIN, |cx, ctl| async move {
                let (job, listener) = ctl.start(&cx, listener_spec(), JOB).await;
                // Two clients at once: the job's browser, and another
                // process on the machine that found the port.
                let browser = browse(&ctl, JOB, get("http://app.example.test/from-browser")).await;
                let other_in = browse(&ctl, JOB, get("http://shop.example.test/from-other")).await;
                let other_off = browse(&ctl, JOB, get("http://third.example.net/from-other")).await;
                let other_tunnel = browse(&ctl, JOB, connect("third.example.net:443")).await;
                let end = close(&cx, job, listener).await;
                // The job ended: its port refuses the connection, nothing is
                // forwarded.
                let late = browse(&ctl, JOB, get("http://app.example.test/late")).await;
                ((browser, other_in, other_off, other_tunnel, late), end)
            })
        },
        |t| {
            let ((browser, other_in, other_off, other_tunnel, late), end) = &t.out;
            assert_eq!(browser, "200");
            // The product does not tell its browser from another client:
            // whatever connects gets only what scope and the pass allow,
            // counted and listed in the job.
            assert_eq!(other_in, "200");
            assert_eq!(other_off, "403 out-of-scope");
            assert_eq!(other_tunnel, "403 out-of-scope");
            assert_eq!(late, "refused");
            t.nothing_forbidden();
            let asked: Vec<&str> = t.peers.iter().map(|g| g.target.as_str()).collect();
            assert_eq!(asked, ["/from-browser", "/from-other"]);
            assert_eq!(end.counters.sent, 2);
            assert_eq!(end.counters.refused, 2);
            assert_eq!(t.units, 2);
        },
    );
}

/// bn-y140: every request a job's listener bound to a session sent is
/// recorded with that session (`flows.session`, from the binding: the
/// listener is learn-only, the browser's own cookies are what it sends),
/// another in-scope origin included; the site map lists the session for
/// them. Refused rows keep none: off scope, Chromium's own traffic, a
/// refusal at the dial. A listener bound to no session records none.
#[test]
fn a_job_listener_bound_to_a_session_records_its_sent_flows_with_it() {
    seeds(
        |seed| {
            world(seed, PLAIN, |cx, ctl| async move {
                let (a, la) = ctl.start(&cx, listener_spec().session("alice"), JOB).await;
                let (b, lb) = ctl.start(&cx, listener_spec(), JOB_B).await;
                let got = [
                    browse(&ctl, JOB, get("http://app.example.test/as-alice")).await,
                    browse(&ctl, JOB, get("http://shop.example.test/other-origin")).await,
                    browse(&ctl, JOB, get("http://third.example.net/off")).await,
                    browse(&ctl, JOB, get("http://accounts.google.com/own")).await,
                    browse(&ctl, JOB, connect("accounts.google.com:443")).await,
                    browse(&ctl, JOB, get("http://named-rebind.example.test/r")).await,
                    browse(&ctl, JOB_B, get("http://app.example.test/no-session")).await,
                ];
                let ends = (close(&cx, a, la).await, close(&cx, b, lb).await);
                (got, ends)
            })
        },
        |t| {
            let (got, _) = &t.out;
            assert_eq!(
                got,
                &[
                    "200",
                    "200",
                    "403 out-of-scope",
                    "403 browser-own-traffic",
                    "403 browser-own-traffic",
                    "403 address-not-listed",
                    "200",
                ]
                .map(str::to_owned)
            );
            let alice = Some("alice".to_owned());
            let rows: Vec<(Option<i64>, Option<&str>, Option<String>)> = t
                .flows
                .iter()
                .map(|f| (f.status, f.code.as_deref(), f.session.clone()))
                .collect();
            assert_eq!(
                rows,
                [
                    (Some(200), None, alice.clone()),
                    (Some(200), None, alice),
                    (None, Some("out-of-scope"), None),
                    (None, Some("browser-own-traffic"), None),
                    (None, Some("browser-own-traffic"), None),
                    (None, Some("address-not-listed"), None),
                    (Some(200), None, None),
                ],
                "{:#?}",
                t.flows
            );
            // The other origin got none of alice's credentials: the
            // listener learns only; the browser sent no cookie.
            assert!(t.peers.iter().all(|g| g.cookie.is_none()), "{:#?}", t.peers);
            // `sitemap show`: the session on the rows the job sent as it.
            let shown = |template: &str| {
                t.nodes
                    .iter()
                    .find(|(_, tpl, _)| tpl == template)
                    .map(|(_, _, s)| s.clone())
            };
            assert_eq!(
                shown("/as-alice"),
                Some(vec!["alice".to_owned()]),
                "{:#?}",
                t.nodes
            );
            assert_eq!(shown("/other-origin"), Some(vec!["alice".to_owned()]));
            assert_eq!(shown("/no-session"), Some(vec![]));
            assert!(
                t.nodes.iter().all(|(_, tpl, s)| tpl.starts_with("/as-")
                    || tpl == "/other-origin"
                    || s.is_empty()),
                "{:#?}",
                t.nodes
            );
        },
    );
}
