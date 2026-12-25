//! The uncertain-outcome and session-retry suite of bn-3e49 (M4,
//! notes/m4-layout.md): act-then-drop through every sender, the retry
//! rules, CSRF refresh; asserted at the testbed's counters and
//! byte-counting peers, on virtual time, over 20 seeds.
//!
//! # What the feature bones test already, and what is here
//!
//! The feature bones prove each rule once, at one seed: `session_retry.rs`
//! (bn-k64x: one login and one retry, a login that does not log in, 20
//! concurrent senders, act-then-drop through a replay, a job's GET retried
//! once, a stop during the login), `csrf.rs` (bn-1143: a stale token
//! refreshed, one source fetch), and the CLI tests of `flows replay`,
//! `requests send`, `macros run`, `macros verify` and `flows replay
//! --macro` against act-then-drop (`crates/teapot/tests/cli/macros_run.rs`,
//! `macros_verify.rs`, `replay_macro.rs`, `requests.rs`). This file adds:
//!
//! - every case of the bone's criteria on virtual time over 20 seeds, each
//!   seed run twice: the two runs must give the same trace (what the peers
//!   saw, the testbed's counters, the stored flows, the units) and the same
//!   schedule ([`SeedLoop`]);
//! - the cases nobody had: a crawl `--forms all` that meets act-then-drop;
//!   a `POST` in a job with an unknown outcome; a macro step through the
//!   runner in a job; a send that hangs while it holds the session's CSRF
//!   turn (bounded by the send timeout; a stop releases the turn); an
//!   unknown outcome on a token-carrying `POST` (not sent again, its spent
//!   token never sent again);
//! - `authz compare` (bn-yur1) where only a lab run makes it
//!   deterministic: `teapot stop` during a compare, the pass window ending
//!   during one, a job whose row is late or never written (`Jobs::start`
//!   waits for it, bounded, bn-2tqj; the one guard wait of `StoreSink`), and a
//!   CSRF-protected `GET` compared as another session.
//!
//! Every assertion about what was sent is made at a peer: the testbed's
//! counters and its [`Recorder`] (the `METHOD target` of every request it
//! parsed), and the edge peer of this file, which records every request's
//! bytes on the virtual network ([`PeerHandle::requests`]). What teapot
//! says it did is read only to tell which branch it took.
//!
//! The world: the testbed's `/app/` application at `app.example.test`
//! (alice's and bob's first origin), the edge peer at `edge.example.test`
//! (their second), the sends through `SessionSend` over the replay client
//! as the engine builds it (a real pass file with a ceiling, the stop path,
//! the window, a metered allocator, a real store), jobs over
//! `MemoryRecords` (or [`HeldRows`]), the login macros run by
//! `MacroLogin`. The testbed's state is one per
//! process: every run takes the turn of `testbed_spa.rs` (which resets it).

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use asupersync::Cx;
use asupersync::io::{AsyncReadExt, AsyncWriteExt};
use asupersync::time::sleep;
use hallpass::StateDir;
use serde_json::json;
use teapot_api::commands::crawl::CrawlSettings;
use teapot_api::commands::sessions::{SessionSource, SessionUsed};
use teapot_api::registry::CommandError;
use teapot_core::crawl::{FormsMode, Options};
use teapot_core::flow::{
    Destination, Flow, FlowId, Headers, HttpVersion, Request, RequestLine, Scheme, Timing,
    WireBytes,
};
use teapot_core::html::Url;
use teapot_core::macros::Macro;
use teapot_core::scope::{Scope, ScopeEntry};
use teapot_core::session::{
    CsrfState, LoggedOutRule, MacroName, OriginPattern, Secret, SecretName, Session, SessionName,
    SessionRef,
};
use teapot_engine::allocator::{Allocator, COUNTER, SpendOn, StateDirSpender};
use teapot_engine::authz::{CompareEnv, RunOutcome, StoreSink, Target, run as compare_run};
use teapot_engine::capture::bus::{BusConfig, EventBus};
use teapot_engine::challenge::Challenges;
use teapot_engine::clock::SharedClock;
use teapot_engine::crawl::http::{CrawlEnv, CrawlPlan, Live, blank, run_in_job as crawl_in_job};
use teapot_engine::dispatch::ConnSettings;
use teapot_engine::gate::load::{self, PassLocation, PassSource};
use teapot_engine::gate::window::{RequestTime, Window};
use teapot_engine::gate::{Gate, GateSettings, RelayPolicy};
use teapot_engine::jobs::{
    END_ROW_WAIT, EndRow, JOB_ROW_LATE, JobRecords, JobRef, JobSpec, Jobs, JobsParts,
    MemoryRecords, RecordOp, RequestTarget, RowAck, START_ROW_WAIT, StartError,
};
use teapot_engine::lua::ops::check;
use teapot_engine::macros::run::{MacroEnv, SecretSource, StepOutcome, Variables, run_in_job};
use teapot_engine::obs::counters::Counters;
use teapot_engine::relay::http1::RelayParts;
use teapot_engine::replay::{
    Message, OUTCOME_UNKNOWN_TAG, Outcome, ReplayClient, ReplayParts, ReplaySettings,
    Send as Replay, SendError,
};
use teapot_engine::scan::timing::GRACE;
use teapot_engine::sessions::logged_out;
use teapot_engine::sessions::login::{self, MacroLogin};
use teapot_engine::sessions::sender::{RELOGIN_RETRY_TAG, RETRY_UNKNOWN_TAG};
use teapot_engine::sessions::{
    SendOptions, SessionRequest, SessionSend, SessionSendError, SessionSent, Sessions,
};
use teapot_engine::stop::{StopController, StopReason, WorkKind};
use teapot_lab::clock::LabClock;
use teapot_lab::driver::{Lab, Run as LabRun, name_task};
use teapot_lab::peer::{Peer, PeerConn, RequestRecord};
use teapot_lab::resolver::{ScriptedResolver, Step};
use teapot_lab::seed_loop::SeedLoop;
use teapot_lab::vnet::VirtualNet;
use teapot_store::authz::NewResult;
use teapot_store::backup::GcGate;
use teapot_store::blob::BlobConfig;
use teapot_store::budget::{CaptureHandle, CaptureSupervisor, SupervisorParts, SystemProbes};
use teapot_store::config::budget::BudgetConfig;
use teapot_store::config::challenge::ChallengeConfig;
use teapot_store::config::jobs::JobLimits;
use teapot_store::export::redact::Redactor;
use teapot_store::jobs::NewJob;
use teapot_store::open::open_read;
use teapot_store::project::{Acquired, ProjectDir};
use teapot_store::query::FlowReader;
use teapot_store::writer::WriterConfig;
use teapot_testbed::endpoints::app::state;
use teapot_testbed::server::Recorder;
use time::OffsetDateTime;

const APP: &str = "app.example.test";
const APP_IP: &str = "192.0.2.10";
/// The edge peer: alice's second origin, a byte-recording peer.
const EDGE: &str = "edge.example.test";
const EDGE_IP: &str = "192.0.2.40";
const UNTIL: &str = "2030-01-01T01:00:00Z";
const CEILING: u64 = 500;
const MAX_STEPS: u64 = 40_000_000;
/// A fixed time for the session rows (no wall clock, no epoch).
const T0: i64 = 1_790_000_000;
/// The testbed's password for alice.
const PASSWORD: &str = "alice-pass-1";
/// The rule of `/app/api/me` logged out.
const RULE: &str = "status:401";
/// The login macro.
const LOGIN: &str = "login-alice";
/// The login macro whose first step is a slow page (a stop lands in it).
const SLOW_LOGIN: &str = "login-slow";
/// bob's login macro and testbed password.
const BOB_LOGIN: &str = "login-bob";
const BOB_PASSWORD: &str = "bob-pass-1";
/// Senders at once.
const CONCURRENT: usize = 20;
/// The seeds of every case (each run twice).
const SEEDS: std::ops::Range<u64> = 0..20;
/// A token value a recorded request carries: never the current one.
const RECORDED: &str = "recorded-0000";

/// The send timeout: a head must come within `head`.
const TIME: RequestTime = RequestTime {
    connect: Duration::from_secs(5),
    head: Duration::from_secs(10),
    body_idle: Duration::from_secs(10),
};

fn sock(ip: &str, port: u16) -> SocketAddr {
    SocketAddr::new(ip.parse::<IpAddr>().expect("ip"), port)
}

fn fixed_time() -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp(T0).expect("a time")
}

fn alice_name() -> SessionName {
    SessionName::new("alice").expect("name")
}

fn alice_ref() -> Option<SessionRef> {
    Some(SessionRef::Named(alice_name()))
}

fn pass_text() -> String {
    let mut text = format!(
        r#"format = 1
id = "outcomes-lab"
name = "outcomes lab"

[approval]
owner = "Owner"
reference = "lab"
operator = "tester"
valid_from = "2029-12-31T00:00:00Z"
valid_until = "{UNTIL}"
revoked = false
"#
    );
    for (i, ip) in [APP_IP, EDGE_IP].iter().enumerate() {
        let _ = write!(
            text,
            "\n[[destination]]\nlabel = \"d{i}\"\naddress = \"{ip}\"\nprotocol = \"tcp\"\nports = 80\n"
        );
    }
    let _ = write!(text, "\n[ceilings]\n{COUNTER} = {CEILING}\n");
    text
}

fn gate(dir: &Path, clock: &SharedClock) -> Gate {
    let path = dir.join("engagement.pass.toml");
    std::fs::write(&path, pass_text()).expect("write pass");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).expect("chmod");
    let gate = load::open(
        Some(&PassLocation {
            path,
            source: PassSource::Flag,
        }),
        GateSettings {
            relay: RelayPolicy::Block,
            required: false,
        },
        clock.clone(),
    );
    let mut scope = Scope::default();
    for host in [APP, EDGE] {
        assert_eq!(scope.add(ScopeEntry::parse(host).expect("entry")), Ok(true));
    }
    gate.scope().replace(scope);
    gate
}

// ---- the login macros -----------------------------------------------------------------

fn login_steps() -> String {
    login_steps_of("alice")
}

/// The testbed's sign-in as `user`, its password the session's secret.
fn login_steps_of(user: &str) -> String {
    format!(
        r#"
[[steps]]
state_changing = false

[steps.request]
method = "GET"
url = "http://{APP}/app/login"

[[steps.extract]]
name = "login_csrf"
from = "css_selector"
expr = "input[name=csrf_token]"

[[steps]]
state_changing = true

[steps.request]
method = "POST"
url = "http://{APP}/app/login"
headers = [
    ["Content-Type", "application/x-www-form-urlencoded"],
]
body = {{ text = "username={user}&password={{{{secret:{user}.password}}}}&csrf_token={{{{login_csrf}}}}&next=/app/account" }}
"#
    )
}

fn parse_macro(name: &str, text: &str) -> Macro {
    teapot_store::macros::parse(name, Path::new("lab.toml"), text, &Redactor::standard())
        .expect("macro")
        .mac
}

fn macros() -> Vec<Macro> {
    let login = format!("format = 1\n{}", login_steps());
    let slow = format!(
        "format = 1\n\n[[steps]]\nstate_changing = false\n\n[steps.request]\nmethod = \"GET\"\nurl = \"http://{APP}/slow?chunk=1&delay_ms=2000\"\n{}",
        login_steps()
    );
    let bob = format!("format = 1\n{}", login_steps_of("bob"));
    vec![
        parse_macro(LOGIN, &login),
        parse_macro(SLOW_LOGIN, &slow),
        parse_macro(BOB_LOGIN, &bob),
    ]
}

/// alice's one secret, `password` (as given), and bob's (his testbed
/// password).
struct Password(&'static str);

impl SecretSource for Password {
    fn secret(&self, session: &SessionName, name: &SecretName) -> Result<Option<Secret>, String> {
        if name.as_str() != "password" {
            return Ok(None);
        }
        Ok(match session.as_str() {
            "alice" => Some(Secret::new(self.0)),
            "bob" => Some(Secret::new(BOB_PASSWORD)),
            _ => None,
        })
    }
}

// ---- the edge peer --------------------------------------------------------------------

/// The page of the crawl case: one `POST` form to the testbed's
/// act-then-drop endpoint (no testbed page links or posts to it).
fn start_page() -> String {
    format!(
        "<html><body><h1>Sync</h1>\
         <form method=\"post\" action=\"http://{APP}/app/api/act-drop\">\
         <input type=\"hidden\" name=\"note\" value=\"sync\">\
         <button type=\"submit\">Sync now</button></form></body></html>"
    )
}

/// The token page: a new single-use token on every render, `tok-0001`,
/// `tok-0002`, ...
fn form_page(n: u64) -> String {
    format!(
        "<html><body><form method=\"post\" action=\"/submit\">\
         <input type=\"hidden\" name=\"csrf_token\" value=\"tok-{n:04}\">\
         <button type=\"submit\">Go</button></form></body></html>"
    )
}

fn answer(status: &str, kind: &str, body: &str) -> Vec<u8> {
    format!(
        "HTTP/1.1 {status}\r\nContent-Type: {kind}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

/// The edge peer's state: tokens minted, and the latest per `sid` cookie.
#[derive(Debug, Default)]
struct Edge {
    minted: AtomicU64,
    tokens: Mutex<BTreeMap<String, String>>,
}

/// One request per connection: the head (at most 64 KiB) and a
/// `Content-Length` body (at most 64 KiB) are read and recorded, then:
/// `GET /start` and `GET /form` are pages (the form's token becomes the
/// latest of the caller's `sid`), `GET /login?u=NAME` sets `sid=NAME`,
/// `GET /protected` is `200` only with the caller's latest token in
/// `X-CSRF-Token` (else `403`), `POST /submit` is `200`, `POST /drop`
/// closes with no answer (act then drop), `POST /hang` never answers and
/// waits for the client to go.
#[allow(
    clippy::too_many_lines,
    reason = "one small origin: the read, the record and every route in one place"
)]
async fn serve_edge(cx: Cx, mut conn: PeerConn, edge: Arc<Edge>) {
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
    let field = |name: &str| {
        text.lines().find_map(|l| {
            let (n, v) = l.split_once(':')?;
            n.trim()
                .eq_ignore_ascii_case(name)
                .then(|| v.trim().to_owned())
        })
    };
    let length = field("content-length")
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(0)
        .min(64 * 1024);
    let mut body = got[head_end..].to_vec();
    while body.len() < length {
        match conn.stream.read(&mut chunk).await {
            Ok(0) | Err(_) => break,
            Ok(n) => body.extend_from_slice(&chunk[..n]),
        }
    }
    body.truncate(length);
    conn.record_request(RequestRecord {
        conn: conn.id,
        index: 0,
        at: cx.now(),
        method: method.clone(),
        target: target.clone(),
        host: field("host"),
        head,
        body,
    });
    let sid = field("cookie")
        .and_then(|c| {
            c.split(';')
                .find_map(|p| p.trim().strip_prefix("sid=").map(str::to_owned))
        })
        .unwrap_or_default();
    let reply = match (method.as_str(), target.as_str()) {
        ("GET", "/start") => answer("200 OK", "text/html", &start_page()),
        ("GET", "/form") => {
            let n = edge.minted.fetch_add(1, Ordering::SeqCst) + 1;
            edge.tokens
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .insert(sid, format!("tok-{n:04}"));
            answer("200 OK", "text/html", &form_page(n))
        }
        ("GET", t) if t.starts_with("/login?u=") => {
            let user = t.trim_start_matches("/login?u=");
            format!(
                "HTTP/1.1 200 OK\r\nSet-Cookie: sid={user}; Path=/\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
            )
            .into_bytes()
        }
        ("GET", "/protected") => {
            let current = edge
                .tokens
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .get(&sid)
                .cloned();
            if !sid.is_empty() && current.is_some() && field("x-csrf-token") == current {
                let data = format!("{sid} ").repeat(40);
                answer(
                    "200 OK",
                    "application/json",
                    &format!("{{\"owner\":\"{sid}\",\"data\":\"{data}\"}}"),
                )
            } else {
                answer("403 Forbidden", "application/json", "{\"error\":\"csrf\"}")
            }
        }
        ("POST", "/submit") => answer("200 OK", "text/plain", "ok"),
        ("POST", "/drop") => {
            let _ = conn.stream.shutdown().await;
            return;
        }
        ("POST", "/hang") => {
            // Never answers: reads until the client goes.
            while matches!(conn.stream.read(&mut chunk).await, Ok(n) if n > 0) {}
            return;
        }
        _ => answer("404 Not Found", "text/plain", "no"),
    };
    let _ = conn.stream.write_all(&reply).await;
    let _ = conn.stream.flush().await;
    let _ = conn.stream.shutdown().await;
}

// ---- the store ------------------------------------------------------------------------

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
        let acquired = crate::store_fixture::acquire_empty(&dir, "outcomes-test");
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
                clock: Arc::new(fixed_time),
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

    fn handle(&self) -> teapot_store::budget::CaptureHandle {
        self.supervisor.as_ref().expect("running").handle()
    }

    /// Stops the writer; every flow, as [`Stored`], and how many
    /// `authz_results` rows there are.
    fn finish(mut self) -> (Vec<Stored>, u64) {
        if let Some(supervisor) = self.supervisor.take() {
            supervisor.shutdown().expect("writer");
        }
        let conn = open_read(&self.dir).expect("reader");
        let authz: i64 = conn
            .query_row("SELECT count(*) FROM authz_results", (), |r| r.get(0))
            .expect("authz rows");
        let rows: Vec<(i64, Option<i64>)> = conn
            .prepare("SELECT id, job FROM flows ORDER BY id")
            .expect("prepare")
            .query_map((), |r| Ok((r.get(0)?, r.get(1)?)))
            .expect("query")
            .collect::<Result<_, _>>()
            .expect("rows");
        let reader = FlowReader::open(&self.dir).expect("flow reader");
        let flows = rows
            .into_iter()
            .map(|(id, job)| {
                let flow = reader
                    .get(FlowId(u64::try_from(id).expect("id")))
                    .expect("get")
                    .expect("flow");
                Stored::of(&flow, job.is_some())
            })
            .collect();
        (flows, u64::try_from(authz).expect("count"))
    }
}

/// Job rows that reach `project.db` late or never: the start rows (and
/// their acknowledgements) are held until [`Self::release`] (never, when
/// `never`), then written through the store writer as the engine's jobs
/// thread writes them, and acknowledged. Ends and counters are not written
/// (the tests read the job's outcome from its handle) and acknowledged at
/// once.
struct HeldRows {
    capture: CaptureHandle,
    never: bool,
    held: Mutex<Vec<(NewJob, RowAck)>>,
    /// bn-slr6 ([`Rows::LateEnd`]): start rows are acknowledged at once and
    /// end rows are held until [`Self::release_ends`].
    late_ends: bool,
    ends: Mutex<Vec<RowAck>>,
}

impl std::fmt::Debug for HeldRows {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HeldRows")
            .field("never", &self.never)
            .finish_non_exhaustive()
    }
}

impl HeldRows {
    /// Writes the held start rows now, and acknowledges them.
    fn release(&self) {
        let held: Vec<(NewJob, RowAck)> =
            std::mem::take(&mut *self.held.lock().unwrap_or_else(PoisonError::into_inner));
        for (job, ack) in held {
            self.capture
                .run_on_writer(move |conn, _, _, _| {
                    teapot_store::jobs::insert(conn, &job).expect("job row");
                    teapot_store::writer::WriterJobOutcome::no_flow_change(())
                })
                .expect("writer");
            ack.settle(Ok(()));
        }
    }

    /// Acknowledges the held end rows now (they are not written: the tests
    /// read a job's end from its handle).
    fn release_ends(&self) {
        let ends: Vec<RowAck> =
            std::mem::take(&mut *self.ends.lock().unwrap_or_else(PoisonError::into_inner));
        for ack in ends {
            ack.settle(Ok(()));
        }
    }
}

impl JobRecords for HeldRows {
    fn ready(&self) -> Result<(), String> {
        Ok(())
    }

    fn write(&self, op: RecordOp) {
        let _ = self.write_acked(op);
    }

    fn write_acked(&self, op: RecordOp) -> RowAck {
        if self.late_ends {
            return match op {
                RecordOp::Finish { .. } => {
                    let ack = RowAck::new();
                    self.ends
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .push(ack.clone());
                    ack
                }
                _ => RowAck::settled(Ok(())),
            };
        }
        let RecordOp::Start(job) = op else {
            return RowAck::settled(Ok(()));
        };
        let ack = RowAck::new();
        if !self.never {
            self.held
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push((*job, ack.clone()));
        }
        ack
    }

    fn flush(&self, _within: Duration) -> bool {
        true
    }

    fn failures(&self) -> u64 {
        0
    }
}

/// A stored flow, as far as this suite reads it. Job ids are left out:
/// they come from the process-wide counter, so two runs of one seed differ.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Stored {
    id: u64,
    parent: Option<u64>,
    method: String,
    target: String,
    host: String,
    status: Option<u16>,
    tags: Vec<String>,
    in_job: bool,
    /// bn-tte3: still `live` (no terminal record).
    live: bool,
}

impl Stored {
    fn of(flow: &Flow, in_job: bool) -> Self {
        let line = flow.request.line.as_ref();
        let text = |b: &[u8]| String::from_utf8_lossy(b).into_owned();
        Self {
            id: flow.id.0,
            parent: flow.parent.map(|p| p.0),
            method: line.map_or_default(|l| text(&l.method.0)),
            target: line.map_or_default(|l| text(&l.target.0)),
            host: flow.destination.as_ref().map_or_default(|d| d.host.clone()),
            status: flow
                .response
                .as_ref()
                .and_then(teapot_core::flow::Response::status),
            tags: flow.annotations.tags.iter().cloned().collect(),
            in_job,
            live: flow.state == teapot_core::flow::FlowState::Live,
        }
    }

    fn tagged(&self, tag: &str) -> bool {
        self.tags.iter().any(|t| t == tag)
    }

    fn is(&self, method: &str, target: &str) -> bool {
        self.method == method && self.target == target
    }
}

// ---- the world ------------------------------------------------------------------------

type Sender = SessionSend<ScriptedResolver, VirtualNet>;

#[derive(Clone)]
struct Ctl {
    sender: Sender,
    jobs: Jobs,
    stop: StopController,
    scope: teapot_engine::gate::scope::ScopeSnapshot,
    clock: SharedClock,
    /// The store writer (`StoreSink`).
    capture: CaptureHandle,
    /// The job rows, when the run holds them back ([`Rows`]).
    held: Option<Arc<HeldRows>>,
}

/// Where a run's job rows go.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Rows {
    /// Into memory (`MemoryRecords`): `project.db` has none.
    Memory,
    /// Into `project.db` once the scenario calls `HeldRows::release`.
    Held,
    /// Never into `project.db`.
    Never,
    /// Start rows at once; end rows acknowledged only when the scenario
    /// calls `HeldRows::release_ends` (bn-slr6).
    LateEnd,
}

/// alice's login set-up for a run, and where job rows go.
#[derive(Clone, Copy)]
struct Alice {
    login: &'static str,
    password: &'static str,
    rows: Rows,
}

const ALICE: Alice = Alice {
    login: LOGIN,
    password: PASSWORD,
    rows: Rows::Memory,
};

/// What one run saw, compared between the two runs of a seed.
#[derive(Debug, PartialEq, Eq)]
struct Trace<T> {
    /// The scenario's own summary (what teapot said, in words and numbers).
    out: T,
    /// `METHOD target` of every request the testbed parsed, by connection.
    testbed: Vec<String>,
    /// Every request the edge peer received, bytes as they arrived.
    edge: Vec<Got>,
    /// The testbed's counters that moved (all start at zero: the turn
    /// resets them).
    counters: BTreeMap<String, u64>,
    /// Every flow in the store.
    flows: Vec<Stored>,
    /// Units spent (the ceiling less what the allocator can still send).
    units: u64,
    /// `authz_results` rows in `project.db`.
    authz_rows: u64,
}

/// One request at the edge peer.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Got {
    method: String,
    target: String,
    head: String,
    body: String,
    /// Virtual time the request was read, from the run's start, in ms.
    at_ms: u64,
}

impl<T> Trace<T> {
    fn counter(&self, name: &str) -> u64 {
        self.counters.get(name).copied().unwrap_or(0)
    }

    fn at_testbed(&self, request: &str) -> usize {
        self.testbed.iter().filter(|t| *t == request).count()
    }

    fn at_edge(&self, method: &str, target: &str) -> Vec<&Got> {
        self.edge
            .iter()
            .filter(|g| g.method == method && g.target == target)
            .collect()
    }

    fn flows_of(&self, method: &str, target: &str) -> Vec<&Stored> {
        self.flows.iter().filter(|f| f.is(method, target)).collect()
    }
}

fn alice(set: Alice) -> Session {
    let mut s = Session::new(alice_name(), fixed_time());
    s.set_origins(vec![
        OriginPattern::parse(&format!("http://{APP}")).expect("origin"),
        OriginPattern::parse(&format!("http://{EDGE}")).expect("origin"),
    ])
    .expect("origins");
    s.logged_out = Some(LoggedOutRule::new(RULE).expect("rule"));
    s.login = Some(MacroName::new(set.login).expect("macro name"));
    s
}

/// bob: the same origins and rule, his own login macro.
fn bob() -> Session {
    let mut s = Session::new(SessionName::new("bob").expect("name"), fixed_time());
    s.set_origins(vec![
        OriginPattern::parse(&format!("http://{APP}")).expect("origin"),
        OriginPattern::parse(&format!("http://{EDGE}")).expect("origin"),
    ])
    .expect("origins");
    s.logged_out = Some(LoggedOutRule::new(RULE).expect("rule"));
    s.login = Some(MacroName::new(BOB_LOGIN).expect("macro name"));
    s
}

/// Runs `scenario` once at `seed`, alice set up as `set`, and returns what
/// the peers, the counters and the store saw with the lab's report.
#[allow(
    clippy::too_many_lines,
    reason = "the whole engine send path, built once for every case"
)]
fn world<T, F, Fut>(seed: u64, set: Alice, scenario: F) -> LabRun<Trace<T>>
where
    T: std::marker::Send + 'static,
    F: FnOnce(Cx, Ctl) -> Fut + std::marker::Send + 'static,
    Fut: Future<Output = T> + std::marker::Send + 'static,
{
    let _turn = crate::testbed_spa::turn();
    let net = VirtualNet::new();
    let state = Arc::new(Edge::default());
    let edge = net.peer(
        sock(EDGE_IP, 80),
        Peer::handler(move |cx, conn| serve_edge(cx, conn, Arc::clone(&state))),
    );
    let ip = |s: &str| [s.parse::<IpAddr>().expect("ip")];
    let resolver = ScriptedResolver::new()
        .script(APP, [Step::answer(ip(APP_IP))])
        .script(EDGE, [Step::answer(ip(EDGE_IP))]);
    let store = Store::start();
    let capture = store.handle();
    let dir = tempfile::tempdir().expect("tempdir");
    let clock = LabClock::default().shared();
    let gate = gate(dir.path(), &clock);
    let state_dir = StateDir::new(dir.path().join("state").join("hallpass"));
    let sessions = Sessions::new(clock.clone());
    sessions.load([alice(set), bob()]);
    let held = (set.rows != Rows::Memory).then(|| {
        Arc::new(HeldRows {
            capture: capture.clone(),
            never: set.rows == Rows::Never,
            held: Mutex::new(Vec::new()),
            late_ends: set.rows == Rows::LateEnd,
            ends: Mutex::new(Vec::new()),
        })
    });
    let records: Arc<dyn JobRecords> = match &held {
        Some(h) => Arc::clone(h) as Arc<dyn JobRecords>,
        None => MemoryRecords::new(),
    };
    let recorder = Recorder::new();
    let testbed_log = recorder.clone();
    let lab =
        Lab::new("m4-outcomes")
            .workers(2)
            .max_steps(MAX_STEPS)
            .run(seed, move |cx| async move {
                let started = cx.now().as_nanos();
                let peers = net.start(&cx).expect("peers");
                let listener = net.listen(sock(APP_IP, 80));
                let mut testbed = cx
                    .spawn(move |scx| async move {
                        name_task(&scx, "testbed");
                        teapot_testbed::server::serve(scx, listener, None, recorder).await;
                    })
                    .expect("spawn testbed");
                let stop = StopController::new(gate.clone(), clock.clone());
                let window = Window::new(gate.clone(), stop.clone(), clock.clone(), TIME);
                let allocator = Allocator::with(
                    &gate,
                    &stop,
                    &clock,
                    Arc::new(StateDirSpender(state_dir)),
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
                    records,
                    challenge_host_limit: 3,
                    challenge_solve: true,
                });
                let connector = RelayParts::new(Arc::new(gate.clone()), Vec::new()).connector(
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
                })
                .with_challenges(Challenges::bundled(ChallengeConfig::default()));
                let sender = SessionSend::new(client, sessions);
                sender.attach_login(Arc::new(MacroLogin::new(
                    macros(),
                    Password(set.password),
                    jobs.clone(),
                    clock.clone(),
                )));
                let ctl = Ctl {
                    sender: sender.clone(),
                    jobs,
                    stop,
                    scope: gate.scope().clone(),
                    clock,
                    capture,
                    held,
                };
                let out = scenario(cx.clone(), ctl).await;
                drop(sender);
                testbed.abort();
                let _ = testbed.join(&cx).await;
                peers.stop(&cx).await;
                let edge: Vec<Got> = edge
                    .requests()
                    .into_iter()
                    .map(|r| Got {
                        method: r.method,
                        target: r.target,
                        head: String::from_utf8_lossy(&r.head).into_owned(),
                        body: String::from_utf8_lossy(&r.body).into_owned(),
                        at_ms: (r.at.as_nanos() - started) / 1_000_000,
                    })
                    .collect();
                (out, edge, CEILING - units.left().expect("metered"))
            });
    let LabRun { output, report } = lab;
    let (out, edge, units) = output;
    let testbed = testbed_log
        .connections()
        .into_iter()
        .flat_map(|c| c.targets)
        .collect();
    let counters = state::KNOWN_COUNTERS
        .iter()
        .map(|name| ((*name).to_owned(), state::counter(name)))
        .filter(|(_, n)| *n > 0)
        .collect();
    let (flows, authz_rows) = store.finish();
    drop(dir);
    LabRun {
        output: Trace {
            out,
            testbed,
            edge,
            counters,
            flows,
            units,
            authz_rows,
        },
        report,
    }
}

/// The 20-seed check: each seed twice, the same trace and schedule, and
/// more than one schedule across the seeds.
fn seeds<T: Eq + std::fmt::Debug>(case: impl FnMut(u64) -> LabRun<Trace<T>>) {
    let summary = SeedLoop::new(SEEDS).check(case);
    assert_eq!(summary.seeds, 20);
}

// ---- requests -------------------------------------------------------------------------

fn request(method: &str, target: &str, host: &str, extra: &[(&str, &str)]) -> Request {
    let mut headers = Headers::default();
    headers.push("Host", host);
    headers.push("Accept", "*/*");
    for (n, v) in extra {
        headers.push(*n, *v);
    }
    Request {
        line: Some(RequestLine {
            method: WireBytes::from(method),
            target: WireBytes::from(target),
            version: HttpVersion::Http11,
        }),
        headers,
        body: None,
        trailers: None,
        raw_head: WireBytes(Vec::new()),
        anomalies: Vec::new(),
        timing: Timing::starting(fixed_time()),
    }
}

/// A send to `host`; a body is sent as a form.
fn send(
    host: &str,
    method: &str,
    target: &str,
    body: Option<&str>,
    extra: &[(&str, &str)],
) -> Replay {
    let mut extra = extra.to_vec();
    if body.is_some() {
        extra.push(("Content-Type", "application/x-www-form-urlencoded"));
    }
    let mut send = Replay::replay(
        Message::Request {
            request: Box::new(request(method, target, host, &extra)),
            body: body.map(|b| b.as_bytes().to_vec()),
        },
        Destination {
            scheme: Scheme::Http,
            host: host.to_owned(),
            port: 80,
        },
        None,
    );
    send.keep_answer = true;
    send
}

/// A send as alice outside a job, as `flows replay` and `requests send`
/// make it.
async fn as_alice(
    cx: &Cx,
    sender: &Sender,
    replay: Replay,
) -> Result<SessionSent, SessionSendError> {
    Box::pin(sender.send(cx, SessionRequest::new(replay, alice_ref()))).await
}

/// One request of `job` as a crawl sends it: admitted, sent in the job with
/// `options`, settled.
async fn in_job(
    cx: &Cx,
    ctl: &Ctl,
    job: &JobRef,
    mut replay: Replay,
    options: SendOptions,
) -> Result<SessionSent, SessionSendError> {
    let admission = job
        .admit(cx, "lab job", &RequestTarget::new("http", APP, 80))
        .await
        .expect("admitted");
    replay.kind = WorkKind::Job;
    replay.job = Some(job.id());
    "lab job".clone_into(&mut replay.label);
    let out = Box::pin(ctl.sender.send(
        cx,
        SessionRequest::new(replay, None).with_options(options.in_job(job.clone())),
    ))
    .await;
    admission.sent();
    out
}

fn status(sent: &SessionSent) -> Option<u16> {
    sent.replayed.hops.last().and_then(|h| h.status)
}

/// How the send's last hop ended: `complete`, `unknown` or `stopped`.
fn ended(sent: &SessionSent) -> &'static str {
    match sent.replayed.hops.last().map(|h| &h.outcome) {
        Some(Outcome::Complete) => "complete",
        Some(Outcome::Unknown { .. }) => "unknown",
        Some(Outcome::Stopped { .. }) => "stopped",
        None => "not-sent",
    }
}

fn reason_of(error: &SessionSendError) -> String {
    CommandError::from(error).reason().to_owned()
}

/// A send's result in words: the outcome, or the refusal's reason.
fn word(result: &Result<SessionSent, SessionSendError>) -> String {
    match result {
        Ok(sent) => ended(sent).to_owned(),
        Err(error) => format!("refused:{}", reason_of(error)),
    }
}

fn paused(sender: &Sender) -> bool {
    sender
        .sessions()
        .with(&alice_name(), Session::is_paused)
        .expect("alice")
}

fn ms_since(cx: &Cx, since: u64) -> u64 {
    (cx.now().as_nanos() - since) / 1_000_000
}

// ---- 1. act then drop, through every sender ---------------------------------------------

/// `flows replay` and `requests send` send through `SessionSend::send` with
/// no job and no option: a `GET` and a `POST` to act-then-drop each act once.
#[test]
fn act_then_drop_as_a_replay_acts_once_per_call_and_is_recorded_unknown() {
    seeds(|seed| {
        let run = world(seed, ALICE, |cx, ctl| async move {
            let mut out = Vec::new();
            for method in ["GET", "POST", "GET", "POST"] {
                let body = (method == "POST").then_some("item=teapot");
                let sent = as_alice(
                    &cx,
                    &ctl.sender,
                    send(APP, method, "/app/api/act-drop", body, &[]),
                )
                .await;
                let retried = sent
                    .as_ref()
                    .map_or(true, |s| s.unknown_retry.is_some() || s.relogin.is_some());
                out.push((word(&sent), retried));
            }
            out
        });
        let t = &run.output;
        assert_eq!(t.out, vec![("unknown".to_owned(), false); 4]);
        // At the peer: one action per call, nothing sent again.
        assert_eq!(t.counter("act_drop_get"), 2);
        assert_eq!(t.counter("act_drop"), 2);
        assert_eq!(t.at_testbed("GET /app/api/act-drop"), 2);
        assert_eq!(t.at_testbed("POST /app/api/act-drop"), 2);
        assert_eq!(t.testbed.len(), 4, "{:?}", t.testbed);
        assert_eq!(t.flows.len(), 4);
        assert!(t.flows.iter().all(|f| f.tagged(OUTCOME_UNKNOWN_TAG)));
        assert!(t.flows.iter().all(|f| !f.tagged(RETRY_UNKNOWN_TAG)));
        assert_eq!(t.units, 4);
        run
    });
}

/// A job may send an unknown-outcome `GET` once more (the one documented
/// option); a `POST` in the same job is never sent twice.
#[test]
fn in_a_job_an_unknown_get_is_sent_twice_at_most_and_a_post_once() {
    seeds(|seed| {
        let run = world(seed, ALICE, |cx, ctl| async move {
            let handle = ctl
                .jobs
                .start(&cx, JobSpec::new("lab-crawl", json!({})))
                .await
                .expect("job");
            let job = handle.job_ref();
            let get = in_job(
                &cx,
                &ctl,
                &job,
                send(APP, "GET", "/app/api/act-drop", None, &[]),
                SendOptions::default().retry_unknown_once(),
            )
            .await
            .expect("sent");
            let post = in_job(
                &cx,
                &ctl,
                &job,
                send(APP, "POST", "/app/api/act-drop", Some("item=teapot"), &[]),
                SendOptions::default(),
            )
            .await
            .expect("sent");
            let _ = handle.finish(json!({}));
            (
                get.unknown_retry.map(|r| r.outcome),
                ended(&post),
                post.unknown_retry.is_none(),
            )
        });
        let t = &run.output;
        assert_eq!(
            t.out,
            (Some("unknown".to_owned()), "unknown", true),
            "the GET's retry is unknown too; the POST is not retried"
        );
        assert_eq!(t.counter("act_drop_get"), 2, "the GET and its one retry");
        assert_eq!(t.counter("act_drop"), 1, "the POST once");
        assert_eq!(t.at_testbed("POST /app/api/act-drop"), 1);
        let gets = t.flows_of("GET", "/app/api/act-drop");
        assert_eq!(gets.len(), 2);
        assert_eq!(gets[1].parent, Some(gets[0].id), "linked to the first");
        assert!(gets[1].tagged(RETRY_UNKNOWN_TAG));
        let posts = t.flows_of("POST", "/app/api/act-drop");
        assert_eq!(posts.len(), 1);
        assert!(posts[0].tagged(OUTCOME_UNKNOWN_TAG) && !posts[0].tagged(RETRY_UNKNOWN_TAG));
        assert!(t.flows.iter().all(|f| f.in_job));
        assert_eq!(t.units, 3);
        run
    });
}

/// A macro whose second step is act-then-drop, run by the macro runner in
/// a job as `macros run` does: the step acts once, the run stops there,
/// the third step is never sent.
#[test]
fn act_then_drop_as_a_macro_step_acts_once_and_stops_the_run() {
    let text = format!(
        "format = 1\n\n\
         [[steps]]\nstate_changing = false\n\n[steps.request]\nmethod = \"GET\"\nurl = \"http://{APP}/app/api/catalog\"\n\n\
         [[steps]]\nstate_changing = true\n\n[steps.request]\nmethod = \"POST\"\nurl = \"http://{APP}/app/api/act-drop\"\n\
         headers = [[\"Content-Type\", \"application/json\"]]\nbody = {{ text = \"{{}}\" }}\n\n\
         [[steps]]\nstate_changing = false\n\n[steps.request]\nmethod = \"GET\"\nurl = \"http://{APP}/app/api/catalog\"\n"
    );
    let mac = parse_macro("act-drop", &text);
    seeds(|seed| {
        let mac = mac.clone();
        let run = world(seed, ALICE, move |cx, ctl| async move {
            let handle = ctl
                .jobs
                .start(
                    &cx,
                    JobSpec::new("macro-run", json!({"macro": "act-drop"})).session("alice"),
                )
                .await
                .expect("job");
            let secrets = Password(PASSWORD);
            let env = MacroEnv {
                sender: &ctl.sender,
                clock: &ctl.clock,
                secrets: &secrets,
                lua: None,
            };
            let outcome = Box::pin(run_in_job(
                &cx,
                &env,
                &handle.job_ref(),
                &mac,
                alice_ref().as_ref(),
                Variables::new(),
                None,
            ))
            .await;
            let _ = handle.finish(json!({}));
            (
                outcome
                    .steps
                    .iter()
                    .map(|s| s.outcome.as_str().to_owned())
                    .collect::<Vec<_>>(),
                outcome.sent,
                outcome
                    .failure
                    .map(|f| (f.step, f.error.reason().to_owned())),
            )
        });
        let t = &run.output;
        let (steps, sent, failure) = &t.out;
        assert_eq!(steps[1], StepOutcome::Unknown.as_str(), "{steps:?}");
        assert_eq!(steps[2], StepOutcome::NotRun.as_str(), "{steps:?}");
        assert_eq!(*sent, 2);
        assert_eq!(failure.as_ref().map(|f| f.0), Some(Some(2)), "{failure:?}");
        // At the peer: the catalogue once (step 3 never ran), one action.
        assert_eq!(t.counter("catalog_reads"), 1);
        assert_eq!(t.counter("act_drop"), 1);
        assert_eq!(t.at_testbed("POST /app/api/act-drop"), 1);
        let drops = t.flows_of("POST", "/app/api/act-drop");
        assert_eq!(drops.len(), 1);
        assert!(drops[0].tagged(OUTCOME_UNKNOWN_TAG));
        assert!(!t.flows.iter().any(|f| f.tagged(RETRY_UNKNOWN_TAG)));
        run
    });
}

/// `crawl --forms all` from a page whose one `POST` form goes to
/// act-then-drop: the crawl submits it once (state-changing), the flow is
/// unknown, and it is never sent twice.
#[test]
fn a_crawl_with_forms_all_submits_act_then_drop_once() {
    seeds(|seed| {
        let run = world(seed, ALICE, |cx, ctl| async move {
            let start = format!("http://{EDGE}/start");
            let job = ctl
                .jobs
                .start(
                    &cx,
                    JobSpec::new("crawl", json!({ "seeds": [start] }))
                        .max_requests(50)
                        .max_time(Duration::from_secs(600)),
                )
                .await
                .expect("job");
            let id = job.id().0;
            let settings = CrawlSettings {
                mode: "http".to_owned(),
                max_requests: 50,
                max_time_secs: 600,
                depth: 3,
                max_pages: 100,
                rate: None,
                forms: "all".to_owned(),
                robots: "list".to_owned(),
                include_destructive: false,
            };
            let used = SessionUsed {
                name: None,
                source: SessionSource::Flag,
            };
            let live = Live::register(
                id,
                blank(
                    used,
                    vec![start.clone()],
                    settings,
                    teapot_api::registry::CommandLine::fixed("teapot sitemap show"),
                ),
            );
            let env = CrawlEnv {
                sender: &ctl.sender,
                scope: &ctl.scope,
            };
            let plan = CrawlPlan {
                seeds: vec![(Url::parse(&start).expect("seed"), None)],
                options: Options {
                    forms: FormsMode::All,
                    ..Options::default()
                },
                session: None,
                api: None,
            };
            let (report, failure) =
                Box::pin(crawl_in_job(&cx, &env, &job.job_ref(), plan, &live)).await;
            let stored = serde_json::to_value(&report).expect("json");
            let _ = match &failure {
                Some(f) => job.fail(&f.reason, &f.message, stored),
                None => job.finish(stored),
            };
            Live::unregister(id);
            failure.map(|f| f.reason)
        });
        let t = &run.output;
        assert_eq!(t.out, None, "the crawl ends normally");
        // At the peer: the form was posted once, the action counted once.
        assert_eq!(t.counter("act_drop"), 1, "{:?}", t.counters);
        assert_eq!(t.at_testbed("POST /app/api/act-drop"), 1, "{:?}", t.testbed);
        assert_eq!(t.at_edge("GET", "/start").len(), 1);
        let drops = t.flows_of("POST", "/app/api/act-drop");
        assert_eq!(drops.len(), 1, "{:?}", t.flows);
        assert!(drops[0].tagged(OUTCOME_UNKNOWN_TAG), "{:?}", drops[0].tags);
        assert!(drops[0].in_job);
        assert!(!t.flows.iter().any(|f| f.tagged(RETRY_UNKNOWN_TAG)));
        run
    });
}

// ---- 2. logged out ----------------------------------------------------------------------

/// An expired session: one login, one retry, then `200`.
#[test]
fn an_expired_session_gets_one_login_and_one_retry() {
    seeds(|seed| {
        let run = world(seed, ALICE, |cx, ctl| async move {
            // Logged in once (no cookie yet), then expired at the peer.
            let first = as_alice(&cx, &ctl.sender, send(APP, "GET", "/app/api/me", None, &[]))
                .await
                .expect("sent");
            let expired = as_alice(
                &cx,
                &ctl.sender,
                send(APP, "POST", "/app/_expire", None, &[]),
            )
            .await
            .expect("expired");
            let second = as_alice(&cx, &ctl.sender, send(APP, "GET", "/app/api/me", None, &[]))
                .await
                .expect("sent");
            let relogin = |s: &SessionSent| {
                s.relogin
                    .as_ref()
                    .map(|r| (r.action.clone(), r.retried, r.paused))
            };
            (
                status(&first),
                status(&expired),
                status(&second),
                relogin(&second),
                paused(&ctl.sender),
            )
        });
        let t = &run.output;
        let (first, expired, second, relogin, is_paused) = &t.out;
        assert_eq!(
            (*first, *expired, *second),
            (Some(200), Some(200), Some(200))
        );
        assert_eq!(
            relogin.clone(),
            Some((login::RELOGGED_IN.to_owned(), true, false))
        );
        assert!(!is_paused);
        // At the peer: two logins in all (one per expiry), the expiry, four
        // `me` (two logged out, two retries), four login steps.
        assert_eq!(t.counter("login_ok"), 2);
        assert_eq!(t.counter("session_expired"), 1);
        assert_eq!(t.at_testbed("GET /app/api/me"), 4);
        assert_eq!(t.at_testbed("POST /app/login"), 2);
        assert_eq!(
            t.flows
                .iter()
                .filter(|f| f.tagged(RELOGIN_RETRY_TAG))
                .count(),
            2
        );
        assert_eq!(t.units, 9);
        run
    });
}

/// bn-bpe4: the sender reports when it wrote the request whole
/// (`Send::written`; bn-2xo4j: when that write began and finished), the
/// bounds a blind check's send window needs: a send answered logged out,
/// then retried after a login, reports its first write (before the retry
/// began), which the retry never moves; a send written whole and then
/// dropped by the peer reports its write, begun after the start its flow
/// records and finished when its flow says the request was written.
#[test]
fn a_send_reports_when_it_wrote_its_request_whole_whatever_ran_first() {
    seeds(|seed| {
        let run = world(seed, ALICE, |cx, ctl| async move {
            let written = |mut replay: Replay| {
                let clock = teapot_engine::replay::WriteClock::default();
                replay.written = Some(clock.clone());
                (replay, clock)
            };
            let sent_at = |s: &SessionSent| {
                s.replayed
                    .hops
                    .first()
                    .and_then(|h| h.answer.as_ref())
                    .and_then(|a| a.request_sent.timing.body_done)
            };
            let started = |s: &SessionSent| {
                s.replayed
                    .hops
                    .first()
                    .and_then(|h| h.answer.as_ref())
                    .map(|a| a.request_sent.timing.start)
            };
            // Logged in first (no cookie yet): the write is this request's.
            let asked = ctl.clock.now_utc();
            let (replay, first_clock) = written(send(APP, "GET", "/app/api/me", None, &[]));
            let first = as_alice(&cx, &ctl.sender, replay).await.expect("sent");
            let first_at = first_clock.whole().map(|w| w.finished);
            let first_ok = first.relogin.as_ref().is_some_and(|r| r.retried)
                && first_at.is_some()
                && first_at >= Some(asked)
                && first_at <= started(&first);
            as_alice(
                &cx,
                &ctl.sender,
                send(APP, "POST", "/app/_expire", None, &[]),
            )
            .await
            .expect("expired");
            // Logged out, a login, one retry: the first write stands.
            let (replay, retry_clock) = written(send(APP, "GET", "/app/api/me", None, &[]));
            let retried = as_alice(&cx, &ctl.sender, replay).await.expect("sent");
            let retry_at = retry_clock.whole().map(|w| w.finished);
            let retry_ok = retried.relogin.as_ref().is_some_and(|r| r.retried)
                && retry_at.is_some()
                && retry_at <= started(&retried);
            // Written whole, then the peer dropped the connection.
            let (replay, dropped_clock) = written(send(APP, "GET", "/app/api/act-drop", None, &[]));
            let dropped = as_alice(&cx, &ctl.sender, replay).await;
            // bn-2xo4j: it began after the request's start and finished
            // when its flow says the request was written.
            let dropped_at = dropped_clock.whole();
            let dropped_ok = word(&dropped) == "unknown"
                && dropped_at.is_some_and(|w| w.began <= w.finished)
                && dropped_at.map(|w| w.began) >= dropped.as_ref().ok().and_then(started)
                && dropped_at.map(|w| w.finished) == dropped.as_ref().ok().and_then(sent_at);
            (first_ok, retry_ok, dropped_ok)
        });
        assert_eq!(run.output.out, (true, true, true));
        run
    });
}

/// A login that does not log in: one retry, then the session is paused
/// with the evidence, and the next send is refused before anything is sent.
#[test]
fn logged_out_again_after_the_login_pauses_the_session_with_the_evidence() {
    let wrong = Alice {
        login: LOGIN,
        password: "not-the-password",
        ..ALICE
    };
    seeds(|seed| {
        let run = world(seed, wrong, |cx, ctl| async move {
            let first = as_alice(&cx, &ctl.sender, send(APP, "GET", "/app/api/me", None, &[]))
                .await
                .expect("sent");
            let next = as_alice(&cx, &ctl.sender, send(APP, "GET", "/app/api/me", None, &[])).await;
            let evidence = ctl
                .sender
                .sessions()
                .with(&alice_name(), |s| format!("{:?}", s.state))
                .expect("alice");
            let used = first.relogin.as_ref().expect("relogin");
            (
                (used.action.clone(), used.retried, used.paused),
                used.logged_out_flow,
                used.retry_flow,
                evidence,
                word(&next),
                paused(&ctl.sender),
            )
        });
        let t = &run.output;
        let (used, logged_out_flow, retry_flow, evidence, next, is_paused) = &t.out;
        assert_eq!(used.clone(), (login::PAUSED.to_owned(), true, true));
        assert!(is_paused);
        assert_eq!(next, "refused:session-paused");
        assert!(evidence.contains("logged out again"), "{evidence}");
        // The evidence names both logged-out flows, and both are stored.
        let me = t.flows_of("GET", "/app/api/me");
        assert_eq!(me.len(), 2);
        assert_eq!(*logged_out_flow, Some(me[0].id));
        assert_eq!(*retry_flow, Some(me[1].id));
        for flow in [me[0].id, me[1].id] {
            assert!(evidence.contains(&flow.to_string()), "{flow} in {evidence}");
        }
        // At the peer: one failed login, two `me`, nothing for the refusal.
        assert_eq!(t.counter("login_failed"), 1);
        assert_eq!(t.counter("login_ok"), 0);
        assert_eq!(t.at_testbed("GET /app/api/me"), 2);
        assert_eq!(t.units, 4);
        run
    });
}

/// 20 senders logged out at once: one login at the peer.
#[test]
fn twenty_concurrent_logged_out_senders_cause_one_login() {
    seeds(|seed| {
        let run = world(seed, ALICE, |cx, ctl| async move {
            let mut tasks = Vec::new();
            for i in 0..CONCURRENT {
                let sender = ctl.sender.clone();
                tasks.push(
                    cx.spawn(move |tcx| async move {
                        name_task(&tcx, format!("sender-{i}"));
                        as_alice(&tcx, &sender, send(APP, "GET", "/app/api/me", None, &[]))
                            .await
                            .map(|s| (status(&s), s.relogin.map(|r| r.action)))
                            .map_err(|e| reason_of(&e))
                    })
                    .expect("spawn"),
                );
            }
            let mut out = Vec::new();
            for mut task in tasks {
                out.push(task.join(&cx).await.expect("joined"));
            }
            (out, paused(&ctl.sender))
        });
        let t = &run.output;
        let (out, is_paused) = &t.out;
        assert!(!is_paused);
        assert_eq!(out.len(), CONCURRENT);
        let ran = out
            .iter()
            .filter(|r| {
                let (status, action) = (*r).clone().expect("sent");
                assert_eq!(status, Some(200));
                action.as_deref() == Some(login::RELOGGED_IN)
            })
            .count();
        assert_eq!(ran, 1, "one sender ran the login");
        // At the peer: one login for all of them.
        assert_eq!(t.counter("login_ok"), 1);
        assert_eq!(t.at_testbed("POST /app/login"), 1);
        assert_eq!(t.at_testbed("GET /app/login"), 1);
        run
    });
}

/// `teapot stop` while the login runs: the login is cut before it posts,
/// nothing is sent again, and the session is not paused.
#[test]
fn a_stop_during_the_login_sends_nothing_again() {
    let slow = Alice {
        login: SLOW_LOGIN,
        ..ALICE
    };
    seeds(|seed| {
        let run = world(seed, slow, |cx, ctl| async move {
            let sender = ctl.sender.clone();
            let mut task = cx
                .spawn(move |tcx| async move {
                    name_task(&tcx, "sender");
                    as_alice(&tcx, &sender, send(APP, "GET", "/app/api/me", None, &[])).await
                })
                .expect("spawn");
            // The login's slow page is being read.
            sleep(cx.now(), Duration::from_secs(5)).await;
            let _record = ctl.stop.stop(StopReason::Operator, "teapot stop");
            let sent = task.join(&cx).await.expect("joined").expect("sent");
            let used = sent.relogin.as_ref().expect("relogin");
            (
                used.action.clone(),
                used.retried,
                used.not_retried.clone(),
                paused(&ctl.sender),
            )
        });
        let t = &run.output;
        assert_eq!(
            t.out,
            (
                login::LOGIN_STOPPED.to_owned(),
                false,
                Some("login-stopped".to_owned()),
                false
            )
        );
        // At the peer: the first `me` and the slow page; no login post, no
        // second `me`.
        assert_eq!(t.at_testbed("GET /app/api/me"), 1);
        assert_eq!(t.at_testbed("POST /app/login"), 0);
        assert_eq!(t.counter("login_ok"), 0);
        assert!(!t.flows.iter().any(|f| f.tagged(RELOGIN_RETRY_TAG)));
        run
    });
}

/// bn-tte3: a check's timing probe ([`check::send_on_lane`]) whose answer
/// is logged-out while another send of the session holds its login turn
/// (the slow login) returns at once: it starts no login and waits for
/// none, and nothing is sent again. The answer is still judged: it says
/// logged-out and the session's event is counted, so the next ordinary
/// send logs in (here the holder's own login does).
#[test]
fn a_timing_probe_logged_out_while_the_login_turn_is_held_returns_at_once() {
    const WAIT: Duration = Duration::from_secs(2);
    let slow = Alice {
        login: SLOW_LOGIN,
        ..ALICE
    };
    seeds(|seed| {
        let run = world(seed, slow, |cx, ctl| async move {
            let sender = ctl.sender.clone();
            let mut holder = cx
                .spawn(move |tcx| async move {
                    name_task(&tcx, "holder");
                    as_alice(&tcx, &sender, send(APP, "GET", "/app/api/me", None, &[])).await
                })
                .expect("spawn");
            // The holder's login has the turn: its slow page is being read.
            sleep(cx.now(), Duration::from_secs(3)).await;
            let events = || logged_out::events(ctl.sender.sessions(), &alice_name()).count;
            let before = events();
            let begun = cx.now().as_nanos();
            let me = SessionRequest::new(send(APP, "GET", "/app/api/me", None, &[]), alice_ref());
            let probe = check::send_on_lane(&cx, &ctl.sender, me, WAIT)
                .await
                .expect("sent");
            let took = ms_since(&cx, begun);
            let after = events();
            let held = holder.join(&cx).await.expect("joined").expect("sent");
            (
                (
                    status(&probe),
                    probe.logged_out.is_some(),
                    probe.relogin.is_some(),
                ),
                took,
                (before, after),
                held.relogin.as_ref().is_some_and(|used| used.retried),
            )
        });
        let t = &run.output;
        let (probe, took, events, holder_retried) = &t.out;
        // Logged-out, judged and counted, with no login of its own.
        assert_eq!(*probe, (Some(401), true, false), "{t:?}");
        assert_eq!(events.1, events.0 + 1, "{t:?}");
        // At once: the answer's time, not the login's, and well inside its
        // wait.
        assert!(*took < 1_000, "took {took} ms");
        // The holder's login went on and its retry went; the probe's `me`
        // went once and was never sent again.
        assert!(*holder_retried, "{t:?}");
        assert_eq!(t.at_testbed("GET /app/api/me"), 3, "{t:?}");
        assert_eq!(
            t.flows
                .iter()
                .filter(|f| f.tagged(RELOGIN_RETRY_TAG))
                .count(),
            1
        );
        assert!(t.flows.iter().all(|f| !f.live), "{:?}", t.flows);
        run
    });
}

// ---- 3. CSRF ------------------------------------------------------------------------------

/// Logs alice in through her login macro (the first `me` is logged out).
async fn logged_in(cx: &Cx, ctl: &Ctl) {
    let me = as_alice(cx, &ctl.sender, send(APP, "GET", "/app/api/me", None, &[]))
        .await
        .expect("me");
    assert_eq!(status(&me), Some(200));
}

/// The profile POST as recorded: a token from long ago, the page it came
/// from as `Referer`.
fn profile_post(referer: bool) -> Replay {
    let from = format!("http://{APP}/app/profile");
    let extra: Vec<(&str, &str)> = if referer {
        vec![("Referer", from.as_str())]
    } else {
        Vec::new()
    };
    send(
        APP,
        "POST",
        "/app/profile",
        Some(&format!("display_name=Alice+Two&csrf_token={RECORDED}")),
        &extra,
    )
}

/// Step one renders the profile page (token A), a second render rotates
/// the token at the testbed (token B); step two posts what was recorded:
/// it goes with B and is accepted.
#[test]
fn a_token_rotated_between_two_steps_is_refreshed() {
    seeds(|seed| {
        let run = world(seed, ALICE, |cx, ctl| async move {
            logged_in(&cx, &ctl).await;
            let page = as_alice(
                &cx,
                &ctl.sender,
                send(APP, "GET", "/app/profile", None, &[]),
            )
            .await
            .expect("page");
            let rotated = as_alice(
                &cx,
                &ctl.sender,
                send(APP, "GET", "/app/account", None, &[]),
            )
            .await
            .expect("account");
            let posted = as_alice(&cx, &ctl.sender, profile_post(true))
                .await
                .expect("post");
            (
                status(&page),
                status(&rotated),
                status(&posted),
                posted
                    .csrf
                    .refreshed
                    .iter()
                    .map(|e| format!("{}:{}", e.location, e.name))
                    .collect::<Vec<_>>(),
                posted.csrf.fetched.is_some(),
            )
        });
        let t = &run.output;
        let (page, rotated, posted, refreshed, fetched) = &t.out;
        assert_eq!((*page, *rotated), (Some(200), Some(200)));
        assert_eq!(*posted, Some(303), "accepted");
        assert_eq!(refreshed.clone(), vec!["form:csrf_token".to_owned()]);
        assert!(!fetched, "the value was fresh: no source fetch");
        // At the peer: one profile update, no stale token refused.
        assert_eq!(t.counter("profile_update"), 1);
        assert_eq!(t.counter("csrf_refused"), 0);
        assert_eq!(t.at_testbed("GET /app/profile"), 1, "{:?}", t.testbed);
        run
    });
}

/// No value seen: one `GET` of the source page first, then the `POST`.
#[test]
fn with_no_value_seen_one_source_fetch_goes_first() {
    seeds(|seed| {
        let run = world(seed, ALICE, |cx, ctl| async move {
            logged_in(&cx, &ctl).await;
            ctl.sender
                .sessions()
                .update(&alice_name(), |s| s.csrf = CsrfState::new())
                .expect("alice");
            let posted = as_alice(&cx, &ctl.sender, profile_post(true))
                .await
                .expect("post");
            (
                status(&posted),
                posted.csrf.fetched.is_some(),
                posted.csrf.note,
            )
        });
        let t = &run.output;
        assert_eq!(t.out, (Some(303), true, None));
        // At the peer: exactly one render of the source page, just before
        // the POST, and one update.
        let tail: Vec<&str> = t
            .testbed
            .iter()
            .rev()
            .take(2)
            .rev()
            .map(String::as_str)
            .collect();
        assert_eq!(tail, vec!["GET /app/profile", "POST /app/profile"]);
        assert_eq!(t.at_testbed("GET /app/profile"), 1);
        assert_eq!(t.counter("profile_update"), 1);
        assert_eq!(t.counter("csrf_refused"), 0);
        let sources = t
            .flows
            .iter()
            .filter(|f| f.tagged(teapot_engine::sessions::csrf::SOURCE_TAG))
            .count();
        assert_eq!(sources, 1);
        run
    });
}

/// A token-carrying `POST` with an unknown outcome is not sent again, and
/// the value it spent is never sent again: the next send fetches a fresh
/// one from the source page.
#[test]
fn an_unknown_outcome_on_a_token_post_is_not_retried_and_its_token_not_reused() {
    seeds(|seed| {
        let run = world(seed, ALICE, |cx, ctl| async move {
            let form = as_alice(&cx, &ctl.sender, send(EDGE, "GET", "/form", None, &[]))
                .await
                .expect("form");
            let body = format!("item=teapot&csrf_token={RECORDED}");
            let dropped = as_alice(
                &cx,
                &ctl.sender,
                send(EDGE, "POST", "/drop", Some(&body), &[]),
            )
            .await;
            let next = as_alice(
                &cx,
                &ctl.sender,
                send(EDGE, "POST", "/submit", Some(&body), &[]),
            )
            .await
            .expect("submit");
            (
                status(&form),
                word(&dropped),
                dropped.as_ref().map_or(true, |s| s.unknown_retry.is_none()),
                status(&next),
                next.csrf.fetched.is_some(),
            )
        });
        let t = &run.output;
        assert_eq!(
            t.out,
            (Some(200), "unknown".to_owned(), true, Some(200), true)
        );
        // At the peer: the drop once, with the token the page gave; the
        // next send went with a new token, fetched first.
        let order: Vec<String> = t
            .edge
            .iter()
            .map(|g| format!("{} {}", g.method, g.target))
            .collect();
        assert_eq!(
            order,
            vec!["GET /form", "POST /drop", "GET /form", "POST /submit"]
        );
        let drop_body = &t.at_edge("POST", "/drop")[0].body;
        let submit_body = &t.at_edge("POST", "/submit")[0].body;
        assert!(drop_body.contains("csrf_token=tok-0001"), "{drop_body}");
        assert!(submit_body.contains("csrf_token=tok-0002"), "{submit_body}");
        assert!(
            !submit_body.contains("tok-0001"),
            "the spent token went again"
        );
        assert!(t.edge.iter().all(|g| !g.body.contains(RECORDED)));
        let drops = t.flows_of("POST", "/drop");
        assert_eq!(drops.len(), 1);
        assert!(drops[0].tagged(OUTCOME_UNKNOWN_TAG));
        run
    });
}

/// bn-tte3: a check's timing probe ([`check::send_on_lane`]) that needs the
/// session's CSRF turn while another send holds it (hanging on the peer)
/// waits for the turn only until its wait plus [`GRACE`]: it then ends
/// refused with `deadline` before a dial. Nothing of it reaches the peer,
/// it spends no unit, fetches no source page and leaves no flow, and the
/// holder is not disturbed. Before bn-tte3 it waited for the holder's
/// send timeout and then went.
#[test]
fn a_timing_probe_waiting_on_a_held_csrf_turn_ends_at_its_wait_and_grace_with_nothing_sent() {
    const WAIT: Duration = Duration::from_secs(2);
    seeds(|seed| {
        let run = world(seed, ALICE, |cx, ctl| async move {
            let body = format!("item=teapot&csrf_token={RECORDED}");
            as_alice(&cx, &ctl.sender, send(EDGE, "GET", "/form", None, &[]))
                .await
                .expect("form");
            let sender = ctl.sender.clone();
            let hang = body.clone();
            let mut holder = cx
                .spawn(move |tcx| async move {
                    name_task(&tcx, "holder");
                    let sent =
                        as_alice(&tcx, &sender, send(EDGE, "POST", "/hang", Some(&hang), &[]));
                    word(&sent.await)
                })
                .expect("spawn");
            sleep(cx.now(), Duration::from_secs(1)).await;
            let begun = cx.now().as_nanos();
            let submit = send(EDGE, "POST", "/submit", Some(&body), &[]);
            let probe = check::send_on_lane(
                &cx,
                &ctl.sender,
                SessionRequest::new(submit, alice_ref()),
                WAIT,
            )
            .await;
            let took = ms_since(&cx, begun);
            let stopped = matches!(
                &probe,
                Err(SessionSendError::Send(SendError::Stopped(i))) if i.reason == StopReason::Deadline
            );
            let held = holder.join(&cx).await.expect("holder");
            (word(&probe), stopped, took, held)
        });
        let t = &run.output;
        let (probe, stopped, took, held) = &t.out;
        let edge = u64::try_from((WAIT + GRACE).as_millis()).expect("ms");
        assert_eq!(probe, "refused:deadline", "{t:?}");
        assert!(*stopped, "{t:?}");
        assert!(*took >= edge && *took < edge + 100, "took {took} ms");
        // The holder hung to its own send timeout, undisturbed.
        assert_eq!(held, "unknown", "{t:?}");
        // At the peer: the form and the hanging POST; nothing of the probe
        // (no source fetch, no POST), and no unit for it.
        let order: Vec<String> = t
            .edge
            .iter()
            .map(|g| format!("{} {}", g.method, g.target))
            .collect();
        assert_eq!(order, vec!["GET /form", "POST /hang"], "{t:?}");
        assert_eq!(t.units, 2, "{t:?}");
        assert!(t.flows_of("POST", "/submit").is_empty(), "{:?}", t.flows);
        assert!(t.flows.iter().all(|f| !f.live), "{:?}", t.flows);
        run
    });
}

/// A send that hangs while it holds the session's CSRF turn ends at the
/// send timeout, and the send waiting for the turn then goes; a `teapot
/// stop` ends a hanging holder at once, and the waiter is not stuck.
#[test]
#[allow(
    clippy::too_many_lines,
    reason = "two hanging holders and their waiters, in order"
)]
fn a_send_hanging_on_the_csrf_turn_is_bounded_by_the_timeout_and_released_by_a_stop() {
    seeds(|seed| {
        let run = world(seed, ALICE, |cx, ctl| async move {
            let body = format!("item=teapot&csrf_token={RECORDED}");
            let spawn = |name: &'static str, target: &'static str| {
                let sender = ctl.sender.clone();
                let body = body.clone();
                cx.spawn(move |tcx| async move {
                    name_task(&tcx, name);
                    let begun = tcx.now().as_nanos();
                    let sent =
                        as_alice(&tcx, &sender, send(EDGE, "POST", target, Some(&body), &[])).await;
                    (word(&sent), ms_since(&tcx, begun))
                })
                .expect("spawn")
            };
            as_alice(&cx, &ctl.sender, send(EDGE, "GET", "/form", None, &[]))
                .await
                .expect("form");
            // A holder that hangs, and a waiter behind it.
            let mut holder = spawn("holder", "/hang");
            sleep(cx.now(), Duration::from_secs(1)).await;
            let mut waiter = spawn("waiter", "/submit");
            let held = holder.join(&cx).await.expect("holder");
            let queued = waiter.join(&cx).await.expect("waiter");
            // Again, and a stop while it hangs.
            let mut holder = spawn("holder-2", "/hang");
            sleep(cx.now(), Duration::from_secs(1)).await;
            let mut waiter = spawn("waiter-2", "/submit");
            sleep(cx.now(), Duration::from_secs(1)).await;
            let _record = ctl.stop.stop(StopReason::Operator, "teapot stop");
            let stopped = holder.join(&cx).await.expect("holder");
            let after = waiter.join(&cx).await.expect("waiter");
            (held, queued, stopped, after)
        });
        let t = &run.output;
        let (held, queued, stopped, after) = &t.out;
        let timeout = u64::try_from(TIME.head.as_millis()).expect("ms");
        // The holder ended at the send timeout, with an unknown outcome.
        assert_eq!(held.0, "unknown", "{held:?}");
        assert!(held.1 >= timeout && held.1 < timeout + 1_000, "{held:?}");
        // The waiter waited for it, then went, once, with a new token.
        assert_eq!(queued.0, "complete", "{queued:?}");
        assert!(queued.1 >= timeout - 1_000, "{queued:?}");
        // The stop cut the second holder long before the timeout.
        assert_eq!(stopped.0, "stopped", "{stopped:?}");
        assert!(stopped.1 < timeout, "{stopped:?}");
        // The waiter behind it is not stuck: an operator stop is not
        // latched, so once the turn is free it goes (with a new token).
        assert_eq!(after.0, "complete", "{after:?}");
        assert!(
            after.1 < timeout,
            "the waiter did not wait for the timeout: {after:?}"
        );
        // At the peer: each hanging POST once, each send with its own
        // token, every one fetched fresh; no token value twice.
        let order: Vec<String> = t
            .edge
            .iter()
            .map(|g| format!("{} {}", g.method, g.target))
            .collect();
        assert_eq!(
            order,
            vec![
                "GET /form",
                "POST /hang",
                "GET /form",
                "POST /submit",
                "GET /form",
                "POST /hang",
                "GET /form",
                "POST /submit"
            ]
        );
        let hangs = t.at_edge("POST", "/hang");
        let submits = t.at_edge("POST", "/submit");
        assert!(submits[0].at_ms >= hangs[0].at_ms + timeout, "{:?}", t.edge);
        assert!(submits[1].at_ms < hangs[1].at_ms + timeout, "{:?}", t.edge);
        let mut tokens: Vec<&str> = hangs
            .iter()
            .chain(submits.iter())
            .filter_map(|g| g.body.split("csrf_token=").nth(1))
            .collect();
        let sent = tokens.len();
        tokens.sort_unstable();
        tokens.dedup();
        assert_eq!(tokens.len(), sent, "a token went twice: {:?}", t.edge);
        assert!(t.edge.iter().all(|g| !g.body.contains(RECORDED)));
        run
    });
}

// ---- 4. authz compare (bn-yur1's open items) ----------------------------------------------

/// A target of `authz compare`: `GET path` on `host` with `extra` headers,
/// the reference session `reference`.
fn target(host: &str, path: &str, extra: &[(&str, &str)], reference: &str) -> Target {
    Target {
        flow: FlowId(1),
        shape_key: format!("lab {path}"),
        method: "GET".to_owned(),
        path: path.to_owned(),
        reference: Some(SessionRef::parse(reference).expect("session")),
        request: Ok((
            Message::Request {
                request: Box::new(request("GET", path, host, extra)),
                body: None,
            },
            Destination {
                scheme: Scheme::Http,
                host: host.to_owned(),
                port: 80,
            },
        )),
    }
}

/// Each flow's cells as `session class reason status`, the requests
/// written, and the reason the job ended early.
type Compared = (Vec<Vec<String>>, u64, Option<String>);

fn compared(done: &RunOutcome) -> Compared {
    let cells = done
        .flows
        .iter()
        .map(|f| {
            f.cells
                .iter()
                .map(|c| {
                    format!(
                        "{} {} {} {}",
                        c.session,
                        c.class,
                        c.reason.as_deref().unwrap_or("-"),
                        c.status.map_or_else(|| "-".to_owned(), |s| s.to_string())
                    )
                })
                .collect()
        })
        .collect();
    (
        cells,
        done.sent,
        done.ended.as_ref().map(|e| e.reason.clone()),
    )
}

/// `authz compare --wait` without the store: the job, the run (no sink),
/// the job's end state.
async fn compare(
    cx: &Cx,
    ctl: &Ctl,
    targets: Vec<Target>,
    candidates: Vec<SessionRef>,
) -> (Compared, String) {
    let handle = ctl
        .jobs
        .start(cx, JobSpec::new("authz-compare", json!({})))
        .await
        .expect("job");
    let env = CompareEnv {
        sender: &ctl.sender,
        matcher: Challenges::bundled(ChallengeConfig::default()).matcher(),
        same_similarity: 0.95,
        identities: std::sync::Arc::default(),
    };
    let done = Box::pin(compare_run(
        cx,
        &env,
        &handle.job_ref(),
        &targets,
        &candidates,
        None,
        &ctl.clock,
    ))
    .await;
    let ended = handle.finish(json!({}));
    (compared(&done), ended.state.as_str().to_owned())
}

/// The catalogue (public), a slow page (about 13 s: its head comes in
/// 8-byte pieces a second apart) and the catalogue again, as alice, against
/// anonymous.
fn three_targets() -> Vec<Target> {
    vec![
        target(APP, "/app/api/catalog?n=1", &[], "alice"),
        target(APP, "/slow?chunk=8&delay_ms=1000", &[], "alice"),
        target(APP, "/app/api/catalog?n=3", &[], "alice"),
    ]
}

/// bn-1u63l: a flow no replay can send has the refusal's own reason in its
/// cells, takes no unit and reaches no peer; the next flow is compared.
#[test]
fn a_flow_that_cannot_be_sent_keeps_the_reason_in_its_cell() {
    let run = world(1, ALICE, |cx, ctl| async move {
        let mut refused = target(APP, "/app/api/catalog?n=9", &[], "alice");
        refused.request = Err("body-too-large".to_owned());
        let next = target(APP, "/app/api/catalog?n=1", &[], "alice");
        assert_eq!(refused.units(&[SessionRef::Anon]), 0);
        compare(&cx, &ctl, vec![refused, next], vec![SessionRef::Anon]).await
    });
    let t = &run.output;
    let ((cells, sent, _), state) = &t.out;
    assert_eq!(state, "completed", "{:?}", t.out);
    let expected = [
        vec!["anon skipped body-too-large -".to_owned()],
        vec!["anon same - 200".to_owned()],
    ];
    assert_eq!(cells, &expected);
    assert_eq!(*sent, 3);
    assert_eq!(t.at_testbed("GET /app/api/catalog?n=9"), 0);
}

/// lead (1): `teapot stop` cuts a running compare: the job ends `stopped`
/// (the command's exit 2, `job-stopped`), the flows not reached are
/// `skipped` with `job-ended`, and nothing of them reaches the peer.
#[test]
fn a_stop_during_a_compare_ends_it_stopped_and_the_rest_is_job_ended() {
    seeds(|seed| {
        let run = world(seed, ALICE, |cx, ctl| async move {
            let task_ctl = ctl.clone();
            let mut task = cx
                .spawn(move |tcx| async move {
                    name_task(&tcx, "compare");
                    compare(&tcx, &task_ctl, three_targets(), vec![SessionRef::Anon]).await
                })
                .expect("spawn");
            // The slow page's first reference is being read.
            sleep(cx.now(), Duration::from_secs(5)).await;
            let _record = ctl.stop.stop(StopReason::Operator, "teapot stop");
            task.join(&cx).await.expect("joined")
        });
        let t = &run.output;
        let ((cells, _, ended), state) = &t.out;
        assert_eq!(state, "stopped", "{:?}", t.out);
        assert_eq!(ended.as_deref(), Some("stopped"), "{:?}", t.out);
        assert_eq!(
            cells.clone(),
            vec![
                vec!["anon same - 200".to_owned()],
                vec!["anon skipped stopped -".to_owned()],
                vec!["anon skipped job-ended -".to_owned()],
            ]
        );
        assert_eq!(t.units, 4, "three for the first flow, the cut reference");
        // At the peer: the first flow three times (two references, anon),
        // the slow page once (cut), the third never.
        assert_eq!(
            t.at_testbed("GET /app/api/catalog?n=1"),
            3,
            "{:?}",
            t.testbed
        );
        assert_eq!(
            t.at_testbed("GET /slow?chunk=8&delay_ms=1000"),
            1,
            "{:?}",
            t.testbed
        );
        assert_eq!(
            t.at_testbed("GET /app/api/catalog?n=3"),
            0,
            "{:?}",
            t.testbed
        );
        run
    });
}

/// lead (2): the pass window ends during a compare: what is sent fits in
/// the window (each send needs its connect, head and body time before the
/// end), what does not fit is not sent and costs nothing, and the flow
/// after it is never sent.
#[test]
fn the_pass_window_ending_during_a_compare_sends_nothing_past_it() {
    seeds(|seed| {
        let run = world(seed, ALICE, |cx, ctl| async move {
            // The pass ends at 01:00:00; the lab starts at 00:00:00.
            sleep(cx.now(), Duration::from_secs(3_560)).await;
            compare(&cx, &ctl, three_targets(), vec![SessionRef::Anon]).await
        });
        let t = &run.output;
        let ((cells, sent, ended), state) = &t.out;
        // The slow page's two references fit; its candidate does not (the
        // window has less left than a send needs), so the job ends there
        // (`pass-stop`: the command's exit 2) and the rest is `job-ended`.
        assert_eq!(state, "pass-stop", "{:?}", t.out);
        assert_eq!(ended.as_deref(), Some("window-too-short"), "{:?}", t.out);
        assert_eq!(
            cells.clone(),
            vec![
                vec!["anon same - 200".to_owned()],
                vec!["anon skipped job-ended -".to_owned()],
                vec!["anon skipped job-ended -".to_owned()],
            ]
        );
        // At the peer: the slow page twice (the references), the third flow
        // never.
        assert_eq!(
            t.at_testbed("GET /slow?chunk=8&delay_ms=1000"),
            2,
            "{:?}",
            t.testbed
        );
        assert_eq!(
            t.at_testbed("GET /app/api/catalog?n=3"),
            0,
            "{:?}",
            t.testbed
        );
        // The refused send cost nothing: units are the requests written,
        // and every one the peer saw.
        assert_eq!(*sent, 5);
        assert_eq!(t.units, 5, "{:?}", t.out);
        assert_eq!(t.testbed.len(), 5, "{:?}", t.testbed);
        run
    });
}

/// The result rows of one flow for `job`, as `StoreSink` gets them.
fn result_rows(job: u64, sessions: &[&str]) -> Vec<NewResult> {
    sessions
        .iter()
        .map(|s| NewResult {
            job,
            shape_key: "lab /app/api/orders/1003".to_owned(),
            flow: None,
            session: (*s).to_owned(),
            class: "same".to_owned(),
            status: Some(200),
            length: Some(10),
            similarity: None,
            reason: None,
            identity_partial: false,
            candidate_flow: None,
            reference_flows: Vec::new(),
            at: fixed_time(),
        })
        .collect()
}

/// What [`a_job_starts_once_its_row_is_written_and_not_at_all_when_it_never_is`] saw.
#[derive(Debug, Clone, PartialEq, Eq)]
struct RowWait {
    /// The start, or its error (ids come from the process-wide counter, so
    /// they are left out).
    started: Result<(), String>,
    /// From `Jobs::start` called to returned.
    start_ms: u64,
    /// Jobs running after the start.
    active: u64,
    /// The result rows' write.
    written: Result<usize, String>,
    write_ms: u64,
}

/// bn-2tqj (lead (1), (4)): `Jobs::start` returns only once its row is
/// written, so `authz_results` rows never wait for it. A row that comes
/// late (1 s): the start returns then, and every result row is stored at
/// once. One that never comes: the start fails `NotRecorded` after
/// `START_ROW_WAIT`, no job runs and nothing is sent; result rows for a job
/// with no row get the one bounded guard wait of `StoreSink`, then fail
/// with their reason, and nothing is stored.
#[test]
fn a_job_starts_once_its_row_is_written_and_not_at_all_when_it_never_is() {
    for rows in [Rows::Held, Rows::Never] {
        let set = Alice { rows, ..ALICE };
        seeds(|seed| {
            let run = world(seed, set, move |cx, ctl| async move {
                let held = ctl.held.clone().expect("held rows");
                let mut release = cx
                    .spawn(move |tcx| async move {
                        name_task(&tcx, "job-row");
                        sleep(tcx.now(), Duration::from_secs(1)).await;
                        held.release();
                    })
                    .expect("spawn");
                let begun = cx.now().as_nanos();
                let started = ctl
                    .jobs
                    .start(&cx, JobSpec::new("authz-compare", json!({})))
                    .await;
                let start_ms = ms_since(&cx, begun);
                let active = ctl.jobs.active_count();
                let (started, handle) = match started {
                    Ok(handle) => (Ok(()), Some(handle)),
                    Err(e) => {
                        // bn-slr6: capture runs, the row is late: its own
                        // reason, and `teapot doctor`, not `capture resume`.
                        assert!(matches!(e, StartError::RowLate(_)), "{e:?}");
                        assert_eq!(
                            teapot_api::registry::Failure::fix(&e).as_deref(),
                            Some("teapot doctor")
                        );
                        // The words name the job's id: kept out of the trace.
                        let words = e.to_string();
                        assert!(words.contains("not written within 5 s"), "{words}");
                        assert!(words.contains("nothing was sent"), "{words}");
                        (
                            Err(teapot_api::registry::Failure::reason(&e).to_owned()),
                            None,
                        )
                    }
                };
                let begun = cx.now().as_nanos();
                let sink = StoreSink::new(ctl.capture.clone()).with_simulated_scheduler();
                // The failed start's id has no row either.
                let job = handle.as_ref().map_or(u64::MAX >> 1, |h| h.id().0);
                let written = sink
                    .write(&cx, result_rows(job, &["alice", "anon", "admin"]))
                    .await;
                let write_ms = ms_since(&cx, begun);
                release.join(&cx).await.expect("joined");
                if let Some(handle) = handle {
                    let _ = handle.finish(json!({}));
                }
                RowWait {
                    started,
                    start_ms,
                    active,
                    written,
                    write_ms,
                }
            });
            let t = &run.output;
            let w = &t.out;
            let bound = u64::try_from(START_ROW_WAIT.as_millis()).expect("ms");
            if rows == Rows::Held {
                assert!(w.started.is_ok(), "{w:?}");
                assert!(
                    (1_000..2_000).contains(&w.start_ms),
                    "the start waited for its row: {w:?}"
                );
                assert_eq!(w.active, 1, "{w:?}");
                assert_eq!(w.written, Ok(3), "{w:?}");
                assert!(w.write_ms < 500, "no guard wait: {w:?}");
                assert_eq!(t.authz_rows, 3);
            } else {
                assert_eq!(w.started, Err("job-not-recorded".to_owned()), "{w:?}");
                assert!(
                    (bound..bound + 1_000).contains(&w.start_ms),
                    "bounded: {w:?}"
                );
                assert_eq!(w.active, 0, "no job runs: {w:?}");
                let error = w.written.as_ref().expect_err("no job row");
                assert!(error.contains("has no row"), "{error}");
                assert!((500..1_000).contains(&w.write_ms), "one guard wait: {w:?}");
                assert_eq!(t.authz_rows, 0);
            }
            // Nothing reached a peer.
            assert!(t.testbed.is_empty(), "{:?}", t.testbed);
            assert!(t.edge.is_empty(), "{:?}", t.edge);
            run
        });
    }
}

/// bn-slr6 (lead (12)): a job's end row that the records write past
/// [`END_ROW_WAIT`]: `Jobs::end_written` gives up at the bound (virtual
/// time, not later), answers `Late`, and its advice is the `job-row-late`
/// warning that names the job and says `jobs list` may show it running for
/// a moment. Once the row is written, it is `Written`.
#[test]
fn an_end_row_written_past_the_bound_answers_job_row_late() {
    let set = Alice {
        rows: Rows::LateEnd,
        ..ALICE
    };
    seeds(|seed| {
        let run = world(seed, set, |cx, ctl| async move {
            let held = ctl.held.clone().expect("held rows");
            let job = ctl
                .jobs
                .start(&cx, JobSpec::new("authz-compare", json!({})))
                .await
                .expect("the start row is acknowledged at once");
            let ended = job.finish(json!({}));
            let begun = cx.now().as_nanos();
            let row = ctl.jobs.end_written(&cx, ended.id).await;
            let waited_ms = ms_since(&cx, begun);
            let late = matches!(row, EndRow::Late);
            // The words name the job's id: checked here, kept out of the trace.
            let advice = row.advice(ended.id).map(|a| {
                assert!(
                    a.message.contains(&format!(
                        "job {}'s end row was not written within 5 s",
                        ended.id
                    )),
                    "{a:?}"
                );
                assert!(a.message.contains("`teapot jobs list`"), "{a:?}");
                (a.kind.into_owned(), format!("{:?}", a.level))
            });
            held.release_ends();
            let after = matches!(ctl.jobs.end_written(&cx, ended.id).await, EndRow::Written);
            (late, waited_ms, advice, after)
        });
        let (late, waited_ms, advice, after) = &run.output.out;
        let bound = u64::try_from(END_ROW_WAIT.as_millis()).expect("ms");
        assert!(late, "{:?}", run.output.out);
        assert!(
            (bound..bound + 1_000).contains(waited_ms),
            "the wait is bounded: {waited_ms} ms"
        );
        assert_eq!(
            advice
                .as_ref()
                .map(|(kind, level)| (kind.as_str(), level.as_str())),
            Some((JOB_ROW_LATE, "Warn"))
        );
        assert!(after, "written once the row came");
        // Nothing was sent.
        assert!(run.output.testbed.is_empty(), "{:?}", run.output.testbed);
        run
    });
}

/// lead (4): a `GET` that the site protects with a CSRF header, compared
/// as another session: each session's send carries that session's own
/// token (fetched from the source page as that session), never the
/// reference's; anonymous carries only what was recorded.
#[test]
fn a_csrf_protected_get_compared_as_another_session_goes_with_its_own_token() {
    seeds(|seed| {
        let run = world(seed, ALICE, |cx, ctl| async move {
            for user in ["alice", "bob"] {
                let who = Some(SessionRef::parse(user).expect("session"));
                let login = send(EDGE, "GET", &format!("/login?u={user}"), None, &[]);
                let sent = Box::pin(ctl.sender.send(&cx, SessionRequest::new(login, who)))
                    .await
                    .expect("login");
                assert_eq!(status(&sent), Some(200));
            }
            let referer = format!("http://{EDGE}/form");
            let protected = target(
                EDGE,
                "/protected",
                &[("X-CSRF-Token", RECORDED), ("Referer", referer.as_str())],
                "alice",
            );
            compare(
                &cx,
                &ctl,
                vec![protected],
                vec![SessionRef::parse("bob").expect("bob"), SessionRef::Anon],
            )
            .await
        });
        let t = &run.output;
        let ((cells, _, _), state) = &t.out;
        assert_eq!(state, "completed");
        assert_eq!(
            cells[0],
            vec![
                "bob different - 200".to_owned(),
                "anon denied forbidden 403".to_owned()
            ]
        );
        // At the peer: which session each token was minted for, and that
        // every protected request went with a token of its own session.
        let field = |g: &Got, name: &str| {
            g.head.lines().find_map(|l| {
                let (n, v) = l.split_once(':')?;
                n.trim()
                    .eq_ignore_ascii_case(name)
                    .then(|| v.trim().to_owned())
            })
        };
        let sid = |g: &Got| {
            field(g, "cookie")
                .and_then(|c| {
                    c.split(';')
                        .find_map(|p| p.trim().strip_prefix("sid=").map(str::to_owned))
                })
                .unwrap_or_default()
        };
        let minted: Vec<String> = t.at_edge("GET", "/form").into_iter().map(sid).collect();
        let protected = t.at_edge("GET", "/protected");
        assert_eq!(
            protected.len(),
            4,
            "two references, bob, anon: {:?}",
            t.edge
        );
        for g in &protected {
            let token = field(g, "x-csrf-token").unwrap_or_default();
            let who = sid(g);
            if who.is_empty() {
                assert_eq!(token, RECORDED, "anonymous carries what was recorded");
                continue;
            }
            let n: usize = token
                .strip_prefix("tok-")
                .and_then(|n| n.parse().ok())
                .unwrap_or_else(|| panic!("a minted token, not {token}"));
            assert_eq!(minted.get(n - 1), Some(&who), "{token} went as {who}");
        }
        assert_eq!(protected.iter().filter(|g| sid(g) == "bob").count(), 1);
        run
    });
}

// ---- what the start row's acknowledgement costs ---------------------------------------

/// A clock inside the pass window for the whole measure.
#[derive(Debug)]
struct InWindow(std::time::Instant);

impl teapot_engine::clock::Clock for InWindow {
    fn now_utc(&self) -> time::OffsetDateTime {
        time::macros::datetime!(2030-01-01 00:30 UTC)
    }

    fn monotonic(&self) -> Duration {
        self.0.elapsed()
    }
}

/// bn-2tqj (lead (5)): what waiting for the start row costs. The engine's
/// own job row thread (`WriterRecords`) over a real store writer, on the
/// real runtime: wall time from `Jobs::start` called to returned, over
/// 1000 starts, each job finished before the next. Printed, never asserted
/// (a wall-clock number depends on the machine and its load).
#[test]
#[ignore = "a measurement, not a check: run with --ignored --nocapture"]
fn measure_the_start_of_a_job_with_the_real_row_writer() {
    const STARTS: usize = 1000;
    let store = Store::start();
    let capture = store.handle();
    let dir = tempfile::tempdir().expect("tempdir");
    let clock: SharedClock = Arc::new(InWindow(std::time::Instant::now()));
    let gate = gate(dir.path(), &clock);
    let state_dir = StateDir::new(dir.path().join("state").join("hallpass"));
    let records: Arc<dyn JobRecords> =
        Arc::new(teapot_engine::jobs::WriterRecords::start(capture).expect("the jobs thread"));
    let rt = asupersync::runtime::RuntimeBuilder::new()
        .worker_threads(2)
        .build()
        .expect("runtime");
    let mut took = rt.block_on(async move {
        let cx = Cx::current().expect("cx");
        let stop = StopController::new(gate.clone(), clock.clone());
        let window = Window::new(gate.clone(), stop.clone(), clock.clone(), TIME);
        let allocator = Allocator::with(
            &gate,
            &stop,
            &clock,
            Arc::new(StateDirSpender(state_dir)),
            SpendOn::Caller,
        );
        let jobs = Jobs::new(JobsParts {
            stop,
            window,
            allocator,
            clock: clock.clone(),
            gate: gate.clone(),
            scope: gate.scope().clone(),
            instance: "measure".to_owned(),
            limits: JobLimits::default(),
            records,
            challenge_host_limit: 3,
            challenge_solve: true,
        });
        let mut took = Vec::with_capacity(STARTS);
        for _ in 0..STARTS {
            let began = std::time::Instant::now();
            let job = jobs
                .start(&cx, JobSpec::new("measure", json!({})))
                .await
                .expect("a start");
            took.push(began.elapsed());
            let ended = job.finish(json!({}));
            let _ = jobs.end_written(&cx, ended.id).await;
        }
        took
    });
    took.sort();
    let at = |q: usize| took[(STARTS * q / 100).min(STARTS - 1)];
    println!(
        "Jobs::start over {STARTS} starts: p50 {:?}, p99 {:?}, max {:?}",
        at(50),
        at(99),
        took[STARTS - 1]
    );
}

/// A settled acknowledgement still wins if the start future is polled only
/// after its timer has expired. The row settles before the second poll.
#[test]
fn settled_start_row_wins_when_the_start_is_polled_after_its_deadline() {
    let set = Alice {
        rows: Rows::Held,
        ..ALICE
    };
    seeds(|seed| {
        world(seed, set, move |cx, ctl| async move {
            let held = ctl.held.clone().expect("held rows");
            let mut start = Box::pin(ctl.jobs.start(&cx, JobSpec::new("scan", json!({}))));
            std::future::poll_fn(|task_cx| {
                assert!(start.as_mut().poll(task_cx).is_pending());
                if held
                    .held
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .is_empty()
                {
                    std::task::Poll::Pending
                } else {
                    std::task::Poll::Ready(())
                }
            })
            .await;
            sleep(cx.now(), START_ROW_WAIT + Duration::from_secs(1)).await;
            held.release();
            let handle = start.await.expect("settled row permits start");
            let _ = handle.finish(json!({}));
        })
    });
}

/// A pending writer call yields the sole runtime worker to unrelated work.
#[test]
fn pending_writer_call_does_not_block_a_single_runtime_worker() {
    let store = Store::start();
    let capture = store.handle();
    let (held_tx, held_rx) = std::sync::mpsc::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    let holder_capture = capture.clone();
    let holder = std::thread::spawn(move || {
        holder_capture.run_on_writer(move |_, _, _, _| {
            held_tx.send(()).expect("signal held");
            release_rx.recv().expect("release");
            teapot_store::writer::WriterJobOutcome::no_flow_change(())
        })
    });
    held_rx
        .recv_timeout(Duration::from_secs(20))
        .expect("writer held");
    let run = Lab::new("writer-single-worker")
        .workers(1)
        .run(7, move |cx| async move {
            let mut call = Box::pin(capture.run_on_writer_async(|_, _, _, _| {
                teapot_store::writer::WriterJobOutcome::no_flow_change(())
            }));
            std::future::poll_fn(|task_cx| {
                assert!(
                    call.as_mut().poll(task_cx).is_pending(),
                    "held writer must leave a pending future"
                );
                std::task::Poll::Ready(())
            })
            .await;
            let mut unrelated = cx.spawn(|_| async { 42 }).expect("spawn unrelated");
            let value = unrelated.join(&cx).await.expect("unrelated progresses");
            assert_eq!(value, 42);
            drop(call);
            release_tx.send(()).expect("release after progress");
        });
    let _ = run;
    holder
        .join()
        .expect("holder thread")
        .expect("holder writer call");
}

/// A row trip overtakes concurrently queued ordinary calls while a real
/// capture transaction is stalled at BEGIN. No ordering uses a timed sleep.
#[test]
#[allow(clippy::too_many_lines)] // Keep the synchronization and its assertions together.
fn a_job_row_precedes_concurrent_writer_calls_after_a_capture_batch() {
    const CALLS: usize = 20;
    let store = Store::start();
    let capture = store.handle();
    let records = teapot_engine::jobs::WriterRecords::start(capture.clone()).expect("jobs thread");
    let lock =
        teapot_store::annotate::Connection::open(store.dir.db_path()).expect("lock connection");
    lock.execute_batch("BEGIN IMMEDIATE").expect("hold writer");
    capture
        .sender()
        .expect("sender")
        .start_flow_blocking(teapot_store::record::FlowStart {
            http_version: None,
            h2_stream: None,
            origin: teapot_core::flow::Origin::Proxy,
            provenance: teapot_core::flow::Provenance::Relayed,
            parent: None,
            started_at: fixed_time(),
            destination: None,
            connection: Box::default(),
        })
        .expect("capture queued");
    let deadline = std::time::Instant::now() + Duration::from_secs(20);
    while capture.status().writer.expect("writer").busy_retries == 0 {
        assert!(
            std::time::Instant::now() < deadline,
            "writer did not reach the held batch"
        );
        std::thread::yield_now();
    }
    let mut calls: Vec<_> = (0..CALLS)
        .map(|_| {
            Box::pin(capture.run_on_writer_async(|conn, _, _, _| {
                teapot_store::writer::WriterJobOutcome::no_flow_change(
                    teapot_store::jobs::get(conn, 1)
                        .expect("read row")
                        .is_some(),
                )
            }))
        })
        .collect();
    let mut task_cx = std::task::Context::from_waker(std::task::Waker::noop());
    for call in &mut calls {
        assert!(
            call.as_mut().poll(&mut task_cx).is_pending(),
            "writer is held"
        );
    }
    let cancelled_ran = Arc::new(AtomicU64::new(0));
    let marker = Arc::clone(&cancelled_ran);
    let mut cancelled = Box::pin(capture.run_on_writer_async(move |_, _, _, _| {
        marker.fetch_add(1, Ordering::Relaxed);
        teapot_store::writer::WriterJobOutcome::no_flow_change(())
    }));
    assert!(cancelled.as_mut().poll(&mut task_cx).is_pending());
    drop(cancelled);
    assert_eq!(
        capture.status().writer.expect("writer").queued_control_jobs,
        CALLS
    );
    let ack = records.write_acked(RecordOp::Start(Box::new(NewJob {
        id: 1,
        kind: "scan".to_owned(),
        instance: "queue-test".to_owned(),
        started_at: fixed_time(),
        session: None,
        scope: json!([]),
        settings: json!({}),
        pass: None,
        max_requests: None,
        max_time: None,
        reference: None,
        run: None,
        accounting: None,
        pass_path: None,
    })));
    while capture
        .status()
        .writer
        .expect("writer")
        .queued_priority_jobs
        == 0
    {
        assert!(
            std::time::Instant::now() < deadline,
            "row trip was not queued"
        );
        std::thread::yield_now();
    }
    lock.execute_batch("COMMIT").expect("release writer");
    for mut call in calls {
        loop {
            match call.as_mut().poll(&mut task_cx) {
                std::task::Poll::Ready(result) => {
                    assert!(
                        result.expect("writer call"),
                        "row must precede ordinary calls"
                    );
                    break;
                }
                std::task::Poll::Pending => {
                    assert!(
                        std::time::Instant::now() < deadline,
                        "writer call timed out"
                    );
                    std::thread::yield_now();
                }
            }
        }
    }
    assert!(records.flush(Duration::from_secs(20)));
    assert_eq!(ack.result(), Some(Ok(())));
    assert_eq!(
        cancelled_ran.load(Ordering::Relaxed),
        0,
        "cancelled call stayed unrun"
    );
}

/// bn-2mxs: the job row thread (`WriterRecords`) takes every row write
/// queued behind the one it is making in its next trip to the store writer,
/// not a trip each. On a 2-vCPU CI runner a burst of scan starts waited a
/// trip per row ahead of it, and start rows passed [`START_ROW_WAIT`]
/// (`job-not-recorded`). Here the writer is held by a job of the test while
/// 100 starts, a counters write and an end are queued: once it is released
/// all of them are written, in order (the end lands after its start), in at
/// most two trips (the one already waiting and one for the rest). One trip
/// a row would be 102. No time is measured.
#[test]
fn queued_job_rows_go_to_the_store_writer_in_one_trip() {
    const STARTS: u64 = 100;
    let store = Store::start();
    let capture = store.handle();
    let records =
        teapot_engine::jobs::WriterRecords::start(capture.clone()).expect("the jobs thread");
    let (held_tx, held) = std::sync::mpsc::channel::<()>();
    let (release, released) = std::sync::mpsc::channel::<()>();
    let holder = {
        let capture = capture.clone();
        std::thread::spawn(move || {
            capture.run_on_writer(move |_, _, _, _| {
                held_tx.send(()).expect("held");
                released.recv().expect("released");
                teapot_store::writer::WriterJobOutcome::no_flow_change(())
            })
        })
    };
    held.recv().expect("the writer runs the test's job");

    let job = |id: u64| NewJob {
        id,
        kind: "scan".to_owned(),
        instance: "rows-test".to_owned(),
        started_at: fixed_time(),
        session: None,
        scope: json!([]),
        settings: json!({}),
        pass: None,
        max_requests: None,
        max_time: None,
        reference: None,
        run: None,
        accounting: None,
        pass_path: None,
    };
    let starts: Vec<RowAck> = (1..=STARTS)
        .map(|id| records.write_acked(RecordOp::Start(Box::new(job(id)))))
        .collect();
    records.write(RecordOp::Counters {
        id: 1,
        counters: teapot_store::jobs::JobCounters::default(),
    });
    let end = records.write_acked(RecordOp::Finish {
        id: 1,
        end: Box::new(teapot_store::jobs::JobEnd {
            state: teapot_store::jobs::JobState::Completed,
            ended_at: fixed_time(),
            reason: None,
            result: json!({}),
            counters: teapot_store::jobs::JobCounters::default(),
        }),
    });
    assert!(
        starts.iter().chain([&end]).all(|a| a.result().is_none()),
        "nothing is written while the writer is held"
    );

    release.send(()).expect("release");
    holder.join().expect("holder").expect("the test's job ran");
    assert!(records.flush(Duration::from_secs(30)), "every row applied");
    for (id, ack) in (1..).zip(starts.iter().chain([&end])) {
        assert_eq!(ack.result(), Some(Ok(())), "row {id}");
    }
    assert_eq!(records.failures(), 0);
    assert!(
        records.trips() <= 2,
        "{} trips for {} queued rows",
        records.trips(),
        STARTS + 2
    );
    let states = capture
        .run_on_writer(|conn, _, _, _| {
            teapot_store::writer::WriterJobOutcome::no_flow_change(
                (1..=STARTS)
                    .map(|id| {
                        teapot_store::jobs::get(conn, id)
                            .expect("read")
                            .expect("a row")
                            .state
                    })
                    .collect::<Vec<_>>(),
            )
        })
        .expect("read on the writer");
    assert_eq!(states[0], "completed");
    assert!(states[1..].iter().all(|s| s == "running"), "{states:?}");
}
