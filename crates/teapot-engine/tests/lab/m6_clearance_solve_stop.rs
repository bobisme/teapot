//! bn-14ag: a count stop that comes while a job's clearance solve runs
//! does not stop that solve's own browser requests.
//!
//! Each case runs the testbed's JavaScript challenge
//! (`/app/challenge/clearance`) over TLS on the virtual net, a real job
//! (`host-limit` 3, concurrency 2), the job's session sender with a lab
//! browser attached as its solver, and the real solve listener
//! (`JobListener::serve_clearance_solve_on`), which the lab browser drives
//! as Chromium would: the challenged page first, then whatever its plan
//! says. The engine's clock is the lab clock. While the browser waits after
//! the challenge, the job sends two requests to another URL of the host
//! that the testbed answers with an Akamai challenge: answers the solve
//! does not settle, so they count, and with the owner's own challenged
//! answer they reach `host-limit`. The count stops the host in the middle
//! of the solve. The browser goes on only after that.

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::os::unix::fs::PermissionsExt as _;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use asupersync::Cx;
use asupersync::io::AsyncWriteExt as _;
use asupersync::time::sleep;
use serde_json::json;
use teapot_core::flow::connection::UpstreamBackend;
use teapot_core::flow::{
    Destination, Headers, HttpVersion, Request, RequestLine, Scheme, Timing, WireBytes,
};
use teapot_core::scope::{Scope, ScopeEntry};
use teapot_core::session::{EgressIdentity, TransportGeneration};
use teapot_engine::allocator::Allocator;
use teapot_engine::capture::bus::{BusConfig, EventBus};
use teapot_engine::challenge::{ChallengeStage, Challenges};
use teapot_engine::clearance::capture::CaptureCapability;
use teapot_engine::clearance::jobs::{
    JobCapture, MAX_REQUESTS, MAX_TIME, SOLVE_REQUEST_BUDGET, SOLVE_TIME_BUDGET, SolveError,
    SolveRequest, Solved, Solver,
};
use teapot_engine::clearance::{Clearances, FixedEgress};
use teapot_engine::dispatch::{ConnContext, ConnSettings};
use teapot_engine::gate::load::{self, PassLocation, PassSource};
use teapot_engine::gate::window::{RequestTime, Window};
use teapot_engine::gate::{GateSettings, RelayPolicy};
use teapot_engine::jobs::listener::{JobListener, REFUSED_HEADER};
use teapot_engine::jobs::{
    AdmitError, HOST_BLOCKED, JobRecords, JobRef, JobSpec, Jobs, JobsParts, MemoryRecords,
    RequestTarget,
};
use teapot_engine::listener::{RegionMode, ServeConfig};
use teapot_engine::obs::counters::Counters;
use teapot_engine::pipeline::stage::{Stage, StageSlot, Stages};
use teapot_engine::relay::http1::RelayParts;
use teapot_engine::replay::{Message, ReplayClient, ReplayParts, ReplaySettings, Send as Replay};
use teapot_engine::sessions::{SendOptions, SessionRequest, SessionSend, SessionSent, Sessions};
use teapot_engine::stop::{StopController, WorkKind};
use teapot_engine::stream::read_some;
use teapot_engine::tls::client_config::{TrustSettings, UpstreamTls};
use teapot_lab::clock::LabClock;
use teapot_lab::driver::{Lab, name_task};
use teapot_lab::pki::{LabPki, Variant};
use teapot_lab::resolver::{ScriptedResolver, Step};
use teapot_lab::vnet::VirtualNet;
use teapot_store::config::challenge::ChallengeConfig;
use teapot_store::config::jobs::JobLimits;
use teapot_testbed::server::Recorder;

/// The solve listener of the solve that runs.
const SOLVE: &str = "127.0.0.1:8082";
/// A second solve listener, opened after that solve ended.
const LATER: &str = "127.0.0.1:8083";
const APP: &str = "app.example.test";
const APP_IP: &str = "192.0.2.10";
const UA: &str = "Mozilla/5.0 Fixture Browser/1";
const HINT: &str = "\"Fixture Browser\";v=\"1\"";
/// The testbed's JavaScript challenge (Cloudflare-shaped).
const CLEARANCE: &str = "/app/challenge/clearance";
/// The testbed's Akamai-shaped challenge for a `ClientHello` that is not a
/// browser's: every job send there is a counted blocked answer.
const FINGERPRINT: &str = "/app/challenge/fingerprint";
/// A hang guard, not a measure: the budget case makes 64 TLS exchanges.
const MAX_STEPS: u64 = 60_000_000;

fn sock(ip: &str, port: u16) -> SocketAddr {
    SocketAddr::new(ip.parse::<IpAddr>().expect("ip"), port)
}

fn addr(text: &str) -> SocketAddr {
    text.parse().expect("address")
}

fn app() -> Destination {
    Destination {
        scheme: Scheme::Https,
        host: APP.to_owned(),
        port: 443,
    }
}

fn pass_text() -> String {
    format!(
        r#"format = 1
id = "clearance-solve-stop-lab"
name = "clearance solve stop lab"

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
ports = [443]
names = ["{APP}"]
"#
    )
}

/// What the lab browser does once the job's count has stopped the host.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Plan {
    /// Runs the challenge's script: the next request carries the cookie,
    /// and the solve's listener records the clearance.
    Clear,
    /// Asks for the page again, without the cookie, until the solve's
    /// listener refuses.
    Flood,
    /// Asks once, waits out the solve's time budget, and asks again.
    Late,
}

/// One answer the lab browser read from a solve listener.
#[derive(Debug, Clone)]
struct Answer {
    status: u16,
    /// The solve listener's refusal code, when it refused.
    refused: Option<String>,
    body: String,
}

/// A browser for the solve: it opens the solve's listener with the job
/// reference the engine gives the solve, and sends through it.
struct LabBrowser {
    net: VirtualNet,
    ctx: Arc<ConnContext<ScriptedResolver, VirtualNet>>,
    clearances: Clearances,
    plan: Plan,
    /// It read the challenged page and waits for `release`.
    challenged: AtomicBool,
    release: AtomicBool,
    /// Every answer of the solve, in order.
    answers: Mutex<Vec<Answer>>,
    /// The references its solves ran with.
    jobs: Mutex<Vec<JobRef>>,
}

fn cookie_names() -> Arc<BTreeMap<String, BTreeSet<String>>> {
    Arc::new(BTreeMap::from([(
        "cloudflare".to_owned(),
        BTreeSet::from(["teapot_clearance".to_owned()]),
    )]))
}

const fn serve_config() -> ServeConfig {
    ServeConfig {
        max_connections: 8,
        shutdown_grace: Duration::from_secs(1),
        regions: RegionMode::Shared,
    }
}

impl LabBrowser {
    /// A capture for one solve of `request`, as the engine's solver makes.
    fn capture(&self, request: &SolveRequest, capability: CaptureCapability) -> Arc<JobCapture> {
        Arc::new(JobCapture::new(
            self.clearances.clone(),
            cookie_names(),
            request.destination.clone(),
            request.parent,
            request.vendor.clone(),
            self.ctx.clock.monotonic(),
            capability,
        ))
    }

    async fn run(&self, cx: &Cx, request: SolveRequest) -> Result<Solved, SolveError> {
        self.jobs
            .lock()
            .expect("browser jobs")
            .push(request.job.clone());
        let capability = CaptureCapability::issue().expect("solve capability");
        let header = capability.header_value().to_owned();
        let capture = self.capture(&request, capability);
        let listener = JobListener::serve_clearance_solve_on(
            &request.job,
            &self.ctx,
            self.net.listen(addr(SOLVE)),
            serve_config(),
            Arc::clone(&capture),
            None,
        )
        .expect("solve listener");
        let first = self.get(SOLVE, None, &header).await;
        let cookie = js_cookie(&first.body);
        self.note(first);
        self.challenged.store(true, Ordering::Release);
        while !self.release.load(Ordering::Acquire) {
            sleep(cx.now(), Duration::from_millis(5)).await;
        }
        match self.plan {
            Plan::Clear => {
                let answer = self.get(SOLVE, Some(&cookie), &header).await;
                self.note(answer);
            }
            Plan::Flood => {
                for _ in 0..=MAX_REQUESTS {
                    let answer = self.get(SOLVE, None, &header).await;
                    let refused = answer.refused.is_some();
                    self.note(answer);
                    if refused {
                        break;
                    }
                }
            }
            Plan::Late => {
                let answer = self.get(SOLVE, None, &header).await;
                self.note(answer);
                sleep(cx.now(), MAX_TIME).await;
                let answer = self.get(SOLVE, None, &header).await;
                self.note(answer);
            }
        }
        listener.close(cx).await;
        capture.recorded().ok_or(SolveError::NoClearance)
    }

    fn note(&self, answer: Answer) {
        self.answers.lock().expect("browser answers").push(answer);
    }

    fn answers(&self) -> Vec<Answer> {
        self.answers.lock().expect("browser answers").clone()
    }

    /// One request for the challenge page through the listener at `at`,
    /// absolute form, on its own connection, as the browser sends it.
    async fn get(&self, at: &str, cookie: Option<&str>, capability: &str) -> Answer {
        let mut client = self.net.client(addr(at)).expect("browser connection");
        let cookie = cookie.map_or_else(String::new, |value| format!("Cookie: {value}\r\n"));
        let request = format!(
            "GET https://{APP}{CLEARANCE} HTTP/1.1\r\nHost: {APP}\r\nUser-Agent: {UA}\r\nSec-CH-UA: {HINT}\r\n{cookie}X-Teapot-Capture: {capability}\r\nConnection: close\r\n\r\n"
        );
        client.write_all(request.as_bytes()).await.expect("write");
        let mut response = Vec::new();
        let mut buffer = [0_u8; 4096];
        loop {
            match read_some(&mut client, &mut buffer).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    response.extend_from_slice(&buffer[..n]);
                    if response_total(&response).is_some_and(|total| response.len() >= total) {
                        break;
                    }
                }
            }
        }
        let text = String::from_utf8_lossy(&response).into_owned();
        let (head, body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
        let status = head
            .split(' ')
            .nth(1)
            .and_then(|status| status.parse().ok())
            .unwrap_or(0);
        let refused = head.lines().find_map(|line| {
            let (name, value) = line.split_once(':')?;
            name.trim()
                .eq_ignore_ascii_case(REFUSED_HEADER)
                .then(|| value.trim().to_owned())
        });
        Answer {
            status,
            refused,
            body: body.to_owned(),
        }
    }
}

impl Solver for LabBrowser {
    fn solve<'a>(
        &'a self,
        cx: &'a Cx,
        request: SolveRequest,
    ) -> Pin<Box<dyn Future<Output = Result<Solved, SolveError>> + Send + 'a>> {
        Box::pin(self.run(cx, request))
    }
}

fn response_total(response: &[u8]) -> Option<usize> {
    let head = response.windows(4).position(|w| w == b"\r\n\r\n")? + 4;
    let text = std::str::from_utf8(&response[..head]).ok()?;
    let body = text.lines().find_map(|line| {
        let (name, value) = line.split_once(':')?;
        name.eq_ignore_ascii_case("content-length")
            .then(|| value.trim().parse::<usize>().ok())
            .flatten()
    })?;
    head.checked_add(body)
}

fn js_cookie(body: &str) -> String {
    let value = body
        .split("document.cookie='teapot_clearance=")
        .nth(1)
        .and_then(|rest| rest.split(';').next())
        .unwrap_or_else(|| panic!("JavaScript clearance token in {body}"));
    format!("teapot_clearance={value}")
}

/// A job's own send of `path` on the app: no cookie, no User-Agent of its
/// own (a clearance supplies both).
fn replay_send(path: &str, job: &JobRef) -> Replay {
    let mut headers = Headers::default();
    headers.push("Host", APP);
    let raw = format!("GET {path} HTTP/1.1\r\nHost: {APP}\r\n\r\n");
    let request = Request {
        line: Some(RequestLine {
            method: WireBytes::from("GET"),
            target: WireBytes::from(path),
            version: HttpVersion::Http11,
        }),
        headers,
        body: None,
        trailers: None,
        raw_head: WireBytes(raw.into_bytes()),
        anomalies: Vec::new(),
        timing: Timing::starting(time::OffsetDateTime::UNIX_EPOCH),
    };
    let mut send = Replay::replay(
        Message::Request {
            request: Box::new(request),
            body: None,
        },
        app(),
        None,
    );
    send.kind = WorkKind::Job;
    send.job = Some(job.id());
    send
}

/// What one job request came to.
#[derive(Debug)]
enum Worked {
    Sent(Box<SessionSent>),
    /// Not admitted: the reason code.
    Skipped(&'static str),
    /// Not admitted: the job ended.
    Ended,
    /// Admitted, and the send failed (why; read in assertion messages).
    Failed(#[allow(dead_code, reason = "shown through Debug in assertion messages")] String),
}

impl Worked {
    fn sent(&self) -> &SessionSent {
        match self {
            Self::Sent(sent) => sent,
            other => panic!("expected a sent request, got {other:?}"),
        }
    }
}

fn retried(sent: &SessionSent) -> bool {
    sent.replayed
        .hops
        .first()
        .is_some_and(|hop| hop.tags.iter().any(|tag| tag == "retry:clearance"))
}

/// The status of the last hop of `sent`.
fn status(sent: &SessionSent) -> u16 {
    sent.replayed.last().and_then(|hop| hop.status).unwrap_or(0)
}

type Sender = SessionSend<ScriptedResolver, VirtualNet>;

/// One job request to `path`, admitted, sent and reported as a job's
/// worker does.
async fn job_send(cx: &Cx, sender: &Sender, job: &JobRef, path: &str) -> Worked {
    let admission = match job
        .admit(
            cx,
            "bn-14ag job request",
            &RequestTarget::new("https", APP, 443),
        )
        .await
    {
        Ok(admission) => admission,
        Err(AdmitError::Skipped(skipped)) => return Worked::Skipped(skipped.reason),
        Err(AdmitError::Ended(_)) => return Worked::Ended,
    };
    let sent = match sender
        .send(
            cx,
            SessionRequest::new(replay_send(path, job), None)
                .with_options(SendOptions::default().in_job(job.clone())),
        )
        .await
    {
        Ok(sent) => sent,
        Err(error) => return Worked::Failed(error.to_string()),
    };
    admission.sent();
    if !sent.job_block_accounted() {
        job.record_block(APP, sent.blocked());
    }
    Worked::Sent(Box::new(sent))
}

/// Waits on the lab clock until `done()`, at most 10 s of it.
async fn wait_until(cx: &Cx, what: &str, done: impl Fn() -> bool) {
    for _ in 0..2000 {
        if done() {
            return;
        }
        sleep(cx.now(), Duration::from_millis(5)).await;
    }
    panic!("timed out waiting until {what}");
}

/// What a scenario drives.
struct Ctl {
    jobs: Jobs,
    sender: Sender,
    browser: Arc<LabBrowser>,
}

/// What [`count_stop_mid_solve`] saw.
#[derive(Debug)]
struct Seen {
    /// The two answers that reached the count.
    counted: Vec<Worked>,
    /// The count stopped the host before the browser went on.
    stopped_mid_solve: bool,
    owner: Worked,
    /// A job request after the owner's send ended.
    later: Worked,
    /// With `stale`: a request through a solve listener opened, after the
    /// solve ended, with the reference that solve ran with.
    stale: Option<Answer>,
    /// The job's blocked-answer count at the end.
    blocked: u64,
}

/// The job's owner request is challenged and starts the solve; while the
/// browser waits after the challenge, two counted answers reach
/// `host-limit`; then the browser goes on with its plan. With `stale`, a
/// request of the ended solve's generation is sent after it.
async fn count_stop_mid_solve(cx: Cx, ctl: Ctl, stale: bool) -> Seen {
    let Ctl {
        jobs,
        sender,
        browser,
    } = ctl;
    let handle = jobs
        .start(
            &cx,
            JobSpec::new("scan", json!({}))
                .max_requests(200)
                .concurrency(2)
                .solve(),
        )
        .await
        .expect("job starts");
    let job = handle.job_ref();
    let mut owner = {
        let (sender, job) = (sender.clone(), job.clone());
        cx.spawn(
            move |task_cx: Cx| async move { job_send(&task_cx, &sender, &job, CLEARANCE).await },
        )
        .expect("spawn owner")
    };
    wait_until(&cx, "the solve browser read the challenge", || {
        browser.challenged.load(Ordering::Acquire)
    })
    .await;
    let mut counted = Vec::new();
    for _ in 0..2 {
        counted.push(job_send(&cx, &sender, &job, FINGERPRINT).await);
    }
    let stopped_mid_solve = job.host_stopped(APP);
    browser.release.store(true, Ordering::Release);
    let owner = owner.join(&cx).await.expect("owner task");
    let later = job_send(&cx, &sender, &job, CLEARANCE).await;
    let stale = if stale {
        let ran_with = browser.jobs.lock().expect("browser jobs")[0].clone();
        let capability = CaptureCapability::issue().expect("capability");
        let header = capability.header_value().to_owned();
        let request = SolveRequest {
            job: ran_with.clone(),
            url: format!("https://{APP}{CLEARANCE}"),
            destination: app(),
            parent: None,
            vendor: "cloudflare".to_owned(),
            headed: false,
        };
        let listener = JobListener::serve_clearance_solve_on(
            &ran_with,
            &browser.ctx,
            browser.net.listen(addr(LATER)),
            serve_config(),
            browser.capture(&request, capability),
            None,
        )
        .expect("a second solve listener");
        let answer = browser.get(LATER, None, &header).await;
        listener.close(&cx).await;
        Some(answer)
    } else {
        None
    };
    let blocked = job.counters().blocked;
    drop(job);
    let _ = handle.finish(json!({}));
    jobs.shutdown("bn-14ag scenario complete");
    Seen {
        counted,
        stopped_mid_solve,
        owner,
        later,
        stale,
        blocked,
    }
}

/// What [`another_job_during_a_solve`] saw.
#[derive(Debug)]
struct SeenOther {
    owner: Worked,
    /// Job B's request for the same URL, challenged while A's solve ran.
    other: Worked,
    /// B's blocked answers while A's solve still ran.
    other_blocked_mid_solve: u64,
    /// B's request was over while A's solve still ran.
    other_done_mid_solve: bool,
    other_stopped: bool,
    /// B's next request, after A's solve.
    other_later: Worked,
}

/// Job A's request starts the solve. While its browser waits after the
/// challenge, job B, with the same solve parameters, asks for the same
/// URL and is challenged too.
async fn another_job_during_a_solve(cx: Cx, ctl: Ctl) -> SeenOther {
    let Ctl {
        jobs,
        sender,
        browser,
    } = ctl;
    let spec = || {
        JobSpec::new("scan", json!({}))
            .max_requests(20)
            .concurrency(2)
            .solve()
    };
    let a = jobs.start(&cx, spec()).await.expect("job A starts");
    let b = jobs.start(&cx, spec()).await.expect("job B starts");
    let (job_a, job_b) = (a.job_ref(), b.job_ref());
    let mut owner = {
        let (sender, job) = (sender.clone(), job_a.clone());
        cx.spawn(
            move |task_cx: Cx| async move { job_send(&task_cx, &sender, &job, CLEARANCE).await },
        )
        .expect("spawn owner")
    };
    wait_until(&cx, "the solve browser read the challenge", || {
        browser.challenged.load(Ordering::Acquire)
    })
    .await;
    let done = Arc::new(AtomicBool::new(false));
    let mut other = {
        let (sender, job, done) = (sender.clone(), job_b.clone(), Arc::clone(&done));
        cx.spawn(move |task_cx: Cx| async move {
            let worked = job_send(&task_cx, &sender, &job, CLEARANCE).await;
            done.store(true, Ordering::Release);
            worked
        })
        .expect("spawn job B's request")
    };
    wait_until(&cx, "job B's answer is counted", || {
        job_b.counters().blocked > 0
    })
    .await;
    // Long enough for B's request to end, had it not waited for the solve.
    sleep(cx.now(), Duration::from_millis(500)).await;
    let other_blocked_mid_solve = job_b.counters().blocked;
    let other_done_mid_solve = done.load(Ordering::Acquire);
    browser.release.store(true, Ordering::Release);
    let owner = owner.join(&cx).await.expect("owner task");
    let other = other.join(&cx).await.expect("job B's task");
    let other_stopped = job_b.host_stopped(APP);
    let other_later = job_send(&cx, &sender, &job_b, CLEARANCE).await;
    drop((job_a, job_b));
    let _ = a.finish(json!({}));
    let _ = b.finish(json!({}));
    jobs.shutdown("bn-14ag other-job scenario complete");
    SeenOther {
        owner,
        other,
        other_blocked_mid_solve,
        other_done_mid_solve,
        other_stopped,
        other_later,
    }
}

fn identity() -> EgressIdentity {
    EgressIdentity::direct(
        TransportGeneration::parse("00000000000000000000000000000001").expect("generation"),
        UpstreamBackend::Native,
    )
}

/// What the testbed read.
#[derive(Debug)]
struct Read {
    /// Every request.
    total: u64,
    /// `METHOD target` of each (the first 64 of each connection).
    targets: Vec<String>,
}

/// Runs `scenario` against the testbed at `APP`, with a lab browser that
/// follows `plan`. Returns what the scenario returned, the browser's
/// answers, and what the testbed read.
#[allow(
    clippy::too_many_lines,
    reason = "the testbed, the job engine, the sender and the solve context are built and torn down together"
)]
fn run<T, F, Fut>(seed: u64, plan: Plan, scenario: F) -> (T, Vec<Answer>, Read)
where
    T: Send + 'static,
    F: FnOnce(Cx, Ctl) -> Fut + Send + 'static,
    Fut: Future<Output = T> + Send + 'static,
{
    let clock = LabClock::default().shared();
    let pki = LabPki::new(seed, clock.clone()).expect("origin pki");
    let root = pki.root().cert_der().to_vec();
    let mut app_tls = pki.server_config(APP, Variant::Valid).expect("app tls");
    app_tls.alpn_protocols = vec![b"http/1.1".to_vec()];
    let acceptor = asupersync::tls::TlsAcceptor::new(app_tls);
    let net = VirtualNet::new();
    let resolver = || {
        Arc::new(ScriptedResolver::new().script(
            APP,
            [Step::answer([APP_IP.parse::<IpAddr>().expect("app ip")])],
        ))
    };
    let clearances = Clearances::memory(clock.clone());
    clearances.bind_egress_provider(Arc::new(FixedEgress::new(identity())));

    let dir = tempfile::tempdir().expect("dir");
    let pass_path = dir.path().join("engagement.pass.toml");
    std::fs::write(&pass_path, pass_text()).expect("write pass");
    std::fs::set_permissions(&pass_path, std::fs::Permissions::from_mode(0o600))
        .expect("pass mode");
    let gate = load::open(
        Some(&PassLocation {
            path: pass_path,
            source: PassSource::Flag,
        }),
        GateSettings {
            relay: RelayPolicy::Block,
            required: true,
        },
        clock.clone(),
    );
    let mut scope = Scope::default();
    assert_eq!(
        scope.add(ScopeEntry::parse(APP).expect("scope entry")),
        Ok(true)
    );
    gate.scope().replace(scope);
    let recorder = Recorder::new();
    let origin_recorder = recorder.clone();

    let lab_net = net;
    let (out, answers) = Lab::new("m6-clearance-solve-stop")
        .workers(2)
        .max_steps(MAX_STEPS)
        .run(seed, move |cx| async move {
            let _dir = dir;
            let net = lab_net;
            let peers = net.start(&cx).expect("peers");
            let origin_listener = net.listen(sock(APP_IP, 443));
            let mut origin = cx
                .spawn(move |scx| async move {
                    name_task(&scx, "testbed-tls");
                    teapot_testbed::server::serve(
                        scx,
                        origin_listener,
                        Some(acceptor),
                        origin_recorder,
                    )
                    .await;
                })
                .expect("spawn origin");

            let settings = ConnSettings {
                upstream_timeout: Duration::from_secs(9),
                ..ConnSettings::new(Duration::from_secs(5), Duration::from_secs(30))
            };
            let upstream_tls = || {
                UpstreamTls::new(clock.clone(), &TrustSettings::only(vec![root.clone()]))
                    .expect("upstream tls")
            };
            // The context the solve's listener is opened from: it relays to
            // the app and classifies its answers, as the engine's does.
            let mut solve_ctx =
                ConnContext::new(clock.clone(), resolver(), Arc::new(net.clone()), settings)
                    .with_relay(RelayParts {
                        tls: Some(upstream_tls()),
                        ..RelayParts::new(Arc::new(gate.clone()), vec![addr(SOLVE), addr(LATER)])
                    });
            solve_ctx.streaming.stages = Stages::new(vec![(
                StageSlot::Classify,
                Arc::new(ChallengeStage::new(Challenges::bundled(
                    ChallengeConfig::default(),
                ))) as Arc<dyn Stage>,
            )]);

            let stop = StopController::new(gate.clone(), clock.clone());
            let window = || {
                Window::new(
                    gate.clone(),
                    stop.clone(),
                    clock.clone(),
                    RequestTime::default(),
                )
            };
            let jobs = Jobs::new(JobsParts {
                stop: stop.clone(),
                window: window(),
                allocator: Allocator::off(),
                clock: clock.clone(),
                gate: gate.clone(),
                scope: gate.scope().clone(),
                instance: "bn-14ag-lab".to_owned(),
                limits: JobLimits::default(),
                records: MemoryRecords::new() as Arc<dyn JobRecords>,
                challenge_host_limit: 3,
                challenge_solve: true,
            });
            let connector = RelayParts {
                tls: Some(upstream_tls()),
                ..RelayParts::new(Arc::new(gate.clone()), Vec::new())
            }
            .connector(&clock, &resolver(), &Arc::new(net.clone()), &settings);
            let client = ReplayClient::new(ReplayParts {
                connector: Arc::new(connector),
                gate: gate.clone(),
                window: window(),
                allocator: Allocator::off(),
                capture: None,
                bus: EventBus::new(BusConfig::default(), Counters::shared()),
                clock: clock.clone(),
                settings: ReplaySettings::new(RequestTime::default()),
            });
            let browser = Arc::new(LabBrowser {
                net: net.clone(),
                ctx: Arc::new(solve_ctx),
                clearances: clearances.clone(),
                plan,
                challenged: AtomicBool::new(false),
                release: AtomicBool::new(false),
                answers: Mutex::new(Vec::new()),
                jobs: Mutex::new(Vec::new()),
            });
            let sender =
                SessionSend::new(client, Sessions::new(clock.clone())).with_clearances(clearances);
            sender.attach_clearance_solver(Arc::clone(&browser) as Arc<dyn Solver>);
            let ctl = Ctl {
                jobs,
                sender,
                browser: Arc::clone(&browser),
            };
            let out = scenario(cx.clone(), ctl).await;
            sleep(cx.now(), Duration::from_millis(50)).await;
            peers.stop(&cx).await;
            origin.abort();
            let _ = origin.join(&cx).await;
            (out, browser.answers())
        })
        .output;
    let targets = recorder
        .connections()
        .into_iter()
        .flat_map(|connection| connection.targets)
        .collect();
    let read = Read {
        total: recorder.request_count(),
        targets,
    };
    (out, answers, read)
}

impl Read {
    fn of(&self, path: &str) -> usize {
        self.targets
            .iter()
            .filter(|target| target.as_str() == format!("GET {path}"))
            .count()
    }
}

/// The two answers to the other URL were Akamai challenges, counted.
fn assert_counted(seen: &Seen) {
    for worked in &seen.counted {
        let sent = worked.sent();
        assert!(
            matches!(
                sent.blocked(),
                Some(teapot_engine::challenge::Blocked::Challenge { vendor, .. }) if vendor == "akamai"
            ),
            "{worked:?}"
        );
        assert!(!retried(sent), "no solve settles them: {worked:?}");
    }
    assert!(
        seen.stopped_mid_solve,
        "the owner's answer and the two others reached host-limit while the solve ran"
    );
}

/// bn-14ag: the count stops the host while the solve runs. The browser's
/// next request, which carries the challenge's cookie, is still the
/// solve's: it reaches the app, the clearance is recorded, and the solve's
/// one retry is sent and answered. The stopped job sends nothing else.
/// Before the fix the job's host check skipped the browser's request, so
/// the solve recorded nothing and failed.
#[test]
fn a_count_stop_mid_solve_lets_the_solve_complete_and_the_job_sends_nothing_else() {
    let (seen, answers, read) = run(14, Plan::Clear, |cx, ctl| {
        count_stop_mid_solve(cx, ctl, false)
    });
    assert_counted(&seen);
    assert_eq!(answers.len(), 2, "{answers:?}");
    assert_eq!(answers[0].status, 403, "the challenge: {answers:?}");
    assert_eq!(answers[0].refused, None, "{answers:?}");
    assert_eq!(
        (answers[1].status, answers[1].refused.as_deref()),
        (200, None),
        "the browser's request after the count stop reached the app and passed: {answers:?}"
    );
    let owner = seen.owner.sent();
    assert!(
        retried(owner),
        "the solve's retry was sent: {:?}",
        seen.owner
    );
    assert_eq!(status(owner), 200, "with the clearance: {:?}", seen.owner);
    assert!(
        matches!(seen.later, Worked::Skipped(HOST_BLOCKED)),
        "{:?}",
        seen.later
    );
    assert_eq!(seen.blocked, 3, "three counted blocked answers");
    // The owner, its retry and the browser's two requests; the two others.
    assert_eq!(read.of(CLEARANCE), 4, "{read:?}");
    assert_eq!(read.of(FINGERPRINT), 2, "{read:?}");
    assert_eq!(read.total, 6, "nothing else: {read:?}");
}

/// bn-14ag: what lets the browser's request past the count stop is the
/// identity of the job's open solve generation, which the engine gives the
/// solve's own reference. The same reference, once that solve ended (its
/// generation closed), opens a second solve listener: its request is the
/// browser's in every way but the generation, and it is stopped.
#[test]
fn a_solve_request_of_a_closed_generation_is_stopped() {
    let (seen, answers, read) = run(15, Plan::Clear, |cx, ctl| {
        count_stop_mid_solve(cx, ctl, true)
    });
    assert_counted(&seen);
    assert_eq!(
        answers.get(1).map(|a| (a.status, a.refused.clone())),
        Some((200, None)),
        "the open generation's request passed the count stop: {answers:?}"
    );
    let stale = seen
        .stale
        .as_ref()
        .expect("the closed generation's request");
    assert_eq!(stale.status, 403, "{stale:?}");
    assert_eq!(stale.refused.as_deref(), Some(HOST_BLOCKED), "{stale:?}");
    assert_eq!(
        read.total, 6,
        "the stopped request reached nothing: {read:?}"
    );
}

/// bn-14ag (the bound): past a count stop the solve's browser gets no more
/// than its own request budget. Its every attempt, the challenged page
/// included, spends one of [`MAX_REQUESTS`]; after the count stop the rest
/// reach the app, and the next one is refused for the solve's budget. The
/// solve then fails, so no retry is sent and the job sends nothing more.
#[test]
fn past_a_count_stop_the_solve_browser_gets_at_most_its_request_budget() {
    let (seen, answers, read) = run(16, Plan::Flood, |cx, ctl| {
        count_stop_mid_solve(cx, ctl, false)
    });
    assert_counted(&seen);
    let budget = usize::try_from(MAX_REQUESTS).expect("budget");
    let reached = answers.iter().filter(|a| a.refused.is_none()).count();
    assert_eq!(reached, budget, "{answers:?}");
    let last = answers.last().expect("the refused attempt");
    assert_eq!(
        last.refused.as_deref(),
        Some(SOLVE_REQUEST_BUDGET),
        "{last:?}"
    );
    assert_eq!(answers.len(), budget + 1);
    let owner = seen.owner.sent();
    assert!(
        !retried(owner),
        "a failed solve sends no retry: {:?}",
        seen.owner
    );
    assert!(
        matches!(seen.later, Worked::Skipped(HOST_BLOCKED)),
        "{:?}",
        seen.later
    );
    // The owner and the browser's attempts; the two counted answers.
    assert_eq!(read.of(FINGERPRINT), 2, "{read:?}");
    assert_eq!(read.total, MAX_REQUESTS + 3, "{read:?}");
}

/// bn-14ag (the bound): past a count stop the solve's browser gets no more
/// than its own time budget. A request right after the stop reaches the
/// app; one after [`MAX_TIME`] on the lab clock is refused for the solve's
/// time budget, and the solve fails.
#[test]
fn past_a_count_stop_the_solve_browser_gets_at_most_its_time_budget() {
    let (seen, answers, read) = run(17, Plan::Late, |cx, ctl| {
        count_stop_mid_solve(cx, ctl, false)
    });
    assert_counted(&seen);
    assert_eq!(answers.len(), 3, "{answers:?}");
    assert_eq!(answers[1].refused, None, "within the budget: {answers:?}");
    assert_eq!(
        answers[2].refused.as_deref(),
        Some(SOLVE_TIME_BUDGET),
        "after it: {answers:?}"
    );
    assert!(!retried(seen.owner.sent()), "{:?}", seen.owner);
    assert!(
        matches!(seen.later, Worked::Skipped(HOST_BLOCKED)),
        "{:?}",
        seen.later
    );
    assert_eq!(read.of(CLEARANCE), 3, "{read:?}");
    assert_eq!(read.total, 5, "{read:?}");
}

/// bn-14ag (pins bn-cke4's rule, unchanged from main): an answer of another
/// job with the same solve parameters, challenged while a solve runs, is
/// counted toward its own job's `host-limit` at once, and that job's
/// request still waits for the running solve as a waiter. It is counted
/// because the solve sends no retry for it: its blocked answer stands. It
/// waits so the host gets one solve browser, and that job's next request
/// presents the clearance the solve recorded. Its traffic never runs as the
/// solve's: only the owner's browser carries the solve's identity.
#[test]
fn another_jobs_same_parameter_answer_is_counted_and_waits_for_the_running_solve() {
    let (seen, answers, read) = run(18, Plan::Clear, another_job_during_a_solve);
    assert_eq!(seen.other_blocked_mid_solve, 1, "counted at once: {seen:?}");
    assert!(
        !seen.other_done_mid_solve,
        "it waited for the running solve: {seen:?}"
    );
    assert_eq!(answers.len(), 2, "one solve browser: {answers:?}");
    let owner = seen.owner.sent();
    assert!(retried(owner) && status(owner) == 200, "{:?}", seen.owner);
    let other = seen.other.sent();
    assert!(
        other.blocked().is_some() && !retried(other),
        "no retry for the other job: its answer stands: {:?}",
        seen.other
    );
    assert!(!seen.other_stopped, "one answer is under host-limit 3");
    let later = seen.other_later.sent();
    assert!(
        later.blocked().is_none() && status(later) == 200 && !retried(later),
        "the other job's next request presents the solve's clearance: {:?}",
        seen.other_later
    );
    // A's request and retry, B's two, the browser's two.
    assert_eq!(read.of(CLEARANCE), 6, "{read:?}");
    assert_eq!(read.total, 6, "{read:?}");
}
