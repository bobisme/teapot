//! Lab tests of the probe-first stage (`teapot_engine::scan::probe`).
//! Owner: bn-2x8g (M5, notes/m5-layout.md).
//!
//! The target is the testbed's `/app/` application on the virtual network.
//! Every send goes through a job's `admit()` and `SessionSend` over the
//! replay client as the engine builds it (a real pass file with a ceiling,
//! so units are counted; the window; a metered allocator; the bundled
//! challenge signatures); capture is off. What the testbed received is read
//! from its own counters, at the peer.
//!
//! - `a_reflecting_parameter_reports_its_html_context`: `q` of the planted
//!   XSS pages reflects in HTML text, a double-quoted attribute and a
//!   single-quoted script string, with the characters each page leaves raw;
//!   the `page` parameter beside it is silent.
//! - `a_silent_parameter_skips_heavy_payloads_in_standard_and_gets_them_in_thorough`:
//!   the planner's gated work and `payloads_go` over the probe results; the
//!   stage sends exactly what the estimate counts for baselines and probes.
//! - `a_challenged_parameter_is_blocked_not_changes`: a probe whose value
//!   makes the page challenge is `blocked`, not `changes`, and nothing more
//!   is sent there.
//! - `a_refused_endpoint_costs_nothing`: out of scope, no unit, no byte.
//! - `a_hostile_answer_is_bounded`: a decompression bomb and an echo of the
//!   whole request head are judged within the stage's bounds.
//!
//! The testbed's state is one per process: these tests take the same turn
//! as `testbed_spa.rs` (which resets it).

use std::fmt::Write as _;
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use asupersync::Cx;
use hallpass::StateDir;
use serde_json::json;
use teapot_core::flow::{
    Destination, FlowId, Headers, HttpVersion, Request, RequestLine, Scheme, Timing, WireBytes,
};
use teapot_core::points::spec::{Spec, select};
use teapot_core::points::write::{Markers, Weave};
use teapot_core::points::{Options as PointOptions, Parts, Point, PointId, extract};
use teapot_core::scan::{
    CheckSpec, FlowInput, FlowMeta, Options as PlanOptions, Payloads, Profile, ScanPlan,
};
use teapot_core::scope::{Scope, ScopeEntry};
use teapot_core::shape::{Input, Shape};
use teapot_engine::allocator::{Allocator, COUNTER, SpendOn, StateDirSpender};
use teapot_engine::capture::bus::{BusConfig, EventBus};
use teapot_engine::challenge::Challenges;
use teapot_engine::clock::SharedClock;
use teapot_engine::dispatch::ConnSettings;
use teapot_engine::gate::load::{self, PassLocation, PassSource};
use teapot_engine::gate::window::{RequestTime, Window};
use teapot_engine::gate::{Gate, GateSettings, RelayPolicy};
use teapot_engine::jobs::{JobSpec, Jobs, JobsParts, MemoryRecords};
use teapot_engine::obs::counters::Counters;
use teapot_engine::relay::http1::RelayParts;
use teapot_engine::replay::{Message, ReplayClient, ReplayParts, ReplaySettings, Send as Replay};
use teapot_engine::scan::probe::{
    self, Context, Endpoint, EndpointProbes, Env, Interrupted, PROBES, Probe, StageCounts,
    payloads_go,
};
use teapot_engine::sessions::{SessionRequest, SessionSend, Sessions};
use teapot_engine::stop::StopController;
use teapot_lab::clock::LabClock;
use teapot_lab::driver::{Lab, name_task};
use teapot_lab::resolver::{ScriptedResolver, Step};
use teapot_lab::vnet::VirtualNet;
use teapot_store::config::challenge::ChallengeConfig;
use teapot_store::config::jobs::JobLimits;
use teapot_testbed::endpoints::app::state;

const APP: &str = "app.example.test";
const APP_IP: &str = "192.0.2.10";
const UNTIL: &str = "2030-01-01T01:00:00Z";
const CEILING: u64 = 500;
const MAX_STEPS: u64 = 40_000_000;
/// The marker seed: fixed, so a run is the same every time.
const SEED: u64 = 0x7ea0_7ea0_0000_2828;
/// Baseline samples per endpoint (the planner's default).
const SAMPLES: u32 = teapot_core::scan::BASELINE_REQUESTS;
/// The challenge page's default count of challenged requests per client.
const CHALLENGED: usize = 3;

const TIME: RequestTime = RequestTime {
    connect: Duration::from_secs(5),
    head: Duration::from_secs(10),
    body_idle: Duration::from_secs(10),
};

fn sock(ip: &str, port: u16) -> SocketAddr {
    SocketAddr::new(ip.parse::<IpAddr>().expect("ip"), port)
}

fn pass_text() -> String {
    let mut text = format!(
        r#"format = 1
id = "scan-probe-lab"
name = "scan probe lab"

[approval]
owner = "Owner"
reference = "lab"
operator = "tester"
valid_from = "2029-12-31T00:00:00Z"
valid_until = "{UNTIL}"
revoked = false

[[destination]]
label = "app"
address = "{APP_IP}"
protocol = "tcp"
ports = 80
"#
    );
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
    assert_eq!(scope.add(ScopeEntry::parse(APP).expect("entry")), Ok(true));
    gate.scope().replace(scope);
    gate
}

type Sender = SessionSend<ScriptedResolver, VirtualNet>;

#[derive(Clone)]
struct Ctl {
    sender: Sender,
    jobs: Jobs,
    challenges: Challenges,
}

struct Ran<T> {
    out: T,
    /// Units used (the ceiling less what the allocator can still send).
    units: u64,
}

/// Runs `scenario` against the testbed at the app's address.
fn run<T, F, Fut>(seed: u64, scenario: F) -> Ran<T>
where
    T: std::marker::Send + 'static,
    F: FnOnce(Cx, Ctl) -> Fut + std::marker::Send + 'static,
    Fut: Future<Output = T> + std::marker::Send + 'static,
{
    let _turn = crate::testbed_spa::turn();
    let net = VirtualNet::new();
    let ip = |s: &str| [s.parse::<IpAddr>().expect("ip")];
    let resolver = ScriptedResolver::new().script(APP, [Step::answer(ip(APP_IP))]);
    let dir = tempfile::tempdir().expect("tempdir");
    let clock = LabClock::default().shared();
    let gate = gate(dir.path(), &clock);
    let state_dir = StateDir::new(dir.path().join("state").join("hallpass"));
    let sessions = Sessions::new(clock.clone());
    let lab =
        Lab::new("scan-probe")
            .workers(2)
            .max_steps(MAX_STEPS)
            .run(seed, move |cx| async move {
                let peers = net.start(&cx).expect("peers");
                let listener = net.listen(sock(APP_IP, 80));
                let mut testbed = cx
                    .spawn(move |scx| async move {
                        name_task(&scx, "testbed");
                        teapot_testbed::server::serve(
                            scx,
                            listener,
                            None,
                            teapot_testbed::server::Recorder::new(),
                        )
                        .await;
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
                let records = MemoryRecords::new();
                let jobs = Jobs::new(JobsParts {
                    stop: stop.clone(),
                    window: window.clone(),
                    allocator: allocator.clone(),
                    clock: clock.clone(),
                    gate: gate.clone(),
                    scope: gate.scope().clone(),
                    instance: "lab".to_owned(),
                    limits: JobLimits::default(),
                    records: Arc::clone(&records) as _,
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
                let challenges = Challenges::bundled(ChallengeConfig::default());
                let client = ReplayClient::new(ReplayParts {
                    connector: Arc::new(connector),
                    gate: gate.clone(),
                    window,
                    allocator,
                    capture: None,
                    bus: EventBus::new(BusConfig::default(), Counters::shared()),
                    clock,
                    settings: ReplaySettings::new(TIME),
                })
                .with_challenges(challenges.clone());
                let sender = SessionSend::new(client, sessions);
                let ctl = Ctl {
                    sender: sender.clone(),
                    jobs,
                    challenges,
                };
                let out = scenario(cx.clone(), ctl).await;
                drop(sender);
                testbed.abort();
                let _ = testbed.join(&cx).await;
                peers.stop(&cx).await;
                (out, CEILING - units.left().expect("metered"))
            });
    let (out, units) = lab.output;
    drop(dir);
    Ran { out, units }
}

// ---- requests -------------------------------------------------------------------------

fn get(host: &str, target: &str) -> Request {
    let mut headers = Headers::default();
    headers.push("Host", host);
    headers.push("Accept", "*/*");
    Request {
        line: Some(RequestLine {
            method: WireBytes::from("GET"),
            target: WireBytes::from(target),
            version: HttpVersion::Http11,
        }),
        headers,
        body: None,
        trailers: None,
        raw_head: WireBytes(Vec::new()),
        anomalies: Vec::new(),
        timing: Timing::starting(
            time::OffsetDateTime::from_unix_timestamp(1_790_000_000).expect("a time"),
        ),
    }
}

fn destination(host: &str) -> Destination {
    Destination {
        scheme: Scheme::Http,
        host: host.to_owned(),
        port: 80,
    }
}

/// The query points of `request` (`class:query`, as the lead's seam says).
fn query_points(points: &[Point]) -> Vec<&Point> {
    let spec = Spec::parse("class:query").expect("spec");
    select(points, &[spec], 64).expect("query points")
}

/// The stage at `target` on `host`, in a fresh `scan` job, for its query
/// points.
async fn stage(cx: &Cx, ctl: &Ctl, host: &str, target: &str) -> EndpointProbes {
    let handle = ctl
        .jobs
        .start(cx, JobSpec::new("scan", json!({})).max_requests(200))
        .await
        .expect("job");
    let job = handle.job_ref();
    let request = get(host, target);
    let points = extract(&Parts::of(&request, b""), &PointOptions::default()).points;
    let chosen = query_points(&points);
    let dest = destination(host);
    let listed = format!("GET {}", target.split('?').next().unwrap_or(target));
    let endpoint = Endpoint {
        flow: FlowId(1),
        request: &request,
        stored_body: None,
        body: b"",
        points: &points,
        destination: &dest,
        listed: &listed,
        fresh: None,
    };
    let env = Env {
        sender: &ctl.sender,
        matcher: ctl.challenges.matcher(),
        session: None,
    };
    let mut markers = Markers::new(SEED, Weave::Alone);
    let out = probe::run(cx, &env, &job, &endpoint, &chosen, SAMPLES, &mut markers).await;
    let _ = handle.finish(json!({}));
    out
}

fn named<'a>(probes: &'a EndpointProbes, name: &str) -> &'a Probe {
    probes
        .probes
        .iter()
        .find(|p| p.point.as_str() == format!("p1:query:{name}"))
        .unwrap_or_else(|| panic!("no probe of {name}: {probes:#?}"))
}

/// Requests the planted active section received.
fn vuln_requests() -> u64 {
    state::counter("vuln_requests")
}

// ---- reflection -------------------------------------------------------------------------

#[test]
fn a_reflecting_parameter_reports_its_html_context() {
    let ran = run(1, |cx, ctl| async move {
        let html = stage(&cx, &ctl, APP, "/app/vuln/xss/html?q=tea&page=1").await;
        let attr = stage(&cx, &ctl, APP, "/app/vuln/xss/attr?q=tea").await;
        let script = stage(&cx, &ctl, APP, "/app/vuln/xss/script?q=tea").await;
        let safe = stage(&cx, &ctl, APP, "/app/vuln/xss/safe-html?q=tea").await;
        (html, attr, script, safe, vuln_requests())
    });
    let (html, attr, script, safe, at_peer) = ran.out;

    let q = named(&html, "q");
    assert_eq!(q.reflects, [Context::HtmlText], "{q:#?}");
    assert_eq!(q.unescaped, ["'", "\"", "<", ">"], "{q:#?}");
    assert!(
        !q.changes && !q.errors && !q.blocked,
        "a reflection alone is not a change: {q:#?}"
    );
    assert_eq!(q.sent, PROBES);
    let page = named(&html, "page");
    assert!(page.silent(), "{page:#?}");
    assert!(page.reflects.is_empty() && page.seen.is_empty());

    let q = named(&attr, "q");
    assert_eq!(q.reflects, [Context::HtmlAttrDouble], "{q:#?}");
    assert_eq!(q.unescaped, ["'", "\""], "the page escapes < and >: {q:#?}");

    let q = named(&script, "q");
    assert_eq!(q.reflects, [Context::ScriptStringSingle], "{q:#?}");
    assert_eq!(q.unescaped, ["'", "\""], "{q:#?}");

    // The escaping control still reflects (the marker is plain letters and
    // digits), and lets none of the four through.
    let q = named(&safe, "q");
    assert_eq!(q.reflects, [Context::HtmlText], "{q:#?}");
    assert!(q.unescaped.is_empty(), "{q:#?}");
    assert!(!q.changes, "{q:#?}");

    // Every request is a unit and reached the peer: a baseline of three per
    // endpoint and three probes per point.
    let expected = 4 * u64::from(SAMPLES) + 5 * u64::from(PROBES);
    let sent: u64 = [&html, &attr, &script, &safe].iter().map(|e| e.sent).sum();
    assert_eq!(sent, expected);
    assert_eq!(at_peer, expected);
    assert_eq!(ran.units, expected);
    // The result is plain JSON with the contexts as codes (ctx.point).
    let json = serde_json::to_value(named(&html, "q")).expect("json");
    assert_eq!(json["reflects"], json!(["html-text"]));
    assert_eq!(json["changes"], json!(false));
}

// ---- gating ---------------------------------------------------------------------------

fn plan_of(request: &Request, profile: Profile) -> ScanPlan {
    let target = request
        .line
        .as_ref()
        .map(|l| l.target.0.clone())
        .expect("line");
    let mut parts = target.splitn(2, |&b| b == b'?');
    let path = parts.next().unwrap_or_default();
    let query = parts.next();
    let shape = Shape::of(&Input {
        method: b"GET",
        scheme: "http",
        host: APP,
        port: 80,
        path,
        query,
        content_type: None,
        body: b"",
        headers: None,
    });
    let flow = FlowInput {
        meta: FlowMeta {
            id: 1,
            shape,
            answered: true,
            in_scope: true,
            session: None,
            name_restricted: false,
            error_answer: false,
            send_dir: None,
            send_context: None,
        },
        extraction: extract(&Parts::of(request, b""), &PointOptions::default()),
    };
    let mut heavy = CheckSpec::new("lab.heavy", Payloads::flat(40));
    heavy.needs_reaction = true;
    ScanPlan::build(
        &[flow],
        &[heavy],
        &PlanOptions {
            profile,
            points: Some(vec![teapot_core::points::PointClass::Query]),
            ..PlanOptions::default()
        },
    )
}

#[test]
fn a_silent_parameter_skips_heavy_payloads_in_standard_and_gets_them_in_thorough() {
    const TARGET: &str = "/app/vuln/xss/html?q=tea&page=1";
    let ran = run(2, |cx, ctl| async move {
        let probes = stage(&cx, &ctl, APP, TARGET).await;
        (probes, vuln_requests())
    });
    let (probes, at_peer) = ran.out;
    let request = get(APP, TARGET);
    let q: PointId = "p1:query:q".parse().expect("id");
    let page: PointId = "p1:query:page".parse().expect("id");

    let mut goes = Vec::new();
    for profile in [Profile::Standard, Profile::Thorough] {
        let plan = plan_of(&request, profile);
        // The stage sent exactly what the estimate counts for baselines and
        // probes when nothing but `q` reacts (the probes are not gated).
        let stages = plan.estimate().stages;
        assert_eq!(
            stages.baselines.exact_if_silent + stages.probes.exact_if_silent,
            probes.sent,
            "{profile}"
        );
        let mut counts = StageCounts::default();
        let gated = |id: &PointId| {
            plan.work()
                .any(|w| w.gated && w.point.is_some_and(|p| &p.id == id))
        };
        counts.add_endpoint(&probes, gated);
        for work in plan.work() {
            let point = work.point.expect("a point check");
            goes.push((
                profile,
                point.id.clone(),
                payloads_go(work.gated, probes.probe(&point.id)),
            ));
        }
        let skipped = u64::from(profile == Profile::Standard);
        assert_eq!(counts.skipped_silent, skipped, "{profile}: {counts:?}");
        // What the scan job puts in its result (bn-8gw9).
        let json = serde_json::to_value(counts).expect("json");
        assert_eq!(json["skipped_silent"], json!(skipped), "{json}");
        assert_eq!((counts.points, counts.reacted, counts.silent), (2, 1, 1));
        assert_eq!(counts.requests, probes.sent);
    }
    assert_eq!(
        goes,
        [
            (Profile::Standard, q.clone(), true),
            (Profile::Standard, page.clone(), false),
            (Profile::Thorough, q, true),
            (Profile::Thorough, page, true),
        ]
    );
    assert_eq!(at_peer, probes.sent);
    assert_eq!(ran.units, probes.sent);
}

// ---- challenges -----------------------------------------------------------------------

#[test]
fn a_challenged_parameter_is_blocked_not_changes() {
    let ran = run(3, |cx, ctl| async move {
        // Client `warm` is past its challenges, so its page is the baseline.
        for _ in 0..CHALLENGED {
            let mut send = Replay::replay(
                Message::Request {
                    request: Box::new(get(APP, "/app/challenge?client=warm")),
                    body: None,
                },
                destination(APP),
                None,
            );
            send.keep_answer = true;
            Box::pin(ctl.sender.send(&cx, SessionRequest::new(send, None)))
                .await
                .expect("warm up");
        }
        let served = state::counter("challenge_served");
        let probes = stage(&cx, &ctl, APP, "/app/challenge?client=warm").await;
        (probes, served, state::counter("challenge_served"))
    });
    let (probes, warmed, served) = ran.out;
    assert_eq!(warmed, CHALLENGED as u64);
    let baseline = probes.baseline.as_ref().expect("baseline");
    assert!(!baseline.blocked, "{baseline:?}");
    let client = named(&probes, "client");
    assert!(client.blocked, "{client:#?}");
    assert!(
        !client.changes,
        "a challenge is never read as a change: {client:#?}"
    );
    assert!(!client.errors && client.reflects.is_empty() && client.changed.is_empty());
    assert!(!client.reacted() && !client.silent());
    // The first probe was challenged: nothing more goes to the point.
    assert_eq!(client.sent, 1, "{client:#?}");
    assert_eq!(served, warmed + 1);
    assert_eq!(probes.sent, u64::from(SAMPLES) + 1);
    let mut counts = StageCounts::default();
    counts.add_endpoint(&probes, |_| true);
    assert_eq!(
        (counts.blocked, counts.silent, counts.skipped_silent),
        (1, 0, 0)
    );
    assert_eq!(ran.units, CHALLENGED as u64 + probes.sent);
}

// ---- refusals and hostile answers -------------------------------------------------------

#[test]
fn a_refused_endpoint_costs_nothing() {
    let ran = run(4, |cx, ctl| async move {
        stage(&cx, &ctl, "other.example.test", "/app/vuln/xss/html?q=tea").await
    });
    let probes = ran.out;
    assert_eq!(probes.sent, 0);
    assert!(
        matches!(probes.interrupted, Some(Interrupted::Refused { .. })),
        "{probes:#?}"
    );
    assert!(probes.baseline.is_none());
    let q = named(&probes, "q");
    assert_eq!(q.sent, 0);
    assert!(q.interrupted.is_some() && !q.silent());
    assert_eq!(ran.units, 0);
}

#[test]
fn a_hostile_answer_is_bounded() {
    let ran = run(5, |cx, ctl| async move {
        // 4 MiB of zeros behind a few KiB of gzip: decoded to 2 MiB at most.
        let bomb = stage(&cx, &ctl, APP, "/bomb?mib=4&enc=gzip").await;
        // The whole request head comes back: every marker is reflected in
        // text, in a body the stage did not choose.
        let echo = stage(&cx, &ctl, APP, "/echo/raw?a=1&b=tea").await;
        (bomb, echo)
    });
    let (bomb, echo) = ran.out;
    for probe in &bomb.probes {
        assert!(probe.interrupted.is_none(), "{probe:#?}");
        assert_eq!(probe.sent, PROBES);
        assert!(probe.seen.len() <= probe::MAX_SEEN);
        assert!(probe.changed.len() <= probe::MAX_CHANGED);
    }
    for name in ["a", "b"] {
        let p = named(&echo, name);
        assert_eq!(p.reflects, [Context::Text], "{p:#?}");
        assert!(!p.blocked && p.interrupted.is_none());
    }
    let expected = 2 * u64::from(SAMPLES) + 4 * u64::from(PROBES);
    assert_eq!(bomb.sent + echo.sent, expected);
    assert_eq!(ran.units, expected);
}
