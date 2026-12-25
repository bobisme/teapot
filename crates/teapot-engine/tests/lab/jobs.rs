//! Lab tests of bn-1woy (M4, notes/m4-layout.md): a job outside the window
//! does not start; the request budget stops at exactly N sends (`budget`);
//! the time budget on virtual time; `teapot stop` cuts a job waiting on a
//! silent peer; two jobs share the allocator without stranding units.
//!
//! The job here is a fake one written the way the jobs API asks (start,
//! admit per request, send under the admission's ticket, settle it,
//! finish), sending bare HTTP/1.1 over the virtual network: no crawl, no
//! replay client. Bytes are counted at the peer. Rows go to
//! `MemoryRecords`, except in the last two tests, which run the real engine
//! (a job row in `project.db`, `proxy status`, engine stop, and a kill -9
//! then restart).

use std::io::Write;
use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::sync::mpsc;
use std::time::{Duration, Instant};

use asupersync::Cx;
use asupersync::io::{AsyncReadExt, AsyncWriteExt};
use asupersync::time::sleep;
use hallpass::StateDir;
use serde_json::json;
use teapot_core::dirs::Env;
use teapot_core::flow::{Destination, Scheme};
use teapot_engine::allocator::{Allocator, SpendOn, StateDirSpender};
use teapot_engine::clock::SharedClock;
use teapot_engine::engine::{self, EngineOptions};
use teapot_engine::gate::load::{self, PassLocation, PassSource};
use teapot_engine::gate::window::{RequestTime, Window};
use teapot_engine::gate::{Gate, GateSettings, RelayPolicy};
use teapot_engine::jobs::{
    JobHandle, JobRecords, JobSpec, JobState, Jobs, JobsParts, MemoryRecords, RecordOp,
    RequestTarget, RowAck,
};
use teapot_engine::stop::{Interruption, StopController, StopReason, Ticket};
use teapot_engine::upstream::dial::Dial;
use teapot_lab::clock::LabClock;
use teapot_lab::driver::Lab;
use teapot_lab::peer::{HttpPeer, Peer};
use teapot_lab::vnet::VirtualNet;
use teapot_store::config::jobs::JobLimits;
use teapot_store::project::ProjectDir;
use teapot_test_support::pipe::{Line, LineReader};

// The helpers are `pub` for `job_lanes.rs` (bn-32mb).
pub const HTTP: &str = "192.0.2.30:80";
pub const SILENT: &str = "192.0.2.30:81";
pub const REQUEST: &[u8] = b"GET / HTTP/1.1\r\nhost: app.example\r\n\r\n";
pub const OK: &[u8] = b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok";
pub const MAX_STEPS: u64 = 2_000_000;

pub fn addr(s: &str) -> SocketAddr {
    s.parse().expect("addr")
}

pub fn target() -> RequestTarget {
    RequestTarget::new("http", "app.example", 80)
}

/// A pass around the lab clock's base date (2030-01-01), or one whose
/// window is over, with an optional `[ceilings]` body.
pub fn pass_text(valid_until: &str, ceilings: Option<&str>) -> String {
    let mut text = format!(
        r#"format = 1
id = "jobs-lab"
name = "jobs lab"

[approval]
owner = "Owner"
reference = "lab"
operator = "tester"
valid_from = "2029-12-31T00:00:00Z"
valid_until = "{valid_until}"
revoked = false

[[destination]]
label = "app"
address = "192.0.2.30"
protocol = "tcp"
ports = [80, 81]
"#
    );
    if let Some(body) = ceilings {
        text.push_str("\n[ceilings]\n");
        text.push_str(body);
        text.push('\n');
    }
    text
}

pub const OPEN: &str = "2030-01-02T00:00:00Z";
const ENDED: &str = "2029-12-31T12:00:00Z";

/// A gate, stop path, window, allocator and jobs over a pass in `dir`.
pub struct World {
    pub gate: Gate,
    pub stop: StopController,
    pub jobs: Jobs,
    pub records: Arc<MemoryRecords>,
    pub allocator: Allocator,
}

pub fn world(dir: &Path, text: &str, limits: JobLimits, metered: bool) -> World {
    world_on(dir, text, limits, metered, SpendOn::Caller)
}

fn world_on(dir: &Path, text: &str, limits: JobLimits, metered: bool, spend_on: SpendOn) -> World {
    let clock: SharedClock = LabClock::default().shared();
    let path = dir.join("engagement.pass.toml");
    std::fs::write(&path, text).expect("write pass");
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
    let stop = StopController::new(gate.clone(), clock.clone());
    let window = Window::new(
        gate.clone(),
        stop.clone(),
        clock.clone(),
        RequestTime::default(),
    );
    let allocator = if metered {
        let state = StateDir::new(dir.join("state").join("hallpass"));
        Allocator::with(
            &gate,
            &stop,
            &clock,
            Arc::new(StateDirSpender(state)),
            spend_on,
        )
    } else {
        Allocator::off()
    };
    let records = MemoryRecords::new();
    let jobs = Jobs::new(JobsParts {
        stop: stop.clone(),
        window,
        allocator: allocator.clone(),
        clock,
        gate: gate.clone(),
        scope: gate.scope().clone(),
        instance: "lab".to_owned(),
        limits,
        records: Arc::clone(&records) as Arc<dyn JobRecords>,
        challenge_host_limit: 3,
        challenge_solve: true,
    });
    World {
        gate,
        stop,
        jobs,
        records,
        allocator,
    }
}

fn net() -> VirtualNet {
    let net = VirtualNet::new();
    net.peer(addr(HTTP), Peer::http(HttpPeer::new().respond(OK)));
    net.peer(addr(SILENT), Peer::silent());
    net
}

/// One request as a job sends it: dial, write, read the answer, every wait
/// cut by the admission's ticket.
pub async fn send(
    cx: &Cx,
    net: &VirtualNet,
    ticket: &Ticket,
    to: SocketAddr,
) -> Result<(), Interruption> {
    let mut stream = ticket
        .cut(cx, net.dial(cx, to, Duration::from_secs(5)))
        .await?
        .expect("dial");
    ticket.check()?;
    ticket
        .cut(cx, stream.write_all(REQUEST))
        .await?
        .expect("write");
    ticket.sent(REQUEST.len() as u64);
    let mut got = Vec::new();
    let mut buf = [0_u8; 256];
    while got.len() < OK.len() {
        let n = ticket.cut(cx, stream.read(&mut buf)).await?.expect("read");
        if n == 0 {
            break;
        }
        got.extend_from_slice(&buf[..n]);
    }
    Ok(())
}

/// Sends to `to` up to `n` times, one request after another, `every` apart:
/// the fake job's loop, drawing a unit per request from `units` when given.
/// Returns why it stopped admitting, if it did.
async fn run_job(
    cx: &Cx,
    net: &VirtualNet,
    job: &JobHandle,
    n: usize,
    to: impl Fn(usize) -> SocketAddr,
    every: Duration,
    units: Option<&Allocator>,
) -> Option<JobState> {
    for i in 0..n {
        if i > 0 && !every.is_zero() {
            sleep(cx.now(), every).await;
        }
        let admission = match job.admit(cx, format!("request {i}"), &target()).await {
            Ok(a) => a,
            Err(e) => return e.ended().map(|e| e.state),
        };
        if let Some(allocator) = units {
            let mut drawn = allocator.reserve(cx, job.draw()).await.expect("units");
            drawn.use_one().expect("one");
        }
        let cut = send(cx, net, admission.ticket(), to(i)).await.is_err();
        // Written either way: a cut request was sent up to the cut.
        admission.sent();
        if cut {
            return job.ending();
        }
    }
    None
}

// ---- A job outside the window does not start ------------------------------------------

#[test]
fn a_job_outside_the_window_does_not_start() {
    // The window is over; and the window ends 10 s after the lab clock's
    // base date, less than one request's time.
    for (until, want) in [
        (ENDED, "pass-expired"),
        ("2030-01-01T00:00:10Z", "window-too-short"),
    ] {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().to_owned();
        let run = Lab::new("jobs window").run(1, move |cx| async move {
            let w = world(&path, &pass_text(until, None), JobLimits::default(), false);
            let asked = w.jobs.may_start().expect_err("refused").to_string();
            let refused = w
                .jobs
                .start(&cx, JobSpec::new("crawl", json!({})))
                .await
                .expect_err("refused");
            assert_eq!(asked, refused.to_string());
            let started = w.jobs.status().started;
            (
                refused.to_string(),
                teapot_api::registry::Failure::reason(&refused),
                started,
                w.records.all().len(),
            )
        });
        let (message, reason, started, rows) = run.output;
        assert_eq!(reason, want, "{message}");
        assert_eq!(started, 0);
        assert_eq!(rows, 0, "no row for a job that did not start");
    }
}

// ---- A running job's shown counters are its live account (bn-2i7m) -----------------------

#[test]
fn counters_of_a_running_job_is_its_live_account_and_ends_as_its_row() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().to_owned();
    let net = net();
    let run = Lab::new("jobs counters shown")
        .workers(2)
        .max_steps(MAX_STEPS)
        .run(0, move |cx| async move {
            let peers = net.start(&cx).expect("peers");
            let w = world(&path, &pass_text(OPEN, None), JobLimits::default(), false);
            let job = w
                .jobs
                .start(&cx, JobSpec::new("crawl", json!({})))
                .await
                .expect("start");
            let id = job.id().0;
            // Far fewer sends than COUNTERS_EVERY: the row has no write yet.
            let mut seen = Vec::new();
            for _ in 0..7 {
                run_job(&cx, &net, &job, 1, |_| addr(HTTP), Duration::ZERO, None).await;
                seen.push(w.jobs.counters_of(id).map(|c| c.sent));
            }
            let outcome = job.finish(json!({}));
            let after = w.jobs.counters_of(id);
            let row = w.records.get(id).expect("row");
            peers.stop(&cx).await;
            (seen, outcome, after, row)
        });
    let (seen, outcome, after, row) = run.output;
    let want: Vec<Option<u64>> = (1..=7).map(Some).collect();
    assert_eq!(seen, want, "every send shows at once, none waits for 100");
    assert_eq!(outcome.counters.sent, 7);
    assert_eq!(after, Some(outcome.counters), "the end shows the end row");
    assert_eq!(row.end.as_ref().expect("ended").counters, outcome.counters);
}

// ---- The request budget stops the job at exactly N sends ------------------------------

/// bn-9zzik: a request admitted inside the budget and still waiting for its
/// host's turn is not cut by another request that finds the budget full of
/// reservations. That request waits for the reservation to settle; the job
/// ends on the budget only once it is sent, so it sends exactly N. Before,
/// the full budget ended the job at once, and the waiting request saw the
/// end after its turn and sent nothing: N - 1 (the scan on a slow CI box).
#[test]
fn a_request_waiting_for_its_turn_inside_the_budget_is_sent_and_the_job_sends_exactly_n() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().to_owned();
    let run = Lab::new("jobs budget reservation")
        .workers(2)
        .max_steps(MAX_STEPS)
        .run(5, move |cx| async move {
            // One request at a time to the host, a budget of two.
            let limits = JobLimits {
                concurrency: 1,
                ..JobLimits::default()
            };
            let w = world(&path, &pass_text(OPEN, None), limits, false);
            let job = w
                .jobs
                .start(&cx, JobSpec::new("crawl", json!({})).max_requests(2))
                .await
                .expect("start");
            // The first request is written and holds the host's one slot.
            let mut first = job.admit(&cx, "first", &target()).await.expect("first");
            first.connected();
            // The second is admitted (the budget's last unit is reserved)
            // and waits for the slot.
            let waiting = job.job_ref();
            let mut second = cx
                .spawn(move |tcx| async move {
                    match waiting.admit(&tcx, "second", &target()).await {
                        Ok(a) => {
                            a.sent();
                            Ok(())
                        }
                        Err(e) => Err(e.ended().map(|e| e.state)),
                    }
                })
                .expect("spawn");
            sleep(cx.now(), Duration::from_millis(50)).await;
            let reserved = job.admissions().1;
            // A third finds the budget full of a sent request and a
            // reservation: it must not end the job while the reservation
            // may still be sent.
            let asking = job.job_ref();
            let mut third = cx
                .spawn(move |tcx| async move {
                    asking
                        .admit(&tcx, "third", &target())
                        .await
                        .err()
                        .and_then(|e| e.ended().map(|e| e.state))
                })
                .expect("spawn");
            sleep(cx.now(), Duration::from_millis(50)).await;
            let ended_early = job.ending();
            // The first settles: the second gets the slot and is sent.
            first.sent();
            let second = second.join(&cx).await.expect("second");
            let third = third.join(&cx).await.expect("third");
            let outcome = job.finish(json!({}));
            (reserved, ended_early, second, third, outcome)
        });
    let (reserved, ended_early, second, third, outcome) = run.output;
    assert_eq!(reserved, 1, "the second request held a reservation");
    assert_eq!(ended_early, None, "a reservation did not end the job");
    assert_eq!(second, Ok(()), "the reserved request was sent");
    assert_eq!(
        third,
        Some(JobState::Budget),
        "the third saw the budget end"
    );
    assert_eq!(outcome.state, JobState::Budget);
    assert_eq!(outcome.reason.as_deref(), Some("budget-requests"));
    assert_eq!(outcome.counters.sent, 2, "exactly the budget");
}

#[test]
fn the_request_budget_stops_the_job_at_exactly_n_sends() {
    for seed in 0..3 {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().to_owned();
        let net = net();
        let run = Lab::new("jobs request budget")
            .workers(2)
            .max_steps(MAX_STEPS)
            .run(seed, move |cx| async move {
                let peers = net.start(&cx).expect("peers");
                let w = world(&path, &pass_text(OPEN, None), JobLimits::default(), false);
                let job = w
                    .jobs
                    .start(
                        &cx,
                        JobSpec::new("crawl", json!({"urls": 20})).max_requests(5),
                    )
                    .await
                    .expect("start");
                let id = job.id().0;
                let stopped =
                    run_job(&cx, &net, &job, 20, |_| addr(HTTP), Duration::ZERO, None).await;
                let outcome = job.finish(json!({"pages": 5}));
                let bytes = net.handle(addr(HTTP)).bytes_received();
                peers.stop(&cx).await;
                (stopped, outcome, bytes, w.records.get(id).expect("row"))
            });
        let (stopped, outcome, bytes, row) = run.output;
        assert_eq!(stopped, Some(JobState::Budget));
        assert_eq!(outcome.state, JobState::Budget);
        assert_eq!(outcome.reason.as_deref(), Some("budget-requests"));
        assert_eq!(outcome.counters.sent, 5);
        assert_eq!(
            bytes,
            5 * REQUEST.len() as u64,
            "the peer saw exactly five requests"
        );
        // The row: budget, counters, settings, unbound or pass, budgets.
        let end = row.end.as_ref().expect("ended");
        assert_eq!(end.state, JobState::Budget);
        assert_eq!(end.counters.sent, 5);
        assert_eq!(row.job.max_requests, Some(5));
        assert_eq!(row.job.settings, json!({"urls": 20}));
        assert_eq!(row.job.kind, "crawl");
        let pass = row.job.pass.as_ref().expect("bound");
        assert_eq!(pass.id, "jobs-lab");
        assert_ne!(pass.digest, "", "the digest of the pass in force");
        assert!(row.job.scope.is_array());
    }
}

// ---- The time budget, on virtual time -------------------------------------------------

#[test]
fn the_time_budget_cuts_the_job_at_its_deadline_on_virtual_time() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().to_owned();
    let net = net();
    let run = Lab::new("jobs time budget")
        .workers(2)
        .max_steps(MAX_STEPS)
        .run(3, move |cx| async move {
            let peers = net.start(&cx).expect("peers");
            let w = world(&path, &pass_text(OPEN, None), JobLimits::default(), false);
            let started = cx.now();
            let job = w
                .jobs
                .start(
                    &cx,
                    JobSpec::new("crawl", json!({})).max_time(Duration::from_secs(3)),
                )
                .await
                .expect("start");
            // Two requests a second apart, then one to a silent peer that
            // only the time budget can end.
            let to = |i: usize| if i < 2 { addr(HTTP) } else { addr(SILENT) };
            let stopped = run_job(&cx, &net, &job, 10, to, Duration::from_secs(1), None).await;
            let elapsed = Duration::from_nanos(cx.now().duration_since(started));
            let silent_at_cut = net.handle(addr(SILENT)).bytes_received();
            sleep(cx.now(), Duration::from_secs(2)).await;
            let silent_later = net.handle(addr(SILENT)).bytes_received();
            let outcome = job.finish(json!({}));
            let history = w.stop.status().history;
            peers.stop(&cx).await;
            (
                stopped,
                outcome,
                elapsed,
                silent_at_cut,
                silent_later,
                history,
            )
        });
    let (stopped, outcome, elapsed, at_cut, later, history) = run.output;
    assert_eq!(stopped, Some(JobState::Budget));
    assert_eq!(outcome.state, JobState::Budget);
    assert_eq!(outcome.reason.as_deref(), Some("budget-time"));
    assert_eq!(outcome.counters.sent, 3);
    assert_eq!(
        elapsed,
        Duration::from_secs(3),
        "cut at the deadline, in virtual time"
    );
    assert_eq!(at_cut, REQUEST.len() as u64);
    assert_eq!(later, at_cut, "nothing more reached the peer");
    assert!(
        history.iter().any(|r| r.reason == StopReason::JobBudget
            && r.job == Some(teapot_engine::stop::JobId(outcome.id))),
        "the job-scoped stop is in the history: {history:?}"
    );
}

// ---- teapot stop cuts a job waiting on a silent peer -----------------------------------

#[test]
fn teapot_stop_cuts_a_job_waiting_on_a_silent_peer_within_one_second() {
    for seed in 0..3 {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().to_owned();
        let net = net();
        let run = Lab::new("jobs operator stop")
            .workers(2)
            .max_steps(MAX_STEPS)
            .run(seed, move |cx| async move {
                let peers = net.start(&cx).expect("peers");
                let w = world(&path, &pass_text(OPEN, None), JobLimits::default(), false);
                let job = w
                    .jobs
                    .start(&cx, JobSpec::new("crawl", json!({})))
                    .await
                    .expect("start");
                let job_ref = job.job_ref();
                // The job's request runs in its region, on another task.
                let task_net = net.clone();
                let mut sender = job
                    .spawn(move |tcx| async move {
                        let admission = job_ref
                            .admit(&tcx, "wait on silent", &target())
                            .await
                            .expect("admit");
                        let cut = send(&tcx, &task_net, admission.ticket(), addr(SILENT)).await;
                        admission.sent();
                        (cut.err().map(|i| i.reason), tcx.now())
                    })
                    .expect("spawn");
                sleep(cx.now(), Duration::from_millis(500)).await;
                let stop_at = cx.now();
                let record = w.stop.stop(StopReason::Operator, "teapot stop");
                let (cut, cut_at) = sender.join(&cx).await.unwrap_or((None, stop_at));
                let at_stop = net.handle(addr(SILENT)).bytes_received();
                sleep(cx.now(), Duration::from_secs(1)).await;
                let later = net.handle(addr(SILENT)).bytes_received();
                let ending = job.ending();
                let refused_after = job
                    .admit(&cx, "after", &target())
                    .await
                    .err()
                    .and_then(|e| e.ended().map(|e| e.state));
                let outcome = job.finish(json!({}));
                peers.stop(&cx).await;
                (
                    cut,
                    Duration::from_nanos(cut_at.duration_since(stop_at)),
                    at_stop,
                    later,
                    ending,
                    refused_after,
                    outcome,
                    record.cancelled.len(),
                )
            });
        let (cut, cut_after, at_stop, later, ending, refused_after, outcome, cancelled) =
            run.output;
        assert!(
            cut.is_none() || cut == Some(StopReason::Operator),
            "cut by the stop: {cut:?}"
        );
        assert!(
            cut_after <= Duration::from_secs(1),
            "within 1 virtual second: {cut_after:?}"
        );
        assert_eq!(at_stop, REQUEST.len() as u64);
        assert_eq!(later, at_stop, "no byte after the stop");
        assert_eq!(ending, Some(JobState::Stopped));
        assert_eq!(refused_after, Some(JobState::Stopped));
        assert_eq!(outcome.state, JobState::Stopped);
        assert_eq!(outcome.reason.as_deref(), Some("operator"));
        assert!(cancelled >= 2, "the job's life ticket and its request");
    }
}

// ---- Refusals cost nothing and are capped ---------------------------------------------

#[test]
fn refusals_cost_no_unit_and_no_budget_and_max_refused_ends_the_job() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().to_owned();
    let run = Lab::new("jobs refusals").run(2, move |cx| async move {
        let limits = JobLimits {
            max_refused: 3,
            ..JobLimits::default()
        };
        let w = world(
            &path,
            &pass_text(OPEN, Some("requests = 100")),
            limits,
            true,
        );
        let job = w
            .jobs
            .start(&cx, JobSpec::new("crawl", json!({})).max_requests(2))
            .await
            .expect("start");
        let mut ends = Vec::new();
        for i in 0..5 {
            match job.admit(&cx, "x", &target()).await {
                Ok(a) => a.refused("out-of-scope", &format!("https://cdn.example/{i}")),
                Err(e) => ends.push(e.ended().map(|e| e.state)),
            }
        }
        let left = w.allocator.left();
        let outcome = job.finish(json!({}));
        (ends, left, outcome)
    });
    let (ends, left, outcome) = run.output;
    assert_eq!(
        ends,
        [Some(JobState::RefusedLimit), Some(JobState::RefusedLimit)]
    );
    assert_eq!(left, Some(100), "no unit spent");
    assert_eq!(outcome.state, JobState::RefusedLimit);
    assert_eq!(outcome.counters.refused, 3);
    assert_eq!(outcome.counters.sent, 0);
    assert_eq!(outcome.counters.units, 0);
    let listed = outcome.result["refused"].as_array().expect("listed");
    assert_eq!(listed.len(), 3);
    assert_eq!(listed[0]["reason"], "out-of-scope");
}

// ---- A target that stops answering connects (bn-3m6r) ---------------------------------

/// bn-3rvui: an answer starts the count again only when its request was
/// let go after the failures; one in flight at the stop is older than the
/// failure that stopped the target, and the stop holds.
#[test]
fn connect_failures_in_a_row_stop_a_target_and_an_older_answer_does_not_re_open_it() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().to_owned();
    let run = Lab::new("jobs connect failures").run(3, move |cx| async move {
        let limits = JobLimits {
            max_connect_failures: 3,
            rate: 1000,
            ..JobLimits::default()
        };
        let w = world(&path, &pass_text(OPEN, None), limits, true);
        let job = w
            .jobs
            .start(&cx, JobSpec::new("scan", json!({})))
            .await
            .expect("start");
        let t = target();
        let fail = |job: &teapot_engine::jobs::JobRef, cx: &Cx| {
            let job = job.clone();
            let cx = cx.clone();
            let t = t.clone();
            async move {
                job.admit(&cx, "x", &t)
                    .await
                    .map(|a| a.refused("connect-failed", "x"))
                    .is_ok()
            }
        };
        // Two failures, a send that connected (a macro step, a probe: any
        // job-owned send settles the same way), two more: still up.
        assert!(fail(&job, &cx).await && fail(&job, &cx).await);
        job.admit(&cx, "ok", &t).await.expect("admit").sent();
        assert!(fail(&job, &cx).await && fail(&job, &cx).await);
        let up_after_reset = job.unreachable().is_empty();
        // An answer in flight while the third failure lands.
        let in_flight = job.admit(&cx, "slow", &t).await.expect("admit");
        let third = fail(&job, &cx).await;
        let down = job.unreachable_target(&t.host, t.port);
        let skipped = |job: &teapot_engine::jobs::JobRef, cx: &Cx| {
            let job = job.clone();
            let cx = cx.clone();
            let t = t.clone();
            async move {
                matches!(
                    job.admit(&cx, "x", &t).await,
                    Err(teapot_engine::jobs::AdmitError::Skipped(s)) if s.reason == "host-unreachable"
                )
            }
        };
        let skipped_before = skipped(&job, &cx).await;
        // The answer is on a connect older than the stop: it holds, with
        // the count that reached the limit.
        in_flight.sent();
        let skipped_after = skipped(&job, &cx).await;
        let state = job.connect_state(&teapot_engine::jobs::unreachable::target_key(
            &t.host, t.port,
        ));
        let _ = job.finish(json!({}));
        (
            up_after_reset,
            third,
            down.map(|d| d.consecutive),
            skipped_before,
            skipped_after,
            state.map(|s| s.0),
        )
    });
    assert_eq!(
        run.output,
        (true, true, Some(3), true, true, Some(3)),
        "(up after a newer answer, the third failure counted, the stop's count, \
         skipped at the stop, skipped after the older answer, the count shown)"
    );
}

/// bn-3rvui: every way a caller settles a send that got no answer counts a
/// failed connect toward the target's stop (`failed`: the session sender's
/// retry, the CSRF fetch, a race member; `sent_unanswered`: the crawl's
/// failed page, a race member that may have gone out), and none of them
/// starts the count again, whatever its reason.
#[test]
fn a_send_settled_with_no_answer_never_restarts_the_count_and_a_failed_connect_counts() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().to_owned();
    let run = Lab::new("jobs unanswered sends").run(3, move |cx| async move {
        let limits = JobLimits {
            max_connect_failures: 3,
            rate: 1000,
            ..JobLimits::default()
        };
        let w = world(&path, &pass_text(OPEN, None), limits, true);
        let job = w
            .jobs
            .start(&cx, JobSpec::new("crawl", json!({})))
            .await
            .expect("start");
        let t = target();
        let key = teapot_engine::jobs::unreachable::target_key(&t.host, t.port);
        let admit = || job.admit(&cx, "x", &t);
        admit().await.expect("admit").failed("connect-failed");
        // Neither a timeout settled as sent nor one dropped restarts it.
        admit()
            .await
            .expect("admit")
            .sent_unanswered("upstream-timeout");
        admit().await.expect("admit").failed("upstream-timeout");
        admit()
            .await
            .expect("admit")
            .sent_unanswered("connect-failed");
        let two = job.connect_state(&key).map(|s| s.0);
        admit().await.expect("admit").failed("connect-failed");
        let down = job
            .unreachable_target(&t.host, t.port)
            .map(|d| d.consecutive);
        let skipped = matches!(
            admit().await,
            Err(teapot_engine::jobs::AdmitError::Skipped(s)) if s.reason == "host-unreachable"
        );
        let _ = job.finish(json!({}));
        (two, down, skipped)
    });
    assert_eq!(run.output, (Some(2), Some(3), true));
}

/// bn-3rvui (review cr-1m8c0f): the count of connect failures fails closed
/// when it is full, of counts as much as of stops: a target it does not
/// hold is skipped as `host-unreachable`, saying the tracker is full, and
/// the job's result says so. A stopped target is skipped as a stop, and a
/// target with a count is still admitted. At the real cap, through real
/// admissions.
#[test]
fn a_target_the_full_tracker_cannot_record_is_skipped_and_the_result_says_so() {
    use teapot_engine::jobs::unreachable::{MAX_TRACKED_HOSTS, TRACKER_FULL, target_key};
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().to_owned();
    // Two trace events per admission, and the cap's worth of them.
    let trace = MAX_TRACKED_HOSTS * 4;
    let run = Lab::new("jobs full tracker")
        .trace_capacity(trace)
        .run(3, move |cx| async move {
            let limits = JobLimits {
                max_connect_failures: 2,
                rate: 1_000_000,
                ..JobLimits::default()
            };
            let w = world(&path, &pass_text(OPEN, None), limits, true);
            let job = w
                .jobs
                .start(&cx, JobSpec::new("crawl", json!({})))
                .await
                .expect("start");
            let on = |port: u16| RequestTarget::new("http", "app.example", port);
            // Port 1 stops; every other port up to the cap has a count of 1.
            job.admit(&cx, "x", &on(1))
                .await
                .expect("admit")
                .failed("connect-failed");
            for port in 1..=u16::try_from(MAX_TRACKED_HOSTS).expect("cap") {
                job.admit(&cx, "x", &on(port))
                    .await
                    .expect("admit")
                    .failed("connect-failed");
            }
            let counted = job.admit(&cx, "x", &on(2)).await.is_ok();
            let skip = |e: Result<
                teapot_engine::jobs::Admission,
                teapot_engine::jobs::AdmitError,
            >| match e {
                Err(teapot_engine::jobs::AdmitError::Skipped(s)) => {
                    Some((s.reason.to_owned(), s.message))
                }
                _ => None,
            };
            let new = skip(job.admit(&cx, "x", &on(u16::MAX)).await);
            let stopped = skip(job.admit(&cx, "x", &on(1)).await);
            let state = job.connect_state(&target_key("app.example", 2));
            let outcome = job.finish(json!({}));
            (new, stopped, counted, state, outcome.result)
        });
    let (new, stopped, counted, state, result) = run.output;
    let (reason, message) = new.expect("the new target is skipped");
    assert_eq!(reason, "host-unreachable");
    assert!(message.contains(TRACKER_FULL), "{message}");
    let (reason, message) = stopped.expect("the stopped target is skipped");
    assert_eq!(reason, "host-unreachable");
    assert!(message.contains("connect failures in a row"), "{message}");
    assert!(counted, "a target the tracker holds is still admitted");
    assert_eq!(state.map(|(n, _)| n), Some(1), "no count was dropped");
    assert_eq!(result["connect_untracked"], true, "{result}");
}

// ---- Two jobs share the allocator without stranding units -----------------------------

#[test]
fn two_jobs_share_the_allocator_without_stranding_units() {
    for seed in 0..3 {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().to_owned();
        let net = net();
        let run = Lab::new("jobs share units")
            .workers(2)
            .max_steps(MAX_STEPS)
            .run(seed, move |cx| async move {
                let peers = net.start(&cx).expect("peers");
                let w = world(
                    &path,
                    &pass_text(OPEN, Some("requests = 1000")),
                    JobLimits::default(),
                    true,
                );
                let mut tasks = Vec::new();
                for name in ["a", "b"] {
                    let jobs = w.jobs.clone();
                    let net = net.clone();
                    let allocator = w.allocator.clone();
                    tasks.push(
                        cx.spawn(move |tcx| async move {
                            let job = jobs
                                .start(&tcx, JobSpec::new("crawl", json!({"name": name})))
                                .await
                                .expect("start");
                            run_job(
                                &tcx,
                                &net,
                                &job,
                                30,
                                |_| addr(HTTP),
                                Duration::from_millis(3),
                                Some(&allocator),
                            )
                            .await;
                            job.finish(json!({}))
                        })
                        .expect("spawn"),
                    );
                }
                let mut outcomes = Vec::new();
                for mut task in tasks {
                    outcomes.push(task.join(&cx).await.expect("job"));
                }
                peers.stop(&cx).await;
                (
                    outcomes,
                    w.allocator.status().expect("metered"),
                    w.gate.status().state,
                )
            });
        let (outcomes, status, _) = run.output;
        for outcome in &outcomes {
            assert_eq!(outcome.state, JobState::Completed);
            assert_eq!(outcome.counters.sent, 30);
            assert_eq!(outcome.counters.units, 30, "a job's units are on its row");
        }
        assert_eq!(status.handed, 60, "{status:?}");
        assert_eq!(
            status.handed + status.in_hand,
            status.drawn + status.carried
        );
        assert_eq!(
            status.left,
            Some(1000 - 60),
            "units in hand are still usable: {status:?}"
        );
        assert_eq!(
            status.spent.map(|s| s + status.left.unwrap_or(0)),
            Some(1000)
        );
    }
}

// ---- A referenced job debits each actual request, outside the shared block -----------

#[test]
fn a_referenced_job_records_one_distinct_receipt_per_actual_request() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().to_owned();
    let pass = path.join("engagement.pass.toml");
    let state = StateDir::new(path.join("state").join("hallpass"));
    let net = net();
    let run = Lab::new("referenced job debits")
        .max_steps(MAX_STEPS)
        .run(0, move |cx| async move {
            let peers = net.start(&cx).expect("peers");
            let w = world(
                &path,
                &pass_text(OPEN, Some("requests = 20")),
                JobLimits::default(),
                true,
            );
            let job = w
                .jobs
                .start(
                    &cx,
                    JobSpec::new("crawl", json!({"name": "attributed"}))
                        .reference("0123456789abcdef0123456789abcdef", "nightly"),
                )
                .await
                .expect("start");
            let destination = Destination {
                scheme: Scheme::Http,
                host: "192.0.2.30".to_owned(),
                port: 80,
            };
            for n in 0..3 {
                let admission = job
                    .admit(&cx, format!("request {n}"), &target())
                    .await
                    .expect("admit");
                let mut unit = job.unit(&cx, &destination).await.expect("dedicated unit");
                unit.use_one().expect("one unit");
                send(&cx, &net, admission.ticket(), addr(HTTP))
                    .await
                    .expect("send");
                admission.sent();
            }
            let id = job.id().0;
            let outcome = job.finish(json!({}));
            peers.stop(&cx).await;
            (outcome, w.records.get(id).expect("row"))
        });
    let (outcome, row) = run.output;
    assert_eq!((outcome.counters.sent, outcome.counters.units), (3, 3));
    assert_eq!(row.charges.len(), 3);
    for (n, charge) in row.charges.iter().enumerate() {
        assert_eq!(charge.n, n as u64);
        assert!(charge.reference.contains("/job/nightly/"), "{charge:?}");
    }
    let loaded = hallpass::load(&pass).expect("pass");
    for charge in &row.charges {
        let receipt = hallpass::evidence::lookup_receipt(&loaded, &state, &charge.reference)
            .expect("receipt");
        assert_eq!(receipt.result, "found", "{receipt:?}");
        assert_eq!(receipt.matches.len(), 1, "{receipt:?}");
    }
}

#[test]
fn concurrent_referenced_job_requests_take_distinct_debit_ordinals() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().to_owned();
    let pass = path.join("engagement.pass.toml");
    let state = StateDir::new(path.join("state").join("hallpass"));
    let rt = teapot_engine::runtime::build(teapot_engine::runtime::RuntimeSettings::new(2))
        .expect("runtime");
    let row = rt.runtime.block_on(async move {
        let cx = Cx::current().expect("cx");
        let w = world_on(
            &path,
            &pass_text(OPEN, Some("requests = 20")),
            JobLimits::default(),
            true,
            SpendOn::Thread,
        );
        let job = w
            .jobs
            .start(
                &cx,
                JobSpec::new("scan", json!({}))
                    .reference("0123456789abcdef0123456789abcdef", "parallel"),
            )
            .await
            .expect("start");
        let job_ref = job.job_ref();
        let destination = Destination {
            scheme: Scheme::Http,
            host: "192.0.2.30".to_owned(),
            port: 80,
        };
        let mut tasks = Vec::new();
        for _ in 0..2 {
            let job = job_ref.clone();
            let destination = destination.clone();
            tasks.push(
                cx.spawn(move |tcx| async move {
                    let mut unit = job.unit(&tcx, &destination).await?;
                    unit.use_one()
                })
                .expect("spawn"),
            );
        }
        for mut task in tasks {
            task.join(&cx)
                .await
                .expect("join")
                .expect("distinct dedicated unit");
        }
        let id = job.id().0;
        let _ = job.finish(json!({}));
        w.records.get(id).expect("row")
    });
    let mut ordinals = row
        .charges
        .iter()
        .map(|charge| charge.n)
        .collect::<Vec<_>>();
    ordinals.sort_unstable();
    assert_eq!(ordinals, [0, 1]);
    assert_eq!(row.charge_next, 2);
    let loaded = hallpass::load(&pass).expect("pass");
    for charge in &row.charges {
        let receipt = hallpass::evidence::lookup_receipt(&loaded, &state, &charge.reference)
            .expect("receipt");
        assert_eq!(receipt.result, "found", "{receipt:?}");
        assert_eq!(receipt.matches.len(), 1, "{receipt:?}");
    }
}

#[test]
fn a_referenced_job_stops_when_its_dedicated_ceiling_is_exhausted() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().to_owned();
    let run = Lab::new("referenced job ceiling").run(0, move |cx| async move {
        let w = world(
            &path,
            &pass_text(OPEN, Some("requests = 1")),
            JobLimits::default(),
            true,
        );
        let job = w
            .jobs
            .start(
                &cx,
                JobSpec::new("fuzz", json!({}))
                    .reference("0123456789abcdef0123456789abcdef", "one-unit"),
            )
            .await
            .expect("start");
        let destination = Destination {
            scheme: Scheme::Http,
            host: "192.0.2.30".to_owned(),
            port: 80,
        };
        let mut first = job.unit(&cx, &destination).await.expect("first unit");
        first.use_one().expect("use first");
        let second = job.unit(&cx, &destination).await.expect_err("ceiling");
        let ending = job.ending();
        let id = job.id().0;
        let outcome = job.finish(json!({}));
        (second, ending, outcome, w.records.get(id).expect("row"))
    });
    let (second, ending, outcome, row) = run.output;
    assert!(matches!(
        second,
        teapot_engine::allocator::AllocError::CeilingReached { .. }
    ));
    assert_eq!(ending, Some(JobState::PassStop));
    assert_eq!(outcome.reason.as_deref(), Some("ceiling-reached"));
    assert_eq!(row.charge_next, 2);
    assert_eq!(
        row.charges.len(),
        1,
        "only the successful debit is a charge"
    );
}

#[derive(Debug)]
struct RefuseChargeRecords {
    rows: Arc<MemoryRecords>,
}

impl JobRecords for RefuseChargeRecords {
    fn ready(&self) -> Result<(), String> {
        self.rows.ready()
    }

    fn write(&self, op: RecordOp) {
        self.rows.write(op);
    }

    fn write_acked(&self, op: RecordOp) -> RowAck {
        if matches!(op, RecordOp::Charge { .. }) {
            RowAck::settled(Err("injected charge-row failure".to_owned()))
        } else {
            self.rows.write_acked(op)
        }
    }

    fn flush(&self, within: Duration) -> bool {
        self.rows.flush(within)
    }

    fn failures(&self) -> u64 {
        self.rows.failures()
    }
}

#[test]
#[allow(clippy::too_many_lines)] // One containment scenario from debit through receipt lookup.
fn an_unrecorded_job_debit_ends_the_job_before_any_request_can_continue() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().to_owned();
    let pass = path.join("engagement.pass.toml");
    let state = StateDir::new(path.join("state").join("hallpass"));
    let run = Lab::new("failed job charge record contains the job").run(0, move |cx| async move {
        let clock: SharedClock = LabClock::default().shared();
        std::fs::write(&pass, pass_text(OPEN, Some("requests = 20"))).expect("pass");
        std::fs::set_permissions(&pass, std::fs::Permissions::from_mode(0o600)).expect("chmod");
        let gate = load::open(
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
        let stop = StopController::new(gate.clone(), clock.clone());
        let allocator = Allocator::with(
            &gate,
            &stop,
            &clock,
            Arc::new(StateDirSpender(state.clone())),
            SpendOn::Caller,
        );
        let rows = MemoryRecords::new();
        let records: Arc<dyn JobRecords> = Arc::new(RefuseChargeRecords {
            rows: Arc::clone(&rows),
        });
        let jobs = Jobs::new(JobsParts {
            stop: stop.clone(),
            window: Window::new(gate.clone(), stop, clock.clone(), RequestTime::default()),
            allocator,
            clock,
            gate: gate.clone(),
            scope: gate.scope().clone(),
            instance: "lab".to_owned(),
            limits: JobLimits::default(),
            records,
            challenge_host_limit: 3,
            challenge_solve: true,
        });
        let job = jobs
            .start(
                &cx,
                JobSpec::new("crawl", json!({}))
                    .reference("0123456789abcdef0123456789abcdef", "contained"),
            )
            .await
            .expect("start");
        let destination = Destination {
            scheme: Scheme::Http,
            host: "192.0.2.30".to_owned(),
            port: 80,
        };
        let error = job
            .unit(&cx, &destination)
            .await
            .expect_err("record failure");
        assert!(matches!(
            error,
            teapot_engine::allocator::AllocError::Unrecorded(_)
        ));
        assert_eq!(job.ending(), Some(JobState::Failed));
        assert!(job.admit(&cx, "second", &target()).await.is_err());
        let id = job.id().0;
        let outcome = job.finish(json!({}));
        (outcome, rows.get(id).expect("row"), pass, state)
    });
    let (outcome, row, pass, state) = run.output;
    assert_eq!(outcome.state, JobState::Failed);
    assert_eq!((outcome.counters.sent, outcome.counters.units), (0, 0));
    assert!(
        row.charges.is_empty(),
        "the injected writer refused the charge"
    );
    assert_eq!(
        row.charge_next, 1,
        "the receipt lookup range was durable before Hallpass was called"
    );
    let loaded = hallpass::load(&pass).expect("pass");
    let reference = teapot_engine::allocator::dedicated::derived_job_reference(
        "0123456789abcdef0123456789abcdef",
        "contained",
        0,
    );
    let receipt = hallpass::evidence::lookup_receipt(&loaded, &state, &reference).expect("receipt");
    assert_eq!(receipt.result, "found", "the one debit is recoverable");
    let next = teapot_engine::allocator::dedicated::derived_job_reference(
        "0123456789abcdef0123456789abcdef",
        "contained",
        1,
    );
    assert_eq!(
        hallpass::evidence::lookup_receipt(&loaded, &state, &next)
            .expect("next receipt")
            .result,
        "absent",
        "containment prevents a second unrecorded debit"
    );
}

// ---- The real engine: proxy status, engine stop, kill -9 and restart ------------------

/// Runtime, data and state directories under `dir`.
fn scratch_env(dir: &Path) -> Env {
    Env::new()
        .with("XDG_RUNTIME_DIR", dir.join("run"))
        .with("XDG_DATA_HOME", dir.join("data"))
        .with("XDG_STATE_HOME", dir.join("state"))
        .with("XDG_CONFIG_HOME", dir.join("config"))
}

fn scratch() -> (tempfile::TempDir, PathBuf) {
    let dir = tempfile::tempdir().expect("tempdir");
    let project = dir.path().join("p");
    std::fs::create_dir_all(project.join(".teapot")).expect("project");
    std::fs::create_dir_all(dir.path().join("run")).expect("run");
    std::fs::write(project.join(".teapot/config.toml"), "[proxy]\nport = 0\n").expect("config");
    (dir, project)
}

fn options(dir: &Path, project: &Path) -> EngineOptions {
    let mut options = EngineOptions::new(ProjectDir::new(project), scratch_env(dir));
    options.handle_signals = false;
    options.log = None;
    options
}

/// Starts a job on the engine's runtime that holds until the job is ended,
/// and returns its id once its row is written.
fn start_held_job(engine: &Arc<teapot_engine::engine::EngineCtx>) -> u64 {
    let (tx, rx) = mpsc::channel();
    let ctx = Arc::clone(engine);
    engine
        .tasks
        .0
        .try_spawn_with_cx(move |cx| async move {
            let job = ctx
                .jobs
                .start(
                    &cx,
                    JobSpec::new("crawl", json!({"seed": "https://app.example/"})),
                )
                .await
                .expect("start");
            let mut hold = job
                .spawn(|cx| async move { cx.cancelled().await })
                .expect("hold in the job region");
            let _ = tx.send(job.id().0);
            // The stop sets the job's end before cancelling this region.
            let _ = hold.join(&cx).await;
            drop(job);
        })
        .expect("spawn");
    rx.recv_timeout(Duration::from_secs(30))
        .expect("job started")
}

fn row(project: &Path, id: u64) -> teapot_store::jobs::JobRow {
    let conn = teapot_store::open::open_read(&ProjectDir::new(project)).expect("open");
    teapot_store::jobs::get(&conn, id)
        .expect("get")
        .expect("row")
}

#[test]
fn proxy_status_lists_active_jobs_and_an_engine_stop_ends_them_stopped() {
    let (dir, project) = scratch();
    let (tx, rx) = mpsc::channel();
    let opts = options(dir.path(), &project);
    let thread = std::thread::spawn(move || {
        engine::run(opts, |started| {
            tx.send(started.clone()).expect("send");
        })
    });
    let started = rx.recv_timeout(Duration::from_secs(30)).expect("started");
    let id = start_held_job(&started.engine);
    let health = serde_json::to_value(started.engine.health()).expect("json");
    let active = &health["jobs"]["active"];
    assert_eq!(active[0]["id"], id, "{health}");
    assert_eq!(active[0]["kind"], "crawl");
    assert_eq!(active[0]["counters"]["sent"], 0);
    assert_eq!(health["pending"]["active_jobs"], 1);
    let running = row(&project, id);
    assert_eq!(running.state, "running");
    assert_eq!(running.pass, None, "unbound");
    assert_eq!(running.settings, json!({"seed": "https://app.example/"}));
    started.shutdown.request();
    thread.join().expect("thread").expect("engine stopped");
    let ended = row(&project, id);
    assert_eq!(ended.state, "stopped");
    assert_eq!(ended.end_reason.as_deref(), Some("engine-stopping"));
}

const CHILD_VAR: &str = "TEAPOT_JOBS_CRASH_CHILD";

/// The child: an engine with one job running, killed by the parent.
#[test]
#[ignore = "run by the kill -9 test in a child process"]
fn jobs_crash_child() {
    let Some(dir) = std::env::var_os(CHILD_VAR) else {
        return; // skip-guard: a role: runs only when its test sets its variable
    };
    teapot_test_support::exit_with_parent();
    let dir = PathBuf::from(dir);
    let opts = options(&dir, &dir.join("p"));
    let _ = engine::run(opts, |started| {
        let engine = Arc::clone(&started.engine);
        std::thread::spawn(move || {
            let id = start_held_job(&engine);
            println!("READY {id}");
            std::io::stdout().flush().expect("flush");
        });
    });
}

#[test]
fn a_job_left_running_by_kill_9_is_interrupted_at_restart_and_the_project_verifies() {
    let (dir, project) = scratch();
    let mut child = teapot_test_support::role_command("jobs::jobs_crash_child")
        .args(["--ignored", "--nocapture", "--test-threads=1"])
        .env(CHILD_VAR, dir.path())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn child");
    let stdout = child.stdout.take().expect("stdout");
    let lines = LineReader::spawn(stdout);
    let ready_by = Instant::now() + Duration::from_secs(60);
    let id: u64 = loop {
        let Line::Text(line) = lines.recv_until(ready_by) else {
            let _ = child.kill();
            let _ = child.wait();
            panic!("the child engine did not start a job");
        };
        if let Some((_, rest)) = line.split_once("READY ") {
            break rest.trim().parse().expect("id");
        }
    };
    // kill -9.
    child.kill().expect("kill");
    let _ = child.wait();
    assert_eq!(row(&project, id).state, "running", "what a crash leaves");
    // Restart: the row is interrupted and new ids are above it.
    let (tx, rx) = mpsc::channel();
    let opts = options(dir.path(), &project);
    let thread = std::thread::spawn(move || {
        engine::run(opts, |started| {
            tx.send(started.clone()).expect("send");
        })
    });
    let started = rx.recv_timeout(Duration::from_secs(30)).expect("restarted");
    let next = teapot_engine::lua::next_job_id().0;
    started.shutdown.request();
    thread.join().expect("thread").expect("engine stopped");
    assert!(
        next > id,
        "the job counter starts above the stored ids: {next} > {id}"
    );
    let interrupted = row(&project, id);
    assert_eq!(interrupted.state, "interrupted");
    assert_eq!(
        interrupted.end_reason.as_deref(),
        Some(teapot_store::jobs::ENGINE_CRASHED)
    );
    let report = teapot_store::verify::verify(
        &ProjectDir::new(&project),
        &teapot_store::verify::VerifyOptions::default(),
        &mut |_| {},
    )
    .expect("verify");
    assert!(report.is_clean(), "{report:?}");
}
