//! Lab tests of bn-32mb (M4): the per-host limiter every job shares
//! (`jobs::lanes`) and each job's blocked hosts, on virtual time.
//!
//! The rate and concurrency cases send bare HTTP/1.1 from fake jobs (as
//! `jobs.rs` does) to peers that record when each request arrived and how
//! many were open at once: what the limiter promises is measured at the
//! peer. The blocked-host cases drive the replay client as a job does: a
//! challenge answer (`cf-mitigated: challenge`) and a connect the sandbox
//! refused (`egress-blocked`, under enforcement) each count toward
//! `[challenge] host-limit`.
//!
//! bn-2umc (M5) adds the exclusive timing lane (`JobRef::timing_lane`): the
//! drain, the hold of every other request, one probe at a time at the peer,
//! `teapot stop` with 50 requests held, the release on every exit path
//! (cancel, panic, `jobs stop`, the hold's end, a revoked pass, the window's
//! end), fairness, and the relayed-requests-seen counter through the relay.

#![allow(
    clippy::many_single_char_names,
    reason = "senders are spawned in tight loops: r, n, a, t read best short"
)]

use std::net::{IpAddr, SocketAddr};
use std::os::unix::fs::PermissionsExt;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use asupersync::Cx;
use asupersync::io::{AsyncReadExt, AsyncWriteExt};
use asupersync::signal::ShutdownController;
use asupersync::time::sleep;
use serde_json::json;
use teapot_api::registry::Failure;
use teapot_core::flow::{Destination, Scheme};
use teapot_core::scope::{Scope, ScopeEntry};
use teapot_engine::capture::bus::{BusConfig, EventBus};
use teapot_engine::challenge::{Blocked, Challenges, HostVerdict};
use teapot_engine::dispatch::{ConnContext, ConnSettings, Dispatcher};
use teapot_engine::engine::NoResolver;
use teapot_engine::gate::load::{PassLocation, PassSource};
use teapot_engine::gate::window::{RequestTime, Window};
use teapot_engine::gate::{Gate, GateSettings, RelayPolicy, load};
use teapot_engine::jobs::lanes::{
    LANE_DRAIN_EXPIRED, LANE_EXPIRED, LANE_STOPPED, MAX_DRAIN, MAX_HOLD, MAX_HOSTS,
};
use teapot_engine::jobs::{
    AdmitError, JobRecords, JobRef, JobSpec, JobState, Jobs, JobsParts, MemoryRecords, ProbeError,
    RequestTarget, TimingLane,
};
use teapot_engine::listener::{self, ListenerStats, RegionMode, ServeConfig};
use teapot_engine::obs::counters::Counters;
use teapot_engine::relay::http1::RelayParts;
use teapot_engine::replay::{Message, ReplayClient, ReplayParts, ReplaySettings, Send as Replay};
use teapot_engine::stop::{StopController, StopReason};
use teapot_engine::upstream::connector::ConnectorSettings;
use teapot_engine::upstream::dial::{Dial, DialError};
use teapot_lab::clock::LabClock;
use teapot_lab::driver::Lab;
use teapot_lab::peer::{HttpPeer, Peer, PeerConn};
use teapot_lab::resolver::{ScriptedResolver, Step};
use teapot_lab::vnet::{NetStream, VirtualNet};
use teapot_store::config::challenge::ChallengeConfig;
use teapot_store::config::jobs::JobLimits;

use crate::jobs::{
    HTTP, MAX_STEPS, OK, OPEN, REQUEST, SILENT, World, addr, pass_text, send, target, world,
};

const SECOND: Duration = Duration::from_secs(1);
/// Trace events kept: thousands of tasks and waits over virtual seconds.
const TRACE: usize = 1_000_000;

/// What a peer saw: when each request arrived (virtual nanoseconds) and how
/// many were open at once.
#[derive(Debug, Default)]
struct Meter {
    open: AtomicU32,
    most: AtomicU32,
    arrivals: Mutex<Vec<u64>>,
}

impl Meter {
    fn enter(&self, at: u64) {
        let open = self.open.fetch_add(1, Ordering::SeqCst) + 1;
        self.most.fetch_max(open, Ordering::SeqCst);
        self.arrivals
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(at);
    }

    fn leave(&self) {
        self.open.fetch_sub(1, Ordering::SeqCst);
    }

    fn arrivals(&self) -> Vec<u64> {
        self.arrivals
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn most(&self) -> u32 {
        self.most.load(Ordering::SeqCst)
    }
}

/// Reads a request head, holds it open for `hold`, answers `OK`. Counted
/// in `meters` (the host's own, and one across hosts).
fn metered(meters: Vec<Arc<Meter>>, hold: Duration) -> Peer {
    Peer::handler(move |cx: Cx, mut conn: PeerConn| {
        let meters = meters.clone();
        async move {
            let mut head = Vec::new();
            let mut buf = [0_u8; 256];
            while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                match conn.stream.read(&mut buf).await {
                    Ok(0) | Err(_) => return,
                    Ok(n) => head.extend_from_slice(&buf[..n]),
                }
            }
            let at = cx.now().as_nanos();
            for m in &meters {
                m.enter(at);
            }
            if !hold.is_zero() {
                sleep(cx.now(), hold).await;
            }
            for m in &meters {
                m.leave();
            }
            let _ = conn.stream.write_all(OK).await;
        }
    })
}

/// A job's sender: admits and sends to `to` (host `host`) until `until`
/// (virtual time since the run started) or the job ends.
async fn sender(
    cx: Cx,
    net: VirtualNet,
    job: JobRef,
    host: String,
    to: SocketAddr,
    until: Duration,
) -> u64 {
    let mut sent = 0;
    let target = RequestTarget::new("http", host, to.port());
    while Duration::from_nanos(cx.now().as_nanos()) < until {
        let Ok(admission) = job.admit(&cx, "lanes", &target).await else {
            break;
        };
        if Duration::from_nanos(cx.now().as_nanos()) >= until {
            // Its turn came after the end: not sent, the turn given back.
            drop(admission);
            break;
        }
        let cut = send(&cx, &net, admission.ticket(), to).await.is_err();
        admission.sent();
        sent += 1;
        if cut {
            break;
        }
    }
    sent
}

/// The most arrivals in any one-second window.
fn most_in_a_second(arrivals: &[u64]) -> usize {
    let mut sorted = arrivals.to_vec();
    sorted.sort_unstable();
    let second = u64::try_from(SECOND.as_nanos()).unwrap_or(u64::MAX);
    (0..sorted.len())
        .map(|i| {
            sorted[i..]
                .iter()
                .take_while(|t| **t < sorted[i] + second)
                .count()
        })
        .max()
        .unwrap_or(0)
}

// ---- Rate: two jobs on one host together stay at 10 a second --------------------------

#[test]
fn two_jobs_on_one_host_together_stay_at_the_hosts_rate_at_the_peer() {
    for seed in 0..2 {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().to_owned();
        let meter = Arc::new(Meter::default());
        let net = VirtualNet::new();
        net.peer(
            addr(HTTP),
            metered(vec![Arc::clone(&meter)], Duration::ZERO),
        );
        let run = Lab::new("lanes rate")
            .workers(2)
            .max_steps(MAX_STEPS * 4)
            .trace_capacity(TRACE)
            .run(seed, move |cx| async move {
                let peers = net.start(&cx).expect("peers");
                let w = world(&path, &pass_text(OPEN, None), JobLimits::default(), false);
                let mut jobs = Vec::new();
                let mut tasks = Vec::new();
                for name in ["a", "b"] {
                    let job = w
                        .jobs
                        .start(&cx, JobSpec::new("crawl", json!({ "name": name })))
                        .await
                        .expect("start");
                    for _ in 0..4 {
                        let (r, n) = (job.job_ref(), net.clone());
                        tasks.push(
                            job.spawn(move |tcx| {
                                sender(tcx, n, r, "app.example".into(), addr(HTTP), 10 * SECOND)
                            })
                            .expect("spawn"),
                        );
                    }
                    jobs.push(job);
                }
                let mut per_job = [0_u64; 2];
                for (i, mut task) in tasks.into_iter().enumerate() {
                    per_job[i / 4] += task.join(&cx).await.unwrap_or(0);
                }
                let outcomes: Vec<_> = jobs.into_iter().map(|j| j.finish(json!({}))).collect();
                peers.stop(&cx).await;
                (per_job, outcomes, w.jobs.lanes().in_flight())
            });
        let (per_job, outcomes, in_flight) = run.output;
        let arrivals = meter.arrivals();
        let within: Vec<u64> = arrivals
            .iter()
            .copied()
            .filter(|t| *t < u64::try_from((10 * SECOND).as_nanos()).unwrap_or(u64::MAX))
            .collect();
        assert!(
            within.len() <= 100,
            "at most 10 a second over 10 s: {}",
            within.len()
        );
        assert!(within.len() >= 95, "the rate is used: {}", within.len());
        assert!(
            most_in_a_second(&arrivals) <= 10,
            "{}",
            most_in_a_second(&arrivals)
        );
        assert!(
            per_job.iter().all(|n| *n >= 30),
            "both jobs are served: {per_job:?}"
        );
        assert!(outcomes.iter().all(|o| o.state == JobState::Completed));
        assert_eq!(in_flight, 0);
    }
}

// ---- Concurrency: never more than 4 open at the peer ----------------------------------

#[test]
fn concurrency_at_the_peer_never_exceeds_four_for_every_job_together() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().to_owned();
    let meter = Arc::new(Meter::default());
    let net = VirtualNet::new();
    // Each request is held 2 s: without the cap, 10 a second would pile up 20.
    net.peer(addr(HTTP), metered(vec![Arc::clone(&meter)], 2 * SECOND));
    let run = Lab::new("lanes concurrency")
        .workers(2)
        .max_steps(MAX_STEPS * 2)
        .trace_capacity(TRACE)
        .run(5, move |cx| async move {
            let peers = net.start(&cx).expect("peers");
            let w = world(&path, &pass_text(OPEN, None), JobLimits::default(), false);
            let mut jobs = Vec::new();
            let mut tasks = Vec::new();
            for _ in 0..2 {
                let job = w
                    .jobs
                    .start(&cx, JobSpec::new("crawl", json!({})))
                    .await
                    .expect("start");
                for _ in 0..6 {
                    let (r, n) = (job.job_ref(), net.clone());
                    tasks.push(
                        job.spawn(move |tcx| {
                            sender(tcx, n, r, "app.example".into(), addr(HTTP), 8 * SECOND)
                        })
                        .expect("spawn"),
                    );
                }
                jobs.push(job);
            }
            let mut total = 0;
            for mut task in tasks {
                total += task.join(&cx).await.unwrap_or(0);
            }
            for job in jobs {
                let _ = job.finish(json!({}));
            }
            peers.stop(&cx).await;
            total
        });
    assert!(run.output >= 12, "{}", run.output);
    assert_eq!(meter.most(), 4, "the cap is reached and never passed");
}

// ---- The global cap across 20 hosts, and a host at its cap delays no other ------------

#[test]
fn the_global_cap_holds_across_twenty_hosts_and_every_host_is_served() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().to_owned();
    let all = Arc::new(Meter::default());
    let net = VirtualNet::new();
    let hosts: Vec<(Arc<Meter>, SocketAddr)> = (0..20)
        .map(|i| {
            let m = Arc::new(Meter::default());
            let a = SocketAddr::new(IpAddr::from([192, 0, 2, 100 + i]), 80);
            net.peer(a, metered(vec![Arc::clone(&m), Arc::clone(&all)], SECOND));
            (m, a)
        })
        .collect();
    let to: Vec<SocketAddr> = hosts.iter().map(|(_, a)| *a).collect();
    let run = Lab::new("lanes global")
        .workers(2)
        .max_steps(MAX_STEPS * 4)
        .trace_capacity(TRACE)
        .run(6, move |cx| async move {
            let peers = net.start(&cx).expect("peers");
            let limits = JobLimits {
                max_concurrency: 8,
                ..JobLimits::default()
            };
            let w = world(&path, &pass_text(OPEN, None), limits, false);
            let job = w
                .jobs
                .start(&cx, JobSpec::new("crawl", json!({})))
                .await
                .expect("start");
            let mut tasks = Vec::new();
            for (i, a) in to.iter().enumerate() {
                for _ in 0..2 {
                    let (r, n, a) = (job.job_ref(), net.clone(), *a);
                    tasks.push(
                        job.spawn(move |tcx| {
                            sender(tcx, n, r, format!("h{i}.example"), a, 6 * SECOND)
                        })
                        .expect("spawn"),
                    );
                }
            }
            for mut task in tasks {
                let _ = task.join(&cx).await;
            }
            let _ = job.finish(json!({}));
            peers.stop(&cx).await;
        });
    let () = run.output;
    assert_eq!(
        all.most(),
        8,
        "never more than max-concurrency at once in all"
    );
    for (i, (m, _)) in hosts.iter().enumerate() {
        assert!(!m.arrivals().is_empty(), "host {i} was served");
        assert!(m.most() <= 4);
    }
}

#[test]
fn a_host_at_its_cap_never_delays_requests_to_another_host() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().to_owned();
    let fast = Arc::new(Meter::default());
    let net = VirtualNet::new();
    net.peer(addr(HTTP), metered(vec![Arc::clone(&fast)], Duration::ZERO));
    net.peer(addr(SILENT), Peer::silent());
    let run = Lab::new("lanes no head of line")
        .workers(2)
        .max_steps(MAX_STEPS * 2)
        .trace_capacity(TRACE)
        .run(7, move |cx| async move {
            let peers = net.start(&cx).expect("peers");
            let w = world(&path, &pass_text(OPEN, None), JobLimits::default(), false);
            let job = w
                .jobs
                .start(&cx, JobSpec::new("crawl", json!({})))
                .await
                .expect("start");
            // Ten senders on the silent host: four hang, six wait.
            let mut stuck = Vec::new();
            for _ in 0..10 {
                let (r, n) = (job.job_ref(), net.clone());
                stuck.push(
                    job.spawn(move |tcx| {
                        sender(tcx, n, r, "slow.example".into(), addr(SILENT), 60 * SECOND)
                    })
                    .expect("spawn"),
                );
            }
            sleep(cx.now(), SECOND).await;
            let (r, n) = (job.job_ref(), net.clone());
            let started = Duration::from_nanos(cx.now().as_nanos());
            let mut quick = job
                .spawn(move |tcx| {
                    sender(
                        tcx,
                        n,
                        r,
                        "app.example".into(),
                        addr(HTTP),
                        started + 3 * SECOND,
                    )
                })
                .expect("spawn");
            let served = quick.join(&cx).await.unwrap_or(0);
            let status = w.jobs.status();
            w.stop.stop(StopReason::Operator, "teapot stop");
            for mut task in stuck {
                let _ = task.join(&cx).await;
            }
            let _ = job.finish(json!({}));
            peers.stop(&cx).await;
            (served, status)
        });
    let (served, status) = run.output;
    assert!(served >= 29, "app.example kept its own rate: {served}");
    let slow = status
        .lanes
        .busiest
        .iter()
        .find(|h| h.host == "http://slow.example:81")
        .expect("listed");
    assert_eq!((slow.in_flight, slow.waiting), (4, 6), "{status:?}");
    assert_eq!(fast.arrivals().len() as u64, served);
}

// ---- A lower rate for one job, and asking for more is refused ------------------------

#[test]
fn a_job_asking_for_rate_two_gets_two_and_another_job_shares_the_rest() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().to_owned();
    let meter = Arc::new(Meter::default());
    let net = VirtualNet::new();
    net.peer(
        addr(HTTP),
        metered(vec![Arc::clone(&meter)], Duration::ZERO),
    );
    let run = Lab::new("lanes job rate")
        .workers(2)
        .max_steps(MAX_STEPS * 4)
        .trace_capacity(TRACE)
        .run(8, move |cx| async move {
            let peers = net.start(&cx).expect("peers");
            let w = world(&path, &pass_text(OPEN, None), JobLimits::default(), false);
            let refused = w
                .jobs
                .start(&cx, JobSpec::new("crawl", json!({})).rate(11))
                .await
                .expect_err("above the limit");
            let refused = (
                Failure::reason(&refused),
                Failure::fix(&refused),
                Failure::class(&refused),
            );
            let slow = w
                .jobs
                .start(&cx, JobSpec::new("crawl", json!({})).rate(2))
                .await
                .expect("slow");
            let full = w
                .jobs
                .start(&cx, JobSpec::new("crawl", json!({})))
                .await
                .expect("full");
            let mut tasks = Vec::new();
            for job in [&slow, &full] {
                for _ in 0..3 {
                    let (r, n) = (job.job_ref(), net.clone());
                    tasks.push(
                        job.spawn(move |tcx| {
                            sender(tcx, n, r, "app.example".into(), addr(HTTP), 10 * SECOND)
                        })
                        .expect("spawn"),
                    );
                }
            }
            let mut sent = [0_u64; 2];
            for (i, mut task) in tasks.into_iter().enumerate() {
                sent[i / 3] += task.join(&cx).await.unwrap_or(0);
            }
            let _ = slow.finish(json!({}));
            let _ = full.finish(json!({}));
            peers.stop(&cx).await;
            (refused, sent)
        });
    let ((reason, fix, class), [slow, full]) = run.output;
    assert_eq!(reason, "rate-above-limit");
    assert!(
        fix.as_deref()
            .is_some_and(|f| f.contains("teapot config set jobs.rate")),
        "{fix:?}"
    );
    assert_eq!(class, teapot_api::registry::ErrorClass::Usage);
    assert!((19..=20).contains(&slow), "rate 2 over 10 s: {slow}");
    assert!(full >= 75, "the other job takes the rest: {full}");
    assert!(
        slow + full <= 100,
        "together within the host's rate: {}",
        slow + full
    );
    assert!(most_in_a_second(&meter.arrivals()) <= 10);
}

// ---- teapot stop while 50 requests wait -----------------------------------------------

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "one scenario: 54 senders, the stop, and what each saw"
)]
fn teapot_stop_ends_fifty_waiting_requests_at_once_with_no_bytes_and_no_units() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().to_owned();
    let net = VirtualNet::new();
    net.peer(addr(SILENT), Peer::silent());
    let run = Lab::new("lanes stop")
        .workers(2)
        .max_steps(MAX_STEPS * 2)
        .trace_capacity(TRACE)
        .run(9, move |cx| async move {
            let peers = net.start(&cx).expect("peers");
            let w = world(
                &path,
                &pass_text(OPEN, Some("requests = 1000")),
                JobLimits::default(),
                true,
            );
            let job = w
                .jobs
                .start(&cx, JobSpec::new("crawl", json!({})))
                .await
                .expect("start");
            let mut tasks = Vec::new();
            for _ in 0..54 {
                let (r, n, alloc) = (job.job_ref(), net.clone(), w.allocator.clone());
                tasks.push(
                    job.spawn(move |tcx| async move {
                        let t = RequestTarget::new("http", "app.example", 81);
                        let admitted = match r.admit(&tcx, "wait", &t).await {
                            Ok(a) => a,
                            Err(e) => {
                                return (false, e.ended().map(|e| e.state), tcx.now().as_nanos());
                            }
                        };
                        let mut units = alloc.reserve(&tcx, r.draw()).await.expect("unit");
                        units.use_one().expect("one");
                        let _ = send(&tcx, &n, admitted.ticket(), addr(SILENT)).await;
                        admitted.sent();
                        (true, None, tcx.now().as_nanos())
                    })
                    .expect("spawn"),
                );
            }
            sleep(cx.now(), 2 * SECOND).await;
            let waiting = w.jobs.status().active[0].waiting.clone();
            let bytes = net.handle(addr(SILENT)).bytes_received();
            let stop_at = cx.now().as_nanos();
            w.stop.stop(StopReason::Operator, "teapot stop");
            // A task ends with its value, or cancelled with the job's region
            // (the stop cancels it too).
            let mut ends = Vec::new();
            let mut cancelled = 0;
            for mut task in tasks {
                match task.join(&cx).await {
                    Ok(end) => ends.push(end),
                    Err(_) => cancelled += 1,
                }
            }
            let all_ended = cx.now().as_nanos() - stop_at;
            let lanes_after = w.jobs.lanes().status();
            sleep(cx.now(), SECOND).await;
            let later = net.handle(addr(SILENT)).bytes_received();
            let outcome = job.finish(json!({}));
            let spent = w.allocator.status().expect("metered").handed;
            let lanes = w.jobs.lanes().status();
            peers.stop(&cx).await;
            (
                waiting,
                bytes,
                later,
                (ends, cancelled, all_ended, lanes_after),
                outcome,
                spent,
                lanes,
            )
        });
    let (waiting, bytes, later, (ends, cancelled, all_ended, lanes_after), outcome, spent, lanes) =
        run.output;
    assert_eq!(waiting.waiting, 50, "{waiting:?}");
    assert_eq!(waiting.hosts, ["http://app.example:81"]);
    assert_eq!(bytes, 4 * REQUEST.len() as u64);
    assert_eq!(later, bytes, "no byte reached the peer after the stop");
    let second = u64::try_from(SECOND.as_nanos()).unwrap_or(u64::MAX);
    assert_eq!(ends.len() + cancelled, 54);
    assert!(
        all_ended <= second,
        "all ended within 1 virtual second: {all_ended} ns"
    );
    for (sent, state, _) in &ends {
        if !sent {
            assert_eq!(
                *state,
                Some(JobState::Stopped),
                "a waiter ends with JobEnded"
            );
        }
    }
    assert_eq!(
        (lanes_after.in_flight, lanes_after.waiting),
        (0, 0),
        "nothing waits or holds a slot once they ended"
    );
    assert_eq!(spent, 4, "only the four sent requests took a unit");
    assert_eq!(outcome.state, JobState::Stopped);
    assert_eq!((lanes.in_flight, lanes.waiting), (0, 0));
}

// ---- Refusals without admission -------------------------------------------------------

#[test]
fn a_thousand_direct_refusals_take_no_time_no_turn_and_no_slot() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().to_owned();
    let run = Lab::new("lanes refuse")
        .max_steps(MAX_STEPS)
        .trace_capacity(TRACE)
        .run(14, move |cx| async move {
            let limits = JobLimits {
                rate: 1,
                max_refused: 1_000,
                ..JobLimits::default()
            };
            let w = world(&path, &pass_text(OPEN, None), limits, false);
            let job = w
                .jobs
                .start(&cx, JobSpec::new("crawl", json!({})))
                .await
                .expect("start");
            let started = cx.now().as_nanos();
            let mut results = Vec::new();
            for i in 0..1_001 {
                results.push(
                    job.refuse("out-of-scope", &format!("https://cdn.example/{i}"))
                        .map_err(|e| e.state),
                );
            }
            let elapsed = cx.now().as_nanos() - started;
            let lanes = w.jobs.lanes().status();
            let counters = job.counters();
            let outcome = job.finish(json!({}));
            (results, elapsed, lanes, counters, outcome)
        });
    let (results, elapsed, lanes, counters, outcome) = run.output;
    assert_eq!(elapsed, 0, "no virtual time passed");
    assert_eq!((lanes.in_flight, lanes.waiting, lanes.hosts), (0, 0, 0));
    assert!(results[..1_000].iter().all(Result::is_ok));
    assert_eq!(
        results[1_000],
        Err(JobState::RefusedLimit),
        "the 1,000th ended the job"
    );
    assert_eq!(counters.refused, 1_000);
    assert_eq!((counters.sent, counters.units), (0, 0));
    assert_eq!(outcome.state, JobState::RefusedLimit);
    assert_eq!(
        outcome.result["refused"].as_array().map(Vec::len),
        Some(100),
        "the list is bounded; the count is exact"
    );
}

// ---- No slot leaks; bounded memory ----------------------------------------------------

#[test]
fn ten_thousand_admissions_dropped_unsettled_leak_no_slot() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().to_owned();
    let run = Lab::new("lanes drop")
        .max_steps(MAX_STEPS * 20)
        .trace_capacity(TRACE)
        .run(10, move |cx| async move {
            let w = world(&path, &pass_text(OPEN, None), JobLimits::default(), false);
            let job = w
                .jobs
                .start(&cx, JobSpec::new("crawl", json!({})))
                .await
                .expect("start");
            let mut most = 0;
            for _ in 0..10_000 {
                let a = job.admit(&cx, "drop", &target()).await.expect("admit");
                most = most.max(w.jobs.lanes().in_flight());
                drop(a);
            }
            let left = (w.jobs.lanes().in_flight(), w.jobs.lanes().tracked_hosts());
            let outcome = job.finish(json!({}));
            (
                most,
                left,
                outcome,
                Duration::from_nanos(cx.now().as_nanos()),
            )
        });
    let (most, left, outcome, elapsed) = run.output;
    assert_eq!(most, 1);
    assert_eq!(left, (0, 0), "no slot in flight and no host kept");
    assert_eq!(outcome.counters.sent, 0);
    assert!(
        elapsed < SECOND,
        "an unused turn is given back: {elapsed:?}"
    );
}

/// bn-29t8: a job that has sent nothing for a while says what its requests
/// wait on (`scan status` shows it as `waiting`): here a timing hold that
/// drains the host for a request in flight, and holds the next turn.
/// bn-30ze: the line says how long the drain may still hold the host.
#[test]
fn a_job_that_sends_nothing_says_what_its_requests_wait_on() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().to_owned();
    let run = Lab::new("lanes stall")
        .max_steps(MAX_STEPS)
        .trace_capacity(TRACE)
        .run(31, move |cx| async move {
            let w = world(&path, &pass_text(OPEN, None), JobLimits::default(), false);
            let job = w
                .jobs
                .start(&cx, JobSpec::new("scan", json!({})))
                .await
                .expect("start");
            let id = job.id();
            let after = 20 * SECOND;
            let in_flight = job.admit(&cx, "in flight", &target()).await.expect("admit");
            let r = job.job_ref();
            let mut hold = cx
                .spawn(move |tcx| async move {
                    r.timing_lane(&tcx, "timing", &target(), SECOND)
                        .await
                        .map(drop)
                        .is_ok()
                })
                .expect("spawn");
            let r = job.job_ref();
            let mut next = cx
                .spawn(move |tcx| async move {
                    r.admit(&tcx, "next", &target()).await.map(drop).is_ok()
                })
                .expect("spawn");
            sleep(cx.now(), 10 * SECOND).await;
            let early = w.jobs.stall_of(id, after);
            sleep(cx.now(), 11 * SECOND).await;
            let stalled = w.jobs.stall_of(id, after);
            in_flight.sent();
            let granted = hold.join(&cx).await.unwrap_or(false);
            let went = next.join(&cx).await.unwrap_or(false);
            let moving = w.jobs.stall_of(id, after);
            let _ = job.finish(json!({}));
            (early, stalled, granted, went, moving)
        });
    let (early, stalled, granted, went, moving) = run.output;
    assert_eq!(early, None, "10 s with nothing sent is not a stall yet");
    let stalled = stalled.expect("21 s with nothing sent");
    assert_eq!(stalled.idle.as_secs(), 21, "{stalled:?}");
    assert_eq!(stalled.admitted, 2, "the one in flight and the next");
    assert_eq!(
        stalled.waits,
        vec![format!(
            "1 request waits for a turn on {}: a timing hold waits for 1 request in flight to it to end and holds every new turn until then, for at most 9 s more (then the hold lapses and its timing check is skipped)",
            teapot_engine::jobs::HostKey::new("http", "app.example", 80)
        )],
        "{stalled:?}"
    );
    assert!(
        granted && went,
        "the hold, then the next request, once it was sent"
    );
    assert_eq!(moving, None, "a request was just sent");
}

/// bn-30ze: a timing hold's drain is bounded. A request in flight that never
/// ends (it waits on something else while it holds its slot) used to keep
/// the hold draining, and every new turn of the host held behind it, until
/// the job's time budget. Now the hold lapses `MAX_DRAIN` after it began to
/// hold the host: the next request goes, and the timing lane answers
/// skipped (`lane-drain-expired`, nothing sent) so its check reports the
/// measurement refused, never a verdict.
#[test]
fn a_slot_holder_that_never_ends_stalls_the_host_no_longer_than_the_drain_bound() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().to_owned();
    let run = Lab::new("lanes drain bound")
        .max_steps(MAX_STEPS)
        .trace_capacity(TRACE)
        .run(32, move |cx| async move {
            let w = world(&path, &pass_text(OPEN, None), JobLimits::default(), false);
            let job = w
                .jobs
                .start(
                    &cx,
                    JobSpec::new("scan", json!({})).max_time(Duration::from_secs(600)),
                )
                .await
                .expect("start");
            let start = cx.now().as_nanos();
            // Held to the end: never settled while the test looks.
            let stuck = job.admit(&cx, "stuck", &target()).await.expect("admit");
            let r = job.job_ref();
            let mut hold = cx
                .spawn(move |tcx| async move {
                    let got = r.timing_lane(&tcx, "timing", &target(), SECOND).await;
                    let at = tcx.now();
                    (got.map(drop), at.as_nanos())
                })
                .expect("spawn");
            sleep(cx.now(), SECOND).await;
            let r = job.job_ref();
            let mut next = cx
                .spawn(move |tcx| async move {
                    let got = r.admit(&tcx, "next", &target()).await;
                    let at = tcx.now();
                    (got.map(drop).is_ok(), at.as_nanos())
                })
                .expect("spawn");
            sleep(cx.now(), 19 * SECOND).await;
            let waiting = w.jobs.lanes().waits_of(job.id());
            let (lapsed, lapsed_at) = hold.join(&cx).await.expect("join");
            let (went, went_at) = next.join(&cx).await.expect("join");
            let ending = job.job_ref().ending();
            drop(stuck);
            let _ = job.finish(json!({}));
            (
                waiting,
                lapsed,
                lapsed_at.saturating_sub(start),
                went,
                went_at.saturating_sub(start),
                ending,
            )
        });
    let (waiting, lapsed, lapsed_at, went, went_at, ending) = run.output;
    assert_eq!(ending, None, "the job did not run out its time");
    assert_eq!(
        waiting,
        vec![format!(
            "1 request waits for a turn on {}: a timing hold waits for 1 request in flight to it to end and holds every new turn until then, for at most 10 s more (then the hold lapses and its timing check is skipped)",
            teapot_engine::jobs::HostKey::new("http", "app.example", 80)
        )],
    );
    match lapsed {
        Err(AdmitError::Skipped(skipped)) => {
            assert_eq!(skipped.reason, LANE_DRAIN_EXPIRED, "{skipped:?}");
            assert!(
                skipped.message.contains("did not end within 30 s"),
                "{skipped:?}"
            );
        }
        other => panic!("the hold lapses, skipped: {other:?}"),
    }
    let bound = u64::try_from(MAX_DRAIN.as_nanos()).expect("nanos");
    let second = u64::try_from(SECOND.as_nanos()).expect("nanos");
    assert!(
        (bound..bound + second).contains(&lapsed_at),
        "the hold lapsed at its bound: {lapsed_at} ns"
    );
    assert!(went, "the next request got its turn");
    assert!(
        went_at <= bound + second,
        "the next request waited no longer than the drain bound: {went_at} ns"
    );
}

/// bn-mnt4: the lines the engine's tracing wrote while a lab ran, one per
/// event, in a buffer.
#[derive(Clone, Default)]
struct LogSink(Arc<Mutex<Vec<u8>>>);

impl LogSink {
    /// The limiter's lines (other parts of the engine log here too).
    fn lines(&self) -> Vec<serde_json::Value> {
        let bytes = self
            .0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        String::from_utf8_lossy(&bytes)
            .lines()
            .map(|line| serde_json::from_str::<serde_json::Value>(line).expect("a JSON log line"))
            .filter(|line| line["target"] == "teapot_engine::jobs::lanes")
            .collect()
    }
}

impl std::io::Write for LogSink {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for LogSink {
    type Writer = Self;

    fn make_writer(&'a self) -> Self {
        self.clone()
    }
}

/// What a lab run of a long wait wrote: the limiter's lines at 29 s, at 31 s,
/// and in all.
struct WaitLog {
    at_29: usize,
    at_31: Vec<serde_json::Value>,
    all: Vec<serde_json::Value>,
    went: bool,
}

fn json_subscriber(
    sink: &LogSink,
    level: tracing::Level,
) -> impl tracing::Subscriber + Send + Sync + 'static {
    tracing_subscriber::fmt()
        .json()
        .flatten_event(true)
        .with_ansi(false)
        .with_max_level(level)
        .with_writer(sink.clone())
        .finish()
}

/// A request waits for the host's one slot while another holds it: 29 s, 31 s
/// and 50 s of virtual time, then the slot is let go.
fn slot_wait(level: tracing::Level) -> WaitLog {
    let sink = LogSink::default();
    let seen = sink.clone();
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().to_owned();
    let run = tracing::subscriber::with_default(json_subscriber(&sink, level), || {
        Lab::new("lanes wait warning")
            .max_steps(MAX_STEPS)
            .trace_capacity(TRACE)
            .run(33, move |cx| async move {
                let limits = JobLimits {
                    concurrency: 1,
                    ..JobLimits::default()
                };
                let w = world(&path, &pass_text(OPEN, None), limits, false);
                let job = w
                    .jobs
                    .start(&cx, JobSpec::new("scan", json!({})))
                    .await
                    .expect("start");
                // Takes the host's one slot and keeps it.
                let stuck = job.admit(&cx, "stuck", &target()).await.expect("admit");
                let r = job.job_ref();
                let mut next = cx
                    .spawn(move |tcx| async move {
                        r.admit(&tcx, "next", &target()).await.map(drop).is_ok()
                    })
                    .expect("spawn");
                sleep(cx.now(), 29 * SECOND).await;
                let at_29 = seen.lines().len();
                sleep(cx.now(), 2 * SECOND).await;
                let at_31 = seen.lines();
                sleep(cx.now(), 19 * SECOND).await;
                assert_eq!(seen.lines().len(), at_31.len(), "no second warning");
                stuck.sent();
                let went = next.join(&cx).await.unwrap_or(false);
                let id = job.id().0;
                let _ = job.finish(json!({}));
                (at_29, at_31, went, id)
            })
    });
    let (at_29, at_31, went, id) = run.output;
    let all = sink.lines();
    // Every line of the wait names its job.
    for line in &all {
        assert_eq!(line["job"], id.to_string(), "{line}");
    }
    WaitLog {
        at_29,
        at_31,
        all,
        went,
    }
}

/// bn-mnt4: a request that waits for a turn past `WAIT_WARN_AFTER` (30 s)
/// logs one warning naming the job, the kind of turn and the cause, never a
/// second for the same wait; when the wait ends later, one info line says
/// so. On virtual time: the lab clock runs 50 s in no real time. At the
/// default level (INFO) no line names the host.
#[test]
fn a_waiter_past_thirty_seconds_logs_one_warning_and_one_end_line_without_the_host() {
    let log = slot_wait(tracing::Level::INFO);
    assert_eq!(log.at_29, 0, "nothing is logged before 30 s");
    assert_eq!(log.at_31.len(), 1, "one warning at 31 s: {:?}", log.at_31);
    assert!(log.went, "the waiter got its turn once the slot was free");
    let warning = &log.at_31[0];
    assert_eq!(warning["level"], "WARN");
    assert_eq!(warning["lane"], "turn");
    assert_eq!(warning["waited_secs"], 30);
    assert_eq!(warning["cause"], "its slots are all in use (1 in flight)");
    assert_eq!(
        log.all.len(),
        2,
        "one warning and one end line: {:?}",
        log.all
    );
    assert_eq!(log.all[1]["level"], "INFO");
    assert_eq!(log.all[1]["outcome"], "the turn was granted");
    assert_eq!(log.all[1]["waited_secs"], 50);
    let text = serde_json::to_string(&log.all).expect("json");
    assert!(
        !text.contains("app.example") && !text.contains("http://"),
        "a host or a URL at INFO: {text}"
    );
}

/// bn-mnt4: at DEBUG the host is there, in a line beside each of the two.
#[test]
fn the_host_of_a_long_wait_is_logged_at_debug_only() {
    let log = slot_wait(tracing::Level::DEBUG);
    let host = teapot_engine::jobs::HostKey::new("http", "app.example", 80).to_string();
    let debug: Vec<_> = log.all.iter().filter(|l| l["level"] == "DEBUG").collect();
    assert_eq!(
        debug.len(),
        2,
        "one at the warning, one at the end: {:?}",
        log.all
    );
    for line in &debug {
        assert_eq!(line["host"], host.as_str(), "{line}");
    }
    for line in log.all.iter().filter(|l| l["level"] != "DEBUG") {
        assert!(
            !serde_json::to_string(line)
                .expect("json")
                .contains("app.example"),
            "{line}"
        );
    }
    assert_eq!(log.at_31.len(), 2, "the warning and its debug line");
}

/// A timing hold queues behind another hold of the host for 29 s, 34 s, then
/// until the first is released.
fn hold_wait(level: tracing::Level) -> WaitLog {
    let sink = LogSink::default();
    let seen = sink.clone();
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().to_owned();
    let run = tracing::subscriber::with_default(json_subscriber(&sink, level), || {
        Lab::new("lanes hold warning")
            .max_steps(MAX_STEPS)
            .trace_capacity(TRACE)
            .run(34, move |cx| async move {
                let w = world(&path, &pass_text(OPEN, None), JobLimits::default(), false);
                let job = w
                    .jobs
                    .start(
                        &cx,
                        JobSpec::new("scan", json!({})).max_time(Duration::from_secs(600)),
                    )
                    .await
                    .expect("start");
                // The first hold takes the host for its whole 60 s.
                let first = job
                    .job_ref()
                    .timing_lane(&cx, "first", &target(), MAX_HOLD)
                    .await
                    .expect("first hold");
                let r = job.job_ref();
                let mut second = cx
                    .spawn(move |tcx| async move {
                        r.timing_lane(&tcx, "second", &target(), SECOND)
                            .await
                            .map(drop)
                            .is_ok()
                    })
                    .expect("spawn");
                sleep(cx.now(), 29 * SECOND).await;
                let at_29 = seen.lines().len();
                sleep(cx.now(), 5 * SECOND).await;
                let at_34 = seen.lines();
                first.release();
                let went = second.join(&cx).await.unwrap_or(false);
                let id = job.id().0;
                let _ = job.finish(json!({}));
                (at_29, at_34, went, id)
            })
    });
    let (at_29, at_31, went, id) = run.output;
    let all = sink.lines();
    for line in &all {
        assert_eq!(line["job"], id.to_string(), "{line}");
    }
    WaitLog {
        at_29,
        at_31,
        all,
        went,
    }
}

/// bn-mnt4: the same one warning for a wait for a hold of the host (a timing
/// hold queued behind another hold), with its own cause, and no host at
/// INFO; the host at DEBUG.
#[test]
fn a_hold_waiting_past_thirty_seconds_logs_one_warning_too() {
    let log = hold_wait(tracing::Level::INFO);
    assert_eq!(log.at_29, 0, "nothing is logged before 30 s");
    assert_eq!(log.at_31.len(), 1, "one warning: {:?}", log.at_31);
    assert!(log.went, "the second hold came once the first was released");
    assert_eq!(log.at_31[0]["level"], "WARN");
    assert_eq!(log.at_31[0]["lane"], "hold");
    assert_eq!(
        log.at_31[0]["cause"],
        "another timing hold of the host comes first"
    );
    assert_eq!(
        log.all.len(),
        2,
        "one warning and one end line: {:?}",
        log.all
    );
    assert_eq!(log.all[1]["outcome"], "the hold was granted");
    let text = serde_json::to_string(&log.all).expect("json");
    assert!(!text.contains("app.example"), "a host at INFO: {text}");

    let log = hold_wait(tracing::Level::DEBUG);
    let debug: Vec<_> = log.all.iter().filter(|l| l["level"] == "DEBUG").collect();
    assert_eq!(debug.len(), 2, "{:?}", log.all);
    let host = teapot_engine::jobs::HostKey::new("http", "app.example", 80).to_string();
    assert!(
        debug.iter().all(|l| l["host"] == host.as_str()),
        "{debug:?}"
    );
}

#[test]
fn ten_thousand_distinct_hosts_leave_bounded_memory() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().to_owned();
    let run = Lab::new("lanes hosts")
        .max_steps(MAX_STEPS * 20)
        .trace_capacity(TRACE)
        .run(11, move |cx| async move {
            let limits = JobLimits {
                max_requests: 20_000,
                ..JobLimits::default()
            };
            let w = world(&path, &pass_text(OPEN, None), limits, false);
            let job = w
                .jobs
                .start(&cx, JobSpec::new("crawl", json!({})))
                .await
                .expect("start");
            let mut most = 0;
            for i in 0..10_000 {
                let t = RequestTarget::new("http", format!("h{i}.example"), 80);
                let a = job.admit(&cx, "many", &t).await.expect("admit");
                a.sent();
                most = most.max(w.jobs.lanes().tracked_hosts());
            }
            sleep(cx.now(), SECOND).await;
            let status = w.jobs.lanes().status();
            let _ = job.finish(json!({}));
            (most, status)
        });
    let (most, status) = run.output;
    assert!(most <= MAX_HOSTS, "{most}");
    assert_eq!(most, MAX_HOSTS, "the table fills to its bound, no further");
    assert!(status.evicted >= (10_000 - MAX_HOSTS) as u64, "{status:?}");
    assert!(status.hosts <= MAX_HOSTS as u64);
}

// ---- Blocked hosts: challenges and egress-blocked -------------------------------------

const APP: &str = "app.example.test";
const APP_IP: &str = "192.0.2.10";
const OTHER: &str = "open.example.test";
const OTHER_IP: &str = "192.0.2.20";
const TIME: RequestTime = RequestTime {
    connect: Duration::from_secs(5),
    head: Duration::from_secs(10),
    body_idle: Duration::from_secs(10),
};

fn sock(ip: &str, port: u16) -> SocketAddr {
    SocketAddr::new(ip.parse::<IpAddr>().expect("ip"), port)
}

fn get(host: &str, job: &JobRef) -> Replay {
    let raw = format!("GET /item HTTP/1.1\r\nHost: {host}\r\n\r\n");
    let mut send = Replay::replay(
        Message::Raw(raw.into_bytes()),
        Destination {
            scheme: Scheme::Http,
            host: host.to_owned(),
            port: 80,
        },
        None,
    );
    send.job = Some(job.id());
    send
}

/// The virtual network, except that dials to `refused` fail as playpen
/// refuses a connect (`EHOSTUNREACH`).
#[derive(Debug, Clone)]
struct Sandboxed {
    net: VirtualNet,
    refused: Option<SocketAddr>,
}

impl Dial for Sandboxed {
    type Stream = NetStream;

    async fn dial(
        &self,
        cx: &Cx,
        addr: SocketAddr,
        timeout: Duration,
    ) -> Result<NetStream, DialError> {
        if self.refused == Some(addr) {
            return Err(DialError::Io {
                addr,
                source: std::io::Error::from_raw_os_error(113),
            });
        }
        self.net.dial(cx, addr, timeout).await
    }
}

/// A job sending ten requests through the replay client, alternating the
/// two hosts, reporting each result with `record_block`. `refused`: the
/// app's connects are refused by the sandbox (else it answers with a
/// challenge).
#[allow(
    clippy::too_many_lines,
    reason = "the replay client is built in start-up order, as challenge.rs does"
)]
fn blocked_host_job(
    lab_seed: u64,
    egress: bool,
) -> (
    Vec<(String, String)>,
    teapot_engine::jobs::JobOutcome,
    u64,
    usize,
) {
    let net = VirtualNet::new();
    if !egress {
        net.peer(
            sock(APP_IP, 80),
            Peer::http(HttpPeer::new().respond(
                "HTTP/1.1 403 Forbidden\r\ncf-mitigated: challenge\r\nContent-Length: 9\r\n\r\nchallenge",
            )),
        );
    }
    net.peer(
        sock(OTHER_IP, 80),
        Peer::http(HttpPeer::new().respond("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")),
    );
    let clock = LabClock::default().shared();
    let gate = load::open(
        None,
        GateSettings {
            relay: RelayPolicy::Allow,
            required: false,
        },
        clock.clone(),
    );
    let mut scope = Scope::default();
    for entry in [APP, OTHER] {
        assert_eq!(
            scope.add(ScopeEntry::parse(entry).expect("entry")),
            Ok(true)
        );
    }
    gate.scope().replace(scope);
    let resolver = ScriptedResolver::new()
        .script(APP, [Step::answer([APP_IP.parse::<IpAddr>().expect("ip")])])
        .script(
            OTHER,
            [Step::answer([OTHER_IP.parse::<IpAddr>().expect("ip")])],
        );
    let run = Lab::new("lanes blocked hosts")
        .workers(2)
        .max_steps(MAX_STEPS * 2)
        .trace_capacity(TRACE)
        .run(lab_seed, move |cx| async move {
            let peers = net.start(&cx).expect("peers");
            let stop = StopController::new(gate.clone(), clock.clone());
            let window = Window::new(gate.clone(), stop.clone(), clock.clone(), TIME);
            let allocator = teapot_engine::allocator::Allocator::start(&gate, &stop, &clock);
            let dial = Sandboxed {
                net: net.clone(),
                refused: egress.then(|| sock(APP_IP, 80)),
            };
            let connector = RelayParts {
                connector: ConnectorSettings {
                    enforced: true,
                    ..ConnectorSettings::default()
                },
                ..RelayParts::new(Arc::new(gate.clone()), Vec::new())
            }
            .connector(
                &clock,
                &Arc::new(resolver),
                &Arc::new(dial),
                &ConnSettings {
                    upstream_timeout: TIME.connect,
                    ..ConnSettings::new(Duration::from_secs(5), Duration::from_secs(60))
                },
            );
            let challenges = Challenges::bundled(ChallengeConfig::default());
            let client = ReplayClient::new(ReplayParts {
                connector: Arc::new(connector),
                gate: gate.clone(),
                window: window.clone(),
                allocator: allocator.clone(),
                capture: None,
                bus: EventBus::new(BusConfig::default(), Counters::shared()),
                clock: clock.clone(),
                settings: ReplaySettings::new(TIME),
            })
            .with_challenges(challenges.clone());
            let records = MemoryRecords::new();
            let jobs = Jobs::new(JobsParts {
                stop: stop.clone(),
                window,
                allocator,
                clock: clock.clone(),
                gate: gate.clone(),
                scope: gate.scope().clone(),
                instance: "lab".to_owned(),
                limits: JobLimits::default(),
                records: Arc::clone(&records) as Arc<dyn JobRecords>,
                challenge_host_limit: challenges.config().host_limit,
                challenge_solve: true,
            });
            let job = jobs
                .start(&cx, JobSpec::new("crawl", json!({})))
                .await
                .expect("start");
            let mut seen = Vec::new();
            let mut stops = 0;
            for i in 0..10 {
                let host = if i % 2 == 0 { APP } else { OTHER };
                let target = RequestTarget::new("http", host, 80);
                let admission = match job.admit(&cx, format!("item {i}"), &target).await {
                    Ok(a) => a,
                    Err(AdmitError::Skipped(s)) => {
                        seen.push((host.to_owned(), s.reason.to_owned()));
                        continue;
                    }
                    Err(AdmitError::Ended(e)) => panic!("ended: {e}"),
                };
                let blocked: Option<Blocked> = match client.send(&cx, &get(host, &job)).await {
                    Ok(replayed) => {
                        admission.sent();
                        replayed.last().and_then(|hop| hop.blocked.clone())
                    }
                    Err(e) => {
                        // Nothing was written: the admission is dropped
                        // unsettled (no request budget, the turn given back).
                        drop(admission);
                        let blocked = e.blocked();
                        assert!(blocked.is_some(), "only a sandbox refusal fails here: {e}");
                        blocked
                    }
                };
                seen.push((
                    host.to_owned(),
                    blocked
                        .as_ref()
                        .map_or("answered", Blocked::reason)
                        .to_owned(),
                ));
                if let HostVerdict::Stopped(_) = job.record_block(host, blocked.as_ref()) {
                    stops += 1;
                }
            }
            let outcome = job.finish(json!({}));
            peers.stop(&cx).await;
            let bytes = net.handle(sock(APP_IP, 80)).bytes_received();
            (seen, outcome, bytes, stops)
        });
    run.output
}

fn assert_blocked_host_job(
    seen: &[(String, String)],
    outcome: &teapot_engine::jobs::JobOutcome,
    reason: &str,
    sent: u64,
) {
    let app: Vec<&str> = seen
        .iter()
        .filter(|(h, _)| h == APP)
        .map(|(_, r)| r.as_str())
        .collect();
    assert_eq!(
        app,
        [reason, reason, reason, "host-blocked", "host-blocked"],
        "{seen:?}"
    );
    assert!(
        seen.iter()
            .filter(|(h, _)| h == OTHER)
            .all(|(_, r)| r == "answered"),
        "the other host is kept: {seen:?}"
    );
    assert_eq!(seen.iter().filter(|(h, _)| h == OTHER).count(), 5);
    assert_eq!(outcome.state, JobState::Completed);
    assert_eq!(outcome.counters.blocked, 3);
    assert_eq!(outcome.counters.refused, 0, "a skip is not a refusal");
    assert_eq!(
        outcome.counters.sent, sent,
        "the two skipped requests cost nothing"
    );
    let stopped = outcome.result["hosts_stopped"].as_array().expect("listed");
    assert_eq!(stopped.len(), 1, "{}", outcome.result);
    let line = stopped[0].as_str().expect("line");
    assert!(
        line.starts_with(&format!(
            "stopped work on {APP} after 3 blocked responses in a row"
        )),
        "{line}"
    );
    assert_eq!(outcome.result["skipped_host_blocked"], 2);
}

#[test]
fn a_job_meeting_three_challenges_on_one_host_stops_it_keeps_the_others_and_says_so() {
    let (seen, outcome, bytes, stops) = blocked_host_job(12, false);
    assert_blocked_host_job(&seen, &outcome, "challenge", 8);
    assert_eq!(stops, 1);
    assert!(
        outcome.result["hosts_stopped"][0]
            .as_str()
            .is_some_and(|l| l.contains("the last was a cloudflare challenge")),
        "{}",
        outcome.result
    );
    assert!(bytes > 0, "the three challenged requests were sent");
}

#[test]
fn egress_blocked_connects_count_the_same_way_end_to_end() {
    let (seen, outcome, bytes, stops) = blocked_host_job(13, true);
    // The three refused connects wrote nothing: only the five answered sends
    // count.
    assert_blocked_host_job(&seen, &outcome, "egress-blocked", 5);
    assert_eq!(stops, 1);
    assert!(
        outcome.result["hosts_stopped"][0].as_str().is_some_and(
            |l| l.contains("egress-blocked: the sandbox refused a connect the pass allowed")
        ),
        "{}",
        outcome.result
    );
    assert_eq!(bytes, 0, "nothing reached the refused address");
}

// ---- bn-2umc: the exclusive timing lane ------------------------------------------------

/// Virtual nanoseconds now.
fn now_ns(cx: &Cx) -> u64 {
    cx.now().as_nanos()
}

fn ns(d: Duration) -> u64 {
    u64::try_from(d.as_nanos()).unwrap_or(u64::MAX)
}

/// What a peer saw: each request's arrival and end (virtual nanoseconds).
#[derive(Debug, Default)]
struct Visits(Mutex<Vec<(u64, u64)>>);

impl Visits {
    fn all(&self) -> Vec<(u64, u64)> {
        let mut v = self
            .0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        v.sort_unstable();
        v
    }
}

/// Reads a request head, holds it for `hold`, answers `OK`; logs the visit.
fn visited(log: Arc<Visits>, hold: Duration) -> Peer {
    Peer::handler(move |cx: Cx, mut conn: PeerConn| {
        let log = Arc::clone(&log);
        async move {
            let mut head = Vec::new();
            let mut buf = [0_u8; 256];
            while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                match conn.stream.read(&mut buf).await {
                    Ok(0) | Err(_) => return,
                    Ok(n) => head.extend_from_slice(&buf[..n]),
                }
            }
            let at = now_ns(&cx);
            if !hold.is_zero() {
                sleep(cx.now(), hold).await;
            }
            log.0
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push((at, now_ns(&cx)));
            let _ = conn.stream.write_all(OK).await;
        }
    })
}

/// One probe through the lane: admitted, sent, settled; the error when it
/// was not admitted.
async fn probe(
    cx: &Cx,
    net: &VirtualNet,
    lane: &TimingLane,
    label: &str,
) -> Result<(), ProbeError> {
    let admission = lane.admit(cx, label).await?;
    let _ = send(cx, net, admission.ticket(), addr(HTTP)).await;
    admission.sent();
    Ok(())
}

/// The waiting requests of job `id` now.
fn waiting_of(w: &World, id: u64) -> u64 {
    w.jobs
        .status()
        .active
        .iter()
        .find(|j| j.id == id)
        .map_or(0, |j| j.waiting.waiting)
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "one scenario: the other job's senders, the lane, its probes and the own request"
)]
fn an_exclusive_lane_drains_the_host_holds_every_other_request_and_takes_one_probe_at_a_time() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().to_owned();
    let visits = Arc::new(Visits::default());
    let net = VirtualNet::new();
    // Each request is held 300 ms: the lane must wait for those in flight.
    net.peer(
        addr(HTTP),
        visited(Arc::clone(&visits), Duration::from_millis(300)),
    );
    let run = Lab::new("timing lane")
        .workers(2)
        .max_steps(MAX_STEPS * 4)
        .trace_capacity(TRACE)
        .run(21, move |cx| async move {
            let peers = net.start(&cx).expect("peers");
            let w = world(&path, &pass_text(OPEN, None), JobLimits::default(), false);
            let other = w
                .jobs
                .start(&cx, JobSpec::new("crawl", json!({})))
                .await
                .expect("other");
            let timing = w
                .jobs
                .start(&cx, JobSpec::new("scan", json!({})))
                .await
                .expect("timing");
            let mut senders = Vec::new();
            for _ in 0..4 {
                let (r, n) = (other.job_ref(), net.clone());
                senders.push(
                    other
                        .spawn(move |tcx| {
                            sender(tcx, n, r, "app.example".into(), addr(HTTP), 8 * SECOND)
                        })
                        .expect("spawn"),
                );
            }
            sleep(cx.now(), SECOND).await;
            let asked = now_ns(&cx);
            let lane = Arc::new(
                timing
                    .job_ref()
                    .timing_lane(&cx, "timing", &target(), 10 * SECOND)
                    .await
                    .expect("lane"),
            );
            let granted = now_ns(&cx);
            // The holder's own ordinary request waits too.
            let (r, n) = (timing.job_ref(), net.clone());
            let mut own = timing
                .spawn(move |tcx| async move {
                    let a = r.admit(&tcx, "own", &target()).await.expect("own");
                    let at = now_ns(&tcx);
                    let _ = send(&tcx, &n, a.ticket(), addr(HTTP)).await;
                    a.sent();
                    at
                })
                .expect("spawn");
            // Five probes asked for at once go one at a time.
            let mut probes = Vec::new();
            for i in 0..5 {
                let (l, n) = (Arc::clone(&lane), net.clone());
                probes.push(
                    timing
                        .spawn(move |tcx| async move {
                            probe(&tcx, &n, &l, &format!("probe {i}")).await.is_ok()
                        })
                        .expect("spawn"),
                );
            }
            let mut admitted = 0;
            for mut task in probes {
                admitted += u32::from(task.join(&cx).await.unwrap_or(false));
            }
            let held_waiting = waiting_of(&w, other.job_ref().id().0);
            let released = now_ns(&cx);
            drop(lane);
            let own_at = own.join(&cx).await.unwrap_or(0);
            let mut sent = 0;
            for mut s in senders {
                sent += s.join(&cx).await.unwrap_or(0);
            }
            let _ = other.finish(json!({}));
            let _ = timing.finish(json!({}));
            let lanes = w.jobs.lanes().status();
            peers.stop(&cx).await;
            (
                (asked, granted, released, own_at),
                admitted,
                held_waiting,
                sent,
                lanes,
            )
        });
    let ((asked, granted, released, own_at), probed, held_waiting, sent, lanes) = run.output;
    let visits = visits.all();
    assert_eq!(probed, 5);
    assert!(
        granted > asked,
        "the lane waited for the host's requests in flight"
    );
    // Nothing that started before the grant was still open at it (the drain).
    assert!(
        visits.iter().all(|(a, l)| *a >= granted || *l <= granted),
        "{visits:?}"
    );
    // During the hold the peer saw exactly the five probes, one at a time.
    let during: Vec<_> = visits
        .iter()
        .filter(|(a, l)| *l > granted && *a < released)
        .collect();
    assert_eq!(during.len(), 5, "{during:?}");
    for pair in during.windows(2) {
        assert!(pair[1].0 >= pair[0].1, "one probe at a time: {during:?}");
    }
    assert!(held_waiting >= 1, "the other job's requests were held");
    assert!(
        own_at >= released,
        "the holder's own other request waited too"
    );
    assert!(
        visits.iter().any(|(a, _)| *a >= released),
        "the others go on after the release"
    );
    assert!(sent > 0);
    assert_eq!((lanes.in_flight, lanes.waiting), (0, 0));
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "one scenario: 50 senders held by a lane, the stop, and what each saw"
)]
fn teapot_stop_ends_fifty_requests_held_by_a_lane_within_a_second_with_no_bytes() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().to_owned();
    let net = VirtualNet::new();
    net.peer(addr(HTTP), Peer::http(HttpPeer::new().respond(OK)));
    let run = Lab::new("timing lane stop")
        .workers(2)
        .max_steps(MAX_STEPS * 2)
        .trace_capacity(TRACE)
        .run(22, move |cx| async move {
            let peers = net.start(&cx).expect("peers");
            let w = world(&path, &pass_text(OPEN, None), JobLimits::default(), false);
            let timing = w
                .jobs
                .start(&cx, JobSpec::new("scan", json!({})))
                .await
                .expect("timing");
            let other = w
                .jobs
                .start(&cx, JobSpec::new("crawl", json!({})))
                .await
                .expect("other");
            let lane = timing
                .job_ref()
                .timing_lane(&cx, "timing", &target(), MAX_HOLD)
                .await
                .expect("lane");
            let mut tasks = Vec::new();
            for _ in 0..50 {
                let (r, n) = (other.job_ref(), net.clone());
                tasks.push(
                    other
                        .spawn(move |tcx| async move {
                            match r.admit(&tcx, "held", &target()).await {
                                Ok(a) => {
                                    let _ = send(&tcx, &n, a.ticket(), addr(HTTP)).await;
                                    a.sent();
                                    (true, None)
                                }
                                Err(e) => (false, e.ended().map(|e| e.state)),
                            }
                        })
                        .expect("spawn"),
                );
            }
            sleep(cx.now(), 2 * SECOND).await;
            let waiting = waiting_of(&w, other.job_ref().id().0);
            let bytes = net.handle(addr(HTTP)).bytes_received();
            let stop_at = now_ns(&cx);
            w.stop.stop(StopReason::Operator, "teapot stop");
            let mut ends = Vec::new();
            let mut cancelled = 0;
            for mut task in tasks {
                match task.join(&cx).await {
                    Ok(end) => ends.push(end),
                    Err(_) => cancelled += 1,
                }
            }
            let all_ended = now_ns(&cx) - stop_at;
            let lapsed = lane.lapsed();
            let after = probe(&cx, &net, &lane, "after the stop").await;
            sleep(cx.now(), SECOND).await;
            let later = net.handle(addr(HTTP)).bytes_received();
            drop(lane);
            let lanes = w.jobs.lanes().status();
            let a = timing.finish(json!({}));
            let b = other.finish(json!({}));
            peers.stop(&cx).await;
            (
                (waiting, bytes, later),
                (ends, cancelled, all_ended),
                (lapsed, after),
                lanes,
                (a.state, b.state),
            )
        });
    let ((waiting, bytes, later), (ends, cancelled, all_ended), (lapsed, after), lanes, states) =
        run.output;
    assert_eq!(waiting, 50);
    assert_eq!(bytes, 0, "nothing reached the held host");
    assert_eq!(later, 0, "no byte after the stop either");
    assert_eq!(ends.len() + cancelled, 50);
    assert!(
        all_ended <= ns(SECOND),
        "all ended within 1 virtual second: {all_ended} ns"
    );
    for (sent, state) in &ends {
        assert!(!sent, "a held request was never sent");
        assert_eq!(*state, Some(JobState::Stopped));
    }
    assert_eq!(lapsed.map(|l| l.reason), Some(LANE_STOPPED));
    assert!(after.is_err(), "a probe after the stop is refused");
    assert_eq!((lanes.in_flight, lanes.waiting, lanes.hosts), (0, 0, 0));
    assert_eq!(states, (JobState::Stopped, JobState::Stopped));
}

/// How the holder lets go in [`exit_path`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Exit {
    /// Its task is cancelled (aborted) while it holds the lane.
    Cancelled,
    /// Its task panics while it holds the lane.
    Panicked,
    /// `jobs stop` of the holder's job.
    JobStopped,
    /// The hold reaches its end ([`MAX_HOLD`]).
    Expired,
    /// The pass is revoked.
    Revoked,
    /// The pass window ends.
    WindowEnd,
}

/// A pass ending 30 s after the lab's start, and a window that needs 5 s
/// per request, so the window's end falls inside a hold.
const SHORT: &str = "2030-01-01T00:00:30Z";
const QUICK: RequestTime = RequestTime {
    connect: Duration::from_secs(1),
    head: Duration::from_secs(2),
    body_idle: Duration::from_secs(2),
};

/// `jobs::world` with the [`QUICK`] request time.
fn quick_world(dir: &std::path::Path, text: &str) -> (World, std::path::PathBuf) {
    let clock = LabClock::default().shared();
    let path = dir.join("engagement.pass.toml");
    std::fs::write(&path, text).expect("write pass");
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
    let stop = StopController::new(gate.clone(), clock.clone());
    let window = Window::new(gate.clone(), stop.clone(), clock.clone(), QUICK);
    let allocator = teapot_engine::allocator::Allocator::off();
    let records = MemoryRecords::new();
    let jobs = Jobs::new(JobsParts {
        stop: stop.clone(),
        window,
        allocator: allocator.clone(),
        clock,
        gate: gate.clone(),
        scope: gate.scope().clone(),
        instance: "lab".to_owned(),
        limits: JobLimits::default(),
        records: Arc::clone(&records) as Arc<dyn JobRecords>,
        challenge_host_limit: 3,
        challenge_solve: true,
    });
    (
        World {
            gate,
            stop,
            jobs,
            records,
            allocator,
        },
        path,
    )
}

/// What [`exit_path`] saw.
#[derive(Debug)]
struct Exited {
    /// When the holder let go (virtual ns).
    exit_at: u64,
    /// The other job's request: when its turn came, or how it ended.
    other: Result<u64, Option<JobState>>,
    /// The lane's state after the exit, when the holder still has it.
    lapsed: Option<&'static str>,
    /// A probe after the exit, when the holder still has the lane.
    probe_after: Option<Result<(), ProbeError>>,
    /// Requests that reached the peer while the lane was held.
    during: usize,
}

/// The lane taken at 1 s by one job, a request of another job held by it,
/// then the holder lets go as `exit` says (at 2 s, or by the clock).
#[allow(
    clippy::too_many_lines,
    reason = "six exit paths share one scenario, each branch short"
)]
fn exit_path(seed: u64, exit: Exit) -> Exited {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().to_owned();
    let visits = Arc::new(Visits::default());
    let net = VirtualNet::new();
    net.peer(addr(HTTP), visited(Arc::clone(&visits), Duration::ZERO));
    let run = Lab::new("timing lane exit")
        .workers(2)
        .max_steps(MAX_STEPS * 2)
        .trace_capacity(TRACE)
        .run(seed, move |cx| async move {
            let peers = net.start(&cx).expect("peers");
            let until = if exit == Exit::WindowEnd { SHORT } else { OPEN };
            let text = pass_text(until, None);
            let (w, pass) = quick_world(&path, &text);
            let timing = w
                .jobs
                .start(&cx, JobSpec::new("scan", json!({})))
                .await
                .expect("timing");
            let other = w
                .jobs
                .start(&cx, JobSpec::new("crawl", json!({})))
                .await
                .expect("other");
            sleep(cx.now(), SECOND).await;
            // The holder: a task of its job, or (for the clock and the pass)
            // the scenario itself, which keeps the lane to look at it.
            let in_task = matches!(exit, Exit::Cancelled | Exit::Panicked | Exit::JobStopped);
            let (r, panics) = (timing.job_ref(), exit == Exit::Panicked);
            let (held_tx, held_rx) = std::sync::mpsc::channel::<u64>();
            let mut holder = in_task.then(|| {
                timing
                    .spawn(move |tcx| async move {
                        let lane = r
                            .timing_lane(&tcx, "timing", &target(), MAX_HOLD)
                            .await
                            .expect("lane");
                        let _ = held_tx.send(now_ns(&tcx));
                        sleep(tcx.now(), SECOND).await;
                        assert!(!panics, "the holder's task panics holding the lane");
                        sleep(tcx.now(), 100 * SECOND).await;
                        drop(lane);
                    })
                    .expect("spawn")
            });
            let mut kept = if in_task {
                None
            } else {
                // Asked for an hour: held for the bound.
                let lane = timing
                    .job_ref()
                    .timing_lane(&cx, "timing", &target(), Duration::from_secs(3_600))
                    .await
                    .expect("lane");
                Some(lane)
            };
            let granted = if in_task {
                sleep(cx.now(), Duration::from_millis(100)).await;
                held_rx.try_recv().expect("held")
            } else {
                now_ns(&cx)
            };
            let (r, n) = (other.job_ref(), net.clone());
            let mut held = other
                .spawn(move |tcx| async move {
                    match r.admit(&tcx, "held", &target()).await {
                        Ok(a) => {
                            let at = now_ns(&tcx);
                            let _ = send(&tcx, &n, a.ticket(), addr(HTTP)).await;
                            a.sent();
                            Ok(at)
                        }
                        Err(e) => Err(e.ended().map(|e| e.state)),
                    }
                })
                .expect("spawn");
            sleep(cx.now(), SECOND).await;
            let exit_at = match exit {
                Exit::Cancelled => {
                    let at = now_ns(&cx);
                    if let Some(h) = &holder {
                        h.abort();
                    }
                    at
                }
                // The holder panics 1 s after its grant.
                Exit::Panicked => granted + ns(SECOND),
                Exit::JobStopped => {
                    let at = now_ns(&cx);
                    w.jobs.stop_job(timing.job_ref().id(), "jobs stop");
                    at
                }
                Exit::Expired => granted + ns(MAX_HOLD),
                Exit::Revoked => {
                    let at = now_ns(&cx);
                    std::fs::write(&pass, text.replace("revoked = false", "revoked = true"))
                        .expect("revoke");
                    let _ = w.gate.recheck();
                    let _ = w.stop.sync();
                    at
                }
                // 30 s after the lab's start.
                Exit::WindowEnd => ns(30 * SECOND),
            };
            let other_end = held.join(&cx).await.unwrap_or(Err(None));
            if let Some(h) = holder.as_mut() {
                let _ = h.join(&cx).await;
            }
            let (lapsed, probe_after) = match kept.as_ref() {
                Some(lane) => (
                    lane.lapsed().map(|l| l.reason),
                    Some(probe(&cx, &net, lane, "after").await),
                ),
                None => (None, None),
            };
            drop(kept.take());
            let _ = timing.finish(json!({}));
            let _ = other.finish(json!({}));
            peers.stop(&cx).await;
            (exit_at, granted, other_end, lapsed, probe_after)
        });
    let (exit_at, granted, other, lapsed, probe_after) = run.output;
    let during = visits
        .all()
        .iter()
        .filter(|(a, _)| *a >= granted && *a < exit_at)
        .count();
    Exited {
        exit_at,
        other,
        lapsed,
        probe_after,
        during,
    }
}

/// The other job's request went within one virtual second of the exit.
fn assert_released(e: &Exited) {
    assert_eq!(
        e.during, 0,
        "nothing reached the host while it was held: {e:?}"
    );
    let Ok(at) = e.other else {
        panic!("the other job's request went: {e:?}");
    };
    assert!(at >= e.exit_at, "held until the exit: {e:?}");
    assert!(at - e.exit_at <= ns(SECOND), "released at once: {e:?}");
}

#[test]
fn a_cancelled_holder_releases_the_lane() {
    assert_released(&exit_path(31, Exit::Cancelled));
}

#[test]
fn a_holder_whose_task_panics_releases_the_lane() {
    assert_released(&exit_path(32, Exit::Panicked));
}

#[test]
fn jobs_stop_of_the_holder_releases_the_lane() {
    assert_released(&exit_path(33, Exit::JobStopped));
}

/// bn-3h1n: how a lane ends while its probe's connection is still open.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum End {
    /// The holder lets the lane go (drop) before the probe has settled.
    LetGo,
    /// `jobs stop` of the holder's job (the lane lapses on the stop path).
    JobStopped,
    /// The hold reaches its time.
    Expired,
}

/// What the peer saw, in the order it saw it, on one log.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Seen {
    /// The probe's request head.
    Probe,
    /// The end of the probe's connection (this side closed it).
    ProbeClosed,
    /// The other job's request head.
    Other,
}

/// The probe's request; anything else the peer reads is the other job's.
const PROBE: &[u8] = b"GET /probe HTTP/1.1\r\nhost: app.example\r\n\r\n";

/// Logs each request head as it is read; the probe is never answered and
/// its end of stream is logged as it is read.
fn watching(log: Arc<Mutex<Vec<(u64, Seen)>>>) -> Peer {
    Peer::handler(move |cx: Cx, mut conn: PeerConn| {
        let log = Arc::clone(&log);
        async move {
            let push = |seen| {
                log.lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .push((now_ns(&cx), seen));
            };
            let mut head = Vec::new();
            let mut buf = [0_u8; 256];
            while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                match conn.stream.read(&mut buf).await {
                    Ok(0) | Err(_) => return,
                    Ok(n) => head.extend_from_slice(&buf[..n]),
                }
            }
            if head.starts_with(PROBE) {
                push(Seen::Probe);
                while matches!(conn.stream.read(&mut buf).await, Ok(n) if n > 0) {}
                push(Seen::ProbeClosed);
            } else {
                push(Seen::Other);
                let _ = conn.stream.write_all(OK).await;
            }
        }
    })
}

/// bn-3h1n: the lane granted, one probe admitted and its request written,
/// another job's request held by the lane; at 1 s the lane ends as `end`
/// says while the probe's connection is still open; this side keeps it
/// open one more second, closes it, then settles the probe (the order
/// `replay::send` and `check::send_message` keep). The peer's log, the
/// time the lane ended and the time the probe's connection was closed.
fn ended_with_a_probe_open(seed: u64, end: End) -> (Vec<(u64, Seen)>, u64, u64) {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().to_owned();
    let log = Arc::new(Mutex::new(Vec::new()));
    let net = VirtualNet::new();
    net.peer(addr(HTTP), watching(Arc::clone(&log)));
    let run = Lab::new("a timed connection closes before the host opens")
        .workers(2)
        .max_steps(MAX_STEPS * 2)
        .trace_capacity(TRACE)
        .run(seed, move |cx| async move {
            let peers = net.start(&cx).expect("peers");
            let w = world(&path, &pass_text(OPEN, None), JobLimits::default(), false);
            let timing = w
                .jobs
                .start(&cx, JobSpec::new("scan", json!({})))
                .await
                .expect("timing");
            let other = w
                .jobs
                .start(&cx, JobSpec::new("crawl", json!({})))
                .await
                .expect("other");
            let hold = if end == End::Expired {
                SECOND
            } else {
                MAX_HOLD
            };
            let lane = timing
                .job_ref()
                .timing_lane(&cx, "timing", &target(), hold)
                .await
                .expect("lane");
            let admission = lane.admit(&cx, "probe").await.expect("probe");
            let mut stream = net
                .dial(&cx, addr(HTTP), Duration::from_secs(5))
                .await
                .expect("dial");
            stream.write_all(PROBE).await.expect("write");
            let (r, n) = (other.job_ref(), net.clone());
            let mut queued = other
                .spawn(move |tcx| async move {
                    let a = r.admit(&tcx, "other", &target()).await.ok()?;
                    let at = now_ns(&tcx);
                    let _ = send(&tcx, &n, a.ticket(), addr(HTTP)).await;
                    a.sent();
                    Some(at)
                })
                .expect("spawn");
            sleep(cx.now(), SECOND).await;
            let ended_at = now_ns(&cx);
            let mut lane = Some(lane);
            match end {
                End::LetGo => drop(lane.take()),
                End::JobStopped => {
                    w.jobs.stop_job(timing.job_ref().id(), "jobs stop");
                }
                // Its second from the grant is up now.
                End::Expired => {}
            }
            // The probe's connection stays open a whole second after the
            // lane ended: what a stopped exchange not yet polled, or a
            // probe still waiting for its answer, looks like.
            sleep(cx.now(), SECOND).await;
            let closed_at = now_ns(&cx);
            drop(stream);
            admission.sent();
            let other_at = queued.join(&cx).await.ok().flatten();
            drop(lane);
            let _ = timing.finish(json!({}));
            let _ = other.finish(json!({}));
            peers.stop(&cx).await;
            (ended_at, closed_at, other_at)
        });
    let (ended_at, closed_at, other_at) = run.output;
    let other_at = other_at.expect("the other job's request went");
    assert!(
        other_at >= closed_at,
        "{end:?}: the other request's turn came {} ms before the probe's connection was closed",
        (closed_at - other_at) / 1_000_000
    );
    let log = log.lock().unwrap_or_else(PoisonError::into_inner).clone();
    (log, ended_at, closed_at)
}

/// The peer read the probe's end of stream before the other request's
/// first bytes, and the other request still went at once after it.
fn assert_closed_first(end: End, seed: u64) {
    let (log, ended_at, closed_at) = ended_with_a_probe_open(seed, end);
    let order: Vec<Seen> = log.iter().map(|(_, s)| *s).collect();
    assert_eq!(
        order,
        [Seen::Probe, Seen::ProbeClosed, Seen::Other],
        "{end:?}: {log:?}"
    );
    let other_at = log[2].0;
    assert!(
        closed_at > ended_at && other_at >= closed_at,
        "{end:?}: {log:?}"
    );
    assert!(
        other_at - closed_at <= ns(SECOND),
        "{end:?}: the host opened once the probe was closed: {log:?}"
    );
}

#[test]
fn a_lane_let_go_with_its_probe_open_opens_the_host_only_after_the_probe_is_closed() {
    assert_closed_first(End::LetGo, 41);
}

#[test]
fn jobs_stop_with_a_probe_open_opens_the_host_only_after_the_probe_is_closed() {
    assert_closed_first(End::JobStopped, 42);
}

#[test]
fn a_hold_that_runs_out_with_its_probe_open_opens_the_host_only_after_the_probe_is_closed() {
    assert_closed_first(End::Expired, 43);
}

#[test]
fn a_hold_asked_for_an_hour_ends_at_the_bound_and_its_late_probe_sends_nothing() {
    let e = exit_path(34, Exit::Expired);
    assert_released(&e);
    assert_eq!(e.lapsed, Some(LANE_EXPIRED));
    assert!(
        matches!(&e.probe_after, Some(Err(ProbeError::Lapsed(l))) if l.reason == LANE_EXPIRED),
        "{e:?}"
    );
}

#[test]
fn a_revoked_pass_ends_the_lane_and_every_request() {
    let e = exit_path(35, Exit::Revoked);
    assert_eq!(e.during, 0, "{e:?}");
    assert_eq!(e.lapsed, Some(LANE_STOPPED), "{e:?}");
    assert!(matches!(e.probe_after, Some(Err(_))), "{e:?}");
    assert_pass_stopped(&e);
}

/// The other job's held request never went: it ended `pass-stop`, or its
/// task was cancelled with the job's region (`Err(None)`).
fn assert_pass_stopped(e: &Exited) {
    assert!(
        matches!(e.other, Err(None | Some(JobState::PassStop))),
        "{e:?}"
    );
}

#[test]
fn the_end_of_the_window_ends_the_lane_before_its_hold() {
    let e = exit_path(36, Exit::WindowEnd);
    assert_eq!(e.during, 0, "{e:?}");
    assert_eq!(
        e.lapsed,
        Some(LANE_STOPPED),
        "not expired: the window ended first: {e:?}"
    );
    assert!(matches!(e.probe_after, Some(Err(_))), "{e:?}");
    assert_pass_stopped(&e);
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "one scenario: a job asking for the lane in a loop, another asking once, and senders"
)]
fn a_job_asking_for_the_lane_in_a_loop_starves_neither_requests_nor_other_holds() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().to_owned();
    let visits = Arc::new(Visits::default());
    let net = VirtualNet::new();
    net.peer(addr(HTTP), visited(Arc::clone(&visits), Duration::ZERO));
    let hold = SECOND;
    let run = Lab::new("timing lane fairness")
        .workers(2)
        .max_steps(MAX_STEPS * 4)
        .trace_capacity(TRACE)
        .run(23, move |cx| async move {
            let peers = net.start(&cx).expect("peers");
            let w = world(&path, &pass_text(OPEN, None), JobLimits::default(), false);
            let greedy = w
                .jobs
                .start(&cx, JobSpec::new("scan", json!({})))
                .await
                .expect("greedy");
            let once = w
                .jobs
                .start(&cx, JobSpec::new("scan", json!({})))
                .await
                .expect("once");
            let plain = w
                .jobs
                .start(&cx, JobSpec::new("crawl", json!({})))
                .await
                .expect("plain");
            let mut senders = Vec::new();
            for _ in 0..2 {
                let (r, n) = (plain.job_ref(), net.clone());
                senders.push(
                    plain
                        .spawn(move |tcx| {
                            sender(tcx, n, r, "app.example".into(), addr(HTTP), 12 * SECOND)
                        })
                        .expect("spawn"),
                );
            }
            // Holds the lane for its full hold, again and again, for 10 s.
            let (r, n) = (greedy.job_ref(), net.clone());
            let mut looping = greedy
                .spawn(move |tcx| async move {
                    let mut holds = Vec::new();
                    while Duration::from_nanos(now_ns(&tcx)) < 10 * SECOND {
                        let lane = r
                            .timing_lane(&tcx, "greedy", &target(), hold)
                            .await
                            .expect("lane");
                        let at = now_ns(&tcx);
                        let _ = probe(&tcx, &n, &lane, "greedy").await;
                        sleep(tcx.now(), lane.left()).await;
                        holds.push((at, now_ns(&tcx)));
                        drop(lane);
                    }
                    holds
                })
                .expect("spawn");
            sleep(cx.now(), 3 * SECOND).await;
            let asked = now_ns(&cx);
            let lane = once
                .job_ref()
                .timing_lane(&cx, "once", &target(), hold)
                .await
                .expect("lane");
            let got = now_ns(&cx);
            drop(lane);
            let once_hold = (got, now_ns(&cx));
            let holds = looping.join(&cx).await.unwrap_or_default();
            let mut sent = 0;
            for mut s in senders {
                sent += s.join(&cx).await.unwrap_or(0);
            }
            for job in [greedy, once, plain] {
                let _ = job.finish(json!({}));
            }
            peers.stop(&cx).await;
            (asked, once_hold, holds, sent)
        });
    let (asked, once_hold, holds, sent) = run.output;
    assert!(
        holds.len() >= 4,
        "the greedy job got the lane again and again: {holds:?}"
    );
    // The other hold waited for at most the greedy hold ahead of it and the
    // requests that waited through it.
    let waited = once_hold.0 - asked;
    assert!(
        waited <= ns(hold + SECOND),
        "the other job's hold waited {waited} ns"
    );
    // Between any two holds, the plain job's waiting requests went.
    let mut all: Vec<(u64, u64)> = holds;
    all.push(once_hold);
    all.sort_unstable();
    let visits = visits.all();
    for pair in all.windows(2) {
        assert!(
            visits
                .iter()
                .any(|(a, _)| *a >= pair[0].1 && *a <= pair[1].0),
            "no plain request between holds {pair:?}: {visits:?}"
        );
    }
    assert!(sent >= all.len() as u64, "{sent}");
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "the relay is built as relay.rs builds it, then three relayed requests"
)]
fn relayed_requests_are_never_held_and_are_counted_on_the_held_lane() {
    const PROXY: &str = "127.0.0.1:8080";
    const RELAYED: &[u8] = b"GET /relayed HTTP/1.1\r\nhost: 192.0.2.30\r\n\r\n";
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().to_owned();
    let net = VirtualNet::new();
    net.peer(addr(HTTP), Peer::http(HttpPeer::new().respond(OK)));
    let run = Lab::new("timing lane relayed")
        .workers(2)
        .max_steps(MAX_STEPS * 2)
        .trace_capacity(TRACE)
        .run(24, move |cx| async move {
            let peers = net.start(&cx).expect("peers");
            let w = world(&path, &pass_text(OPEN, None), JobLimits::default(), false);
            let listener = net.listen(addr(PROXY));
            let clock = LabClock::default().shared();
            let gate = Arc::new(Gate::unbound(GateSettings::default(), clock.clone()));
            let ctx = ConnContext {
                lanes: Some(w.jobs.lanes().clone()),
                ..ConnContext::new(
                    clock,
                    Arc::new(NoResolver),
                    Arc::new(net.clone()),
                    ConnSettings::new(Duration::from_secs(5), Duration::from_secs(7)),
                )
            }
            .with_relay(RelayParts::new(gate, vec![addr(PROXY)]));
            let shutdown = Arc::new(ShutdownController::new());
            let mut rx = shutdown.subscribe();
            let mut serve = cx
                .spawn(move |scx| async move {
                    listener::serve(
                        &scx,
                        listener,
                        Arc::new(Dispatcher),
                        Arc::new(ctx),
                        ServeConfig {
                            max_connections: 16,
                            shutdown_grace: SECOND,
                            regions: RegionMode::Shared,
                        },
                        Arc::new(ListenerStats::default()),
                        async move { rx.wait().await },
                    )
                    .await
                })
                .expect("spawn serve");
            // One relayed request: its answer and how long it took.
            let relay = |net: VirtualNet, cx: Cx| async move {
                let started = now_ns(&cx);
                let mut c = net.client(addr(PROXY)).expect("client");
                c.write_all(RELAYED).await.expect("write");
                let mut got = Vec::new();
                let mut buf = [0_u8; 256];
                while !got.ends_with(b"ok") {
                    match c.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => got.extend_from_slice(&buf[..n]),
                    }
                }
                (got.starts_with(b"HTTP/1.1 200"), now_ns(&cx) - started)
            };
            let before = relay(net.clone(), cx.clone()).await;
            let job = w
                .jobs
                .start(&cx, JobSpec::new("scan", json!({})))
                .await
                .expect("job");
            let lane = job
                .job_ref()
                .timing_lane(
                    &cx,
                    "timing",
                    &RequestTarget::new("http", "192.0.2.30", 80),
                    MAX_HOLD,
                )
                .await
                .expect("lane");
            let seen_at_grant = lane.relayed_seen();
            let during = [
                relay(net.clone(), cx.clone()).await,
                relay(net.clone(), cx.clone()).await,
            ];
            let seen = lane.relayed_seen();
            // A job's own request to the host is held meanwhile; relayed ones
            // are not.
            let job_waits = {
                let (r, held) = (job.job_ref(), RequestTarget::new("http", "192.0.2.30", 80));
                let wait = r.admit(&cx, "own", &held);
                asupersync::time::timeout(cx.now(), SECOND, wait)
                    .await
                    .is_err()
            };
            drop(lane);
            let after = relay(net.clone(), cx.clone()).await;
            let _ = job.finish(json!({}));
            shutdown.shutdown();
            let _ = serve.join(&cx).await;
            peers.stop(&cx).await;
            (before, seen_at_grant, during, seen, job_waits, after)
        });
    let (before, seen_at_grant, during, seen, job_waits, after) = run.output;
    assert!(before.0 && after.0, "{before:?} {after:?}");
    assert_eq!(seen_at_grant, 0, "a request before the hold is not counted");
    for (ok, took) in during {
        assert!(ok, "a relayed request during the hold is answered");
        assert!(took < ns(SECOND), "and not held: {took} ns");
    }
    assert_eq!(seen, 2, "the counter rose with each relayed request");
    assert!(job_waits, "a job's request to the held host waits");
}
