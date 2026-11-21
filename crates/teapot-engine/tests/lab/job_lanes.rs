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

#![allow(
    clippy::many_single_char_names,
    reason = "senders are spawned in tight loops: r, n, a, t read best short"
)]

use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use asupersync::Cx;
use asupersync::io::{AsyncReadExt, AsyncWriteExt};
use asupersync::time::sleep;
use serde_json::json;
use teapot_api::registry::Failure;
use teapot_core::flow::{Destination, Scheme};
use teapot_core::scope::{Scope, ScopeEntry};
use teapot_engine::capture::bus::{BusConfig, EventBus};
use teapot_engine::challenge::{Blocked, Challenges, HostVerdict};
use teapot_engine::dispatch::ConnSettings;
use teapot_engine::gate::window::{RequestTime, Window};
use teapot_engine::gate::{GateSettings, RelayPolicy, load};
use teapot_engine::jobs::lanes::MAX_HOSTS;
use teapot_engine::jobs::{
    AdmitError, JobRecords, JobRef, JobSpec, JobState, Jobs, JobsParts, MemoryRecords,
    RequestTarget,
};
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
    HTTP, MAX_STEPS, OK, OPEN, REQUEST, SILENT, addr, pass_text, send, target, world,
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
