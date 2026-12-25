use std::sync::mpsc as thread;

use asupersync::lab::{LabConfig, LabRuntime};
use asupersync::runtime::TaskHandle;
use asupersync::types::Budget;
use teapot_core::flow::{
    Annotations, ConnectionFacts, FlowState, Headers, Provenance, Request, Timing, WireBytes,
};
use teapot_lua::check::{CheckHost, Stopped};
use teapot_lua::handoff::OpId;
use teapot_lua::loader::{Choice, Planned, ScriptFile, check_setup, commit, prepare};
use teapot_lua::ops::{CompletionFn, OpRequest, OpRunner};
use teapot_lua::script::{Generation, ScriptId};
use teapot_store::config::checks::DEFAULT_PASSIVE_TIME_MS;

use super::*;
use crate::lua::health::CheckHealth;

const GUARD: Duration = Duration::from_secs(30);
const BUDGET: Duration = Duration::from_millis(DEFAULT_PASSIVE_TIME_MS);
const FAST: &str = "lab.fast";
const SLOW: &str = "lab.slow";
const SCRIPT: &str = r#"
local t = require("teapot")
t.check.passive{
    id = "lab.fast", title = "Fast", severity = "info",
    run = function(flow) return { detail = { id = flow.id } } end,
}
t.check.passive{
    id = "lab.slow", title = "Slow", severity = "info",
    run = function(flow) wait_in_native_call() return nil end,
}
"#;

struct NoOps;

impl OpRunner for NoOps {
    fn start(&self, _: JobId, _: OpId, _: OpRequest, _: CompletionFn) {
        panic!("the fixture must not use any engine operations");
    }

    fn cancel(&self, _: JobId) {}
}

fn host(on_native_call: impl Fn() + Send + 'static) -> Arc<CheckHost> {
    host_with_checks(on_native_call).0
}

fn host_with_checks(on_native_call: impl Fn() + Send + 'static) -> (Arc<CheckHost>, Vec<CheckReg>) {
    let (registrations, loaded) = thread::channel();
    let host = CheckHost::start(
        teapot_lua::Limits::default(),
        Arc::new(NoOps),
        Box::new(move |lua| {
            check_setup(teapot_lua::loader::bundled::LIBRARY)(lua)?;
            let wait = lua.create_function(move |_, ()| {
                on_native_call();
                Ok(())
            })?;
            lua.globals().set("wait_in_native_call", wait)?;
            let file = ScriptFile::new(
                ScriptId::new("timing", Source::User, None),
                SCRIPT.as_bytes().to_vec(),
            );
            let prepared = prepare(lua, Generation(1), &[file], &|| {});
            let checks = prepared
                .into_iter()
                .next()
                .expect("one script")
                .expect("prepare")
                .checks;
            commit(
                lua,
                Generation(1),
                &[Planned {
                    name: "timing".to_owned(),
                    choice: Choice::New,
                }],
            )
            .expect("register checks");
            registrations.send(checks).expect("registrations");
            Ok(())
        }),
    )
    .expect("start check thread");
    (
        Arc::new(host),
        loaded.recv_timeout(GUARD).expect("script is loaded"),
    )
}

fn call_for(check: &str) -> PassiveCall {
    PassiveCall {
        script: "timing".to_owned(),
        check: check.to_owned(),
        flow: Arc::new(FlowSnapshot {
            flow: Flow {
                id: FlowId(7),
                origin: Origin::Proxy,
                state: FlowState::Complete,
                parent: None,
                provenance: Provenance::Relayed,
                destination: None,
                connection: ConnectionFacts::default(),
                http_version: None,
                h2_stream: None,
                request: Request {
                    line: None,
                    headers: Headers::default(),
                    body: None,
                    trailers: None,
                    raw_head: WireBytes::default(),
                    anomalies: vec![],
                    timing: Timing::starting(time::macros::datetime!(2030-01-01 00:00 UTC)),
                },
                request_sent: None,
                response: None,
                response_sent: None,
                tunnel: None,
                websocket: None,
                error: None,
                annotations: Annotations::default(),
            },
            request_body: BodyState::None,
            response_body: BodyState::None,
            in_scope: true,
        }),
        instructions: 1_000_000,
        read_only_commands: Arc::from([]),
        open: None,
    }
}

fn launch(
    lab: &mut LabRuntime,
    host: &Arc<CheckHost>,
    check: &str,
    on_cancel: impl FnOnce(JobError) + Send + 'static,
) -> TaskHandle<Called> {
    let host = Arc::clone(host);
    let passive = call_for(check);
    let root = lab.state.create_root_region(Budget::INFINITE);
    let (id, task) = lab
        .state
        .create_task(root, Budget::INFINITE, async move {
            let cx = Cx::current().expect("lab context");
            call_job(
                &cx,
                BUDGET,
                passive,
                |job, start| host.submit_with_start(job, Some(start)),
                |id, error| {
                    host.canceller().cancel_with(id, error.clone());
                    on_cancel(error);
                },
            )
            .await
        })
        .expect("spawn passive call");
    lab.scheduler.lock().schedule(id, Budget::INFINITE.priority);
    lab.run_until_idle();
    task
}

/// A FIFO marker confirms the check thread has processed every earlier job.
fn fence(host: &CheckHost) {
    let (tx, rx) = thread::channel();
    assert!(
        host.run(Box::new(move |_, _| tx.send(()).expect("fence")))
            .is_ok()
    );
    rx.recv_timeout(GUARD)
        .expect("fence reached the Lua thread");
}

fn hold_queue(host: &CheckHost) -> thread::Sender<()> {
    let (entered, holding) = thread::channel();
    let (release, blocked) = thread::channel();
    assert!(
        host.run(Box::new(move |_, _| {
            entered.send(()).expect("entered");
            blocked.recv_timeout(GUARD).expect("released");
        }))
        .is_ok()
    );
    holding.recv_timeout(GUARD).expect("queue gate entered");
    release
}

#[test]
fn delayed_lua_start_still_gets_a_full_execution_budget() {
    let mut lab = LabRuntime::new(LabConfig::new(1));
    let host = host(|| panic!("only the fast check should start"));
    let release = hold_queue(&host);
    let mut task = launch(&mut lab, &host, FAST, |_| {
        panic!("fast check was cancelled")
    });

    // The job is still queued after two default execution budgets have passed.
    lab.advance_time_to(Time::ZERO + 2 * BUDGET);
    lab.step_for_test();
    lab.run_until_idle();
    assert!(task.try_join().expect("task").is_none());
    release.send(()).expect("release");
    fence(&host);
    // The check already completed. A late poll of the result must not
    // turn a timely finish into a timeout either.
    lab.advance_time_to(Time::ZERO + 4 * BUDGET);
    lab.run_until_idle();
    assert!(
        matches!(task.try_join().expect("task"), Some(Called::Done(Ok(value))) if value["detail"]["id"] == 7)
    );
    assert_eq!(host.stop(), Stopped::Joined);
}

#[test]
fn a_call_that_never_started_is_skipped_without_harming_health() {
    let mut lab = LabRuntime::new(LabConfig::new(2));
    let (entered, running) = thread::channel();
    let host = host(move || entered.send(()).expect("unexpected Lua entry"));
    let release = hold_queue(&host);
    let mut task = launch(&mut lab, &host, SLOW, |error| {
        assert_eq!(error, JobError::Cancelled);
    });

    // A real failure one short of quarantine is unchanged by the queue skip.
    let shared = Shared::default();
    let health = CheckHealth::new(2);
    note_failure(&shared, &health, SLOW, "error".to_owned());
    lab.advance_time_to(Time::ZERO + QUEUE_WAIT);
    lab.step_for_test();
    lab.run_until_idle();
    assert!(matches!(
        task.try_join().expect("task"),
        Some(Called::QueueSkipped)
    ));
    note_queue_skip(&shared, &health, SLOW);
    let counters = shared.status().checks[SLOW].clone();
    assert_eq!(
        (counters.calls, counters.timeouts, counters.queue_skips),
        (1, 0, 1)
    );
    let row = health.row(SLOW).expect("visible health");
    assert_eq!(
        (
            row.calls,
            row.failures,
            row.consecutive_failures,
            row.queue_skips
        ),
        (1, 1, 1, 1)
    );
    assert_eq!(row.last_failure.as_deref(), Some("error"));
    assert!(health.allow_id(SLOW));

    release.send(()).expect("release");
    fence(&host);
    assert_eq!(running.try_recv(), Err(thread::TryRecvError::Empty));
    assert_eq!(host.stop(), Stopped::Joined);
}

#[test]
fn the_lua_thread_rejects_an_expired_queue_entry_before_the_engine_timer_polls() {
    let mut lab = LabRuntime::new(LabConfig::new(4));
    let (entered, running) = thread::channel();
    let host = host(move || entered.send(()).expect("unexpected Lua entry"));
    let release = hold_queue(&host);
    let mut task = launch(&mut lab, &host, SLOW, |_| {
        panic!("Lua already refused the call")
    });
    lab.advance_time_to(Time::ZERO + QUEUE_WAIT);
    release.send(()).expect("release");
    fence(&host);
    assert_eq!(running.try_recv(), Err(thread::TryRecvError::Empty));

    lab.step_for_test();
    lab.run_until_idle();
    assert!(matches!(
        task.try_join().expect("task"),
        Some(Called::QueueSkipped)
    ));
    assert_eq!(host.stop(), Stopped::Joined);
}

#[test]
fn a_passive_call_that_runs_past_its_budget_still_times_out() {
    let mut lab = LabRuntime::new(LabConfig::new(3));
    let (entered, running) = thread::channel();
    let (release, blocked) = thread::channel();
    let blocked = Mutex::new(blocked);
    let host = host(move || {
        entered.send(()).expect("entered native call");
        blocked
            .lock()
            .expect("lock")
            .recv_timeout(GUARD)
            .expect("released");
    });
    let mut task = launch(&mut lab, &host, SLOW, move |error| {
        assert!(matches!(error, JobError::Script(ref error) if error.kind == ErrorKind::Timeout));
        release.send(()).expect("release native call");
    });
    running
        .recv_timeout(GUARD)
        .expect("Lua started its native call");
    lab.run_until_idle();
    assert!(task.try_join().expect("task").is_none());

    lab.advance_time_to(Time::ZERO + BUDGET + Duration::from_nanos(1));
    lab.step_for_test();
    lab.run_until_idle();
    fence(&host);
    lab.run_until_idle();
    assert!(matches!(
        task.try_join().expect("task"),
        Some(Called::TimedOut)
    ));
    assert_eq!(host.stop(), Stopped::Joined);
}

#[test]
fn a_passive_completion_is_classified_by_its_timestamp_before_the_timer_polls() {
    for (elapsed, timed_out) in [(BUDGET, false), (BUDGET + Duration::from_nanos(1), true)] {
        let mut lab = LabRuntime::new(LabConfig::new(7));
        let (entered, running) = thread::channel();
        let (release, blocked) = thread::channel();
        let host = host(move || {
            entered.send(()).expect("entered native call");
            blocked.recv_timeout(GUARD).expect("released");
        });
        let mut task = launch(&mut lab, &host, SLOW, |_| {
            panic!("Lua already published the result")
        });
        running
            .recv_timeout(GUARD)
            .expect("Lua started its native call");
        lab.run_until_idle();
        assert!(task.try_join().expect("task").is_none());

        // Publish the result at this timestamp before the engine polls the timer.
        lab.advance_time_to(Time::ZERO + elapsed);
        release.send(()).expect("release native call");
        fence(&host);
        lab.run_until_idle();
        let result = task.try_join().expect("task").expect("passive result");
        if timed_out {
            assert!(matches!(result, Called::TimedOut), "at {elapsed:?}");
        } else {
            assert!(matches!(result, Called::Done(Ok(_))), "at {elapsed:?}");
        }
        assert_eq!(host.stop(), Stopped::Joined);
    }
}

struct ReplayLab {
    task: TaskHandle<(ReplayReport, BTreeMap<String, CheckCounters>)>,
    held: thread::Receiver<thread::Sender<()>>,
    cancelled: thread::Receiver<JobError>,
}

// Feed real Lua results through the production per-flow runner and replay
// accounting. Only the finding writer is replaced with an in-memory count.
fn launch_replay_checks(
    lab: &mut LabRuntime,
    host: &Arc<CheckHost>,
    flows: Vec<Vec<CheckReg>>,
) -> ReplayLab {
    let host = Arc::clone(host);
    let (queue_tx, held) = thread::channel();
    let (interrupt_tx, cancelled) = thread::channel();
    let root = lab.state.create_root_region(Budget::INFINITE);
    let (id, task) = lab
        .state
        .create_task(root, Budget::INFINITE, async move {
            let cx = Cx::current().expect("lab context");
            let shared = Shared::default();
            let mut report = ReplayReport::default();
            for (index, checks) in flows.into_iter().enumerate() {
                let flow = FlowId(7 + u64::try_from(index).expect("small fixture"));
                let checks = checks
                    .into_iter()
                    .map(|check| ("timing".to_owned(), check))
                    .collect::<Vec<_>>();
                let ran = run_registered_checks(
                    &shared,
                    flow,
                    &checks,
                    Kind::Verdict,
                    |script, check| {
                        let (cx, host) = (&cx, host.as_ref());
                        let (queue_tx, interrupt_tx) = (&queue_tx, &interrupt_tx);
                        async move {
                            let mut passive = call_for(check);
                            assert_eq!(passive.script, script);
                            Arc::get_mut(&mut passive.flow)
                                .expect("unique snapshot")
                                .flow
                                .id = flow;
                            let called = call_job(
                                cx,
                                BUDGET,
                                passive,
                                |job, start| {
                                    if check == SLOW {
                                        queue_tx
                                            .send(hold_queue(host))
                                            .expect("held behind the queue gate");
                                    }
                                    host.submit_with_start(job, Some(start))?;
                                    if check == FAST {
                                        fence(host);
                                    }
                                    Ok(())
                                },
                                |id, error| {
                                    host.canceller().cancel_with(id, error.clone());
                                    interrupt_tx.send(error).expect("cancellation record");
                                },
                            )
                            .await;
                            Answer {
                                called,
                                asked: false,
                            }
                        }
                    },
                    |check, reports| async move {
                        assert_eq!(check.id, FAST);
                        assert_eq!(reports.len(), 1);
                        assert_eq!(reports[0].detail.as_ref().expect("detail")["id"], flow.0);
                        Ok((1, 0))
                    },
                )
                .await
                .expect("flow outcome");
                report.record_flow(ran.coverage);
            }
            report.history.exhausted = true;
            let counters = shared.status().checks.clone();
            (report, counters)
        })
        .expect("spawn replay flow work");
    lab.scheduler.lock().schedule(id, Budget::INFINITE.priority);
    lab.run_until_idle();
    ReplayLab {
        task,
        held,
        cancelled,
    }
}

#[test]
fn replay_all_skipped_by_the_timer_does_not_claim_a_checked_flow() {
    let mut lab = LabRuntime::new(LabConfig::new(5));
    let (entered, running) = thread::channel();
    let (host, mut checks) =
        host_with_checks(move || entered.send(()).expect("unexpected Lua entry"));
    checks.retain(|check| check.id == SLOW);
    let mut replay = launch_replay_checks(&mut lab, &host, vec![checks]);
    let release = replay.held.recv_timeout(GUARD).expect("queued check");
    lab.advance_time_to(Time::ZERO + QUEUE_WAIT);
    lab.step_for_test();
    lab.run_until_idle();
    assert_eq!(
        replay.cancelled.recv_timeout(GUARD),
        Ok(JobError::Cancelled)
    );
    let (report, counters) = replay
        .task
        .try_join()
        .expect("task")
        .expect("replay result");

    // Process the cancelled queue entry after the replay result was returned.
    release.send(()).expect("release");
    fence(&host);
    assert_eq!(running.try_recv(), Err(thread::TryRecvError::Empty));
    assert_eq!(
        (
            report.checked,
            report.partial_flows,
            report.queue_skips,
            report.attempted()
        ),
        (0, 1, 1, 1)
    );
    assert_eq!(
        (
            counters[SLOW].calls,
            counters[SLOW].timeouts,
            counters[SLOW].queue_skips
        ),
        (0, 0, 1)
    );
    let scan = ScanPassive::from(report);
    assert_eq!(
        (scan.checked, scan.partial_flows, scan.queue_skips),
        (0, 1, 1)
    );
    assert!(scan.history.expect("history").complete());
    assert_eq!(host.stop(), Stopped::Joined);
}

#[test]
fn replay_mixed_flow_keeps_its_result_and_counts_the_lua_queue_skip_once() {
    let mut lab = LabRuntime::new(LabConfig::new(6));
    let (entered, running) = thread::channel();
    let (host, checks) = host_with_checks(move || entered.send(()).expect("unexpected Lua entry"));
    let next = checks
        .iter()
        .filter(|check| check.id == FAST)
        .cloned()
        .collect();
    let mut replay = launch_replay_checks(&mut lab, &host, vec![checks, next]);
    let release = replay
        .held
        .recv_timeout(GUARD)
        .expect("queued second check");
    lab.advance_time_to(Time::ZERO + QUEUE_WAIT);
    release
        .send(())
        .expect("release before the engine timer polls");
    fence(&host);
    lab.step_for_test();
    lab.run_until_idle();
    let (report, counters) = replay
        .task
        .try_join()
        .expect("task")
        .expect("replay result");

    assert_eq!(running.try_recv(), Err(thread::TryRecvError::Empty));
    assert_eq!(
        replay.cancelled.try_recv(),
        Err(thread::TryRecvError::Disconnected)
    );
    assert_eq!(
        (
            report.checked,
            report.partial_flows,
            report.queue_skips,
            report.attempted()
        ),
        (1, 1, 1, 2)
    );
    assert_eq!((counters[FAST].calls, counters[FAST].reports), (2, 2));
    assert_eq!(
        (
            counters[SLOW].calls,
            counters[SLOW].timeouts,
            counters[SLOW].queue_skips
        ),
        (0, 0, 1)
    );
    let scan = ScanPassive::from(report);
    assert_eq!(
        (scan.checked, scan.partial_flows, scan.queue_skips),
        (1, 1, 1)
    );
    assert!(scan.history.expect("history").complete());
    assert_eq!(host.stop(), Stopped::Joined);
}
