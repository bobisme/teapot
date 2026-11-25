//! Lab tests of bn-1qnr (M3, notes/m3-layout.md).
//!
//! The check state on asupersync: 50 jobs waiting 5 virtual seconds finish
//! together, cancel ends the op, stop with jobs in flight.
//!
//! The check thread is a real OS thread and the runner runs on the lab
//! runtime. The scenario waits for the check thread with blocking std
//! receives (30 s hang guards only): while it blocks, the lab does not step,
//! so virtual time moves only when the scenario sleeps.

use std::sync::mpsc;
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

use asupersync::Cx;
use asupersync::time::sleep;
use teapot_engine::lua::runner::Runner;
use teapot_lab::driver::Lab;
use teapot_lua::ErrorKind;
use teapot_lua::Limits;
use teapot_lua::check::{CheckHost, Stopped, install_test_sleep};
use teapot_lua::handoff::OpId;
use teapot_lua::ops::{
    Caller, CompletionFn, Job, JobError, JobId, JobKind, JobResult, OpRequest, OpRunner,
};

/// Hang guard only (rule 11).
const HANG: Duration = Duration::from_secs(30);
const SECOND: u64 = 1_000_000_000;

/// How an operation ended, as the runner reported it to the host.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Ended {
    op: OpId,
    /// `None` for success, else the error's reason.
    reason: Option<String>,
    /// Virtual time of the completion, nanoseconds.
    at: u64,
}

/// The engine's runner, with every start counted and every completion
/// recorded on its way back to the check thread.
struct Recording {
    inner: Arc<Runner>,
    started: Mutex<usize>,
    ended: Arc<Mutex<Vec<Ended>>>,
    changed: Condvar,
}

impl Recording {
    fn new(inner: Arc<Runner>) -> Arc<Self> {
        Arc::new(Self {
            inner,
            started: Mutex::new(0),
            ended: Arc::default(),
            changed: Condvar::new(),
        })
    }

    fn wait_started(&self, n: usize) {
        let (guard, timeout) = self
            .changed
            .wait_timeout_while(self.started.lock().expect("lock"), HANG, |s| *s < n)
            .expect("lock");
        let started = *guard;
        drop(guard);
        assert!(!timeout.timed_out(), "only {started} ops started");
    }

    fn ended(&self) -> Vec<Ended> {
        self.ended.lock().expect("lock").clone()
    }
}

impl OpRunner for Recording {
    fn start(&self, job: JobId, op: OpId, request: OpRequest, done: CompletionFn) {
        let ended = Arc::clone(&self.ended);
        self.inner.start(
            job,
            op,
            request,
            Box::new(move |result| {
                let at = Cx::current().map_or(u64::MAX, |cx| cx.now().as_nanos());
                let reason = result.as_ref().err().map(|e| e.reason.clone());
                ended.lock().expect("lock").push(Ended { op, reason, at });
                done(result);
            }),
        );
        // Counted once queued to the runner (bn-3adi): a scenario blocked
        // in `wait_started` holds the virtual clock, so counting first let
        // the clock jump ahead of a start the check thread had not queued.
        *self.started.lock().expect("lock") += 1;
        self.changed.notify_all();
    }

    fn cancel(&self, job: JobId) {
        self.inner.cancel(job);
    }
}

fn job(id: u64, chunk: &str, results: &mpsc::Sender<(JobId, JobResult)>) -> Job {
    let results = results.clone();
    let id = JobId(id);
    Job {
        id,
        kind: JobKind::Eval {
            chunk: chunk.to_owned(),
        },
        caller: Caller {
            script: None,
            depth: 0,
        },
        done: Box::new(move |r| {
            let _ = results.send((id, r));
        }),
    }
}

/// The runner's task in the scenario, the host on its thread.
fn start(
    cx: &Cx,
) -> (
    Arc<Runner>,
    Arc<Recording>,
    CheckHost,
    asupersync::runtime::TaskHandle<()>,
) {
    let runner = Runner::new();
    let task = runner.take_task().expect("task");
    let serve = cx
        .spawn(move |scx| async move { task.serve(&scx, None).await })
        .expect("spawn the runner");
    let recording = Recording::new(Arc::clone(&runner));
    let host = CheckHost::start(
        Limits::default(),
        Arc::clone(&recording) as Arc<dyn OpRunner>,
        install_test_sleep(),
    )
    .expect("check thread");
    (runner, recording, host, serve)
}

#[test]
fn fifty_jobs_waiting_five_virtual_seconds_finish_together() {
    let run = Lab::new("lua_runner_fifty").run(1, |cx| async move {
        let (runner, recording, host, mut serve) = start(&cx);
        let (tx, rx) = mpsc::channel();
        for i in 0..50 {
            host.submit(job(i, "return sleep(5)", &tx)).expect("queued");
        }
        recording.wait_started(50);
        sleep(cx.now(), Duration::from_secs(6)).await;
        let mut results = Vec::new();
        for _ in 0..50 {
            results.push(rx.recv_timeout(HANG).expect("result"));
        }
        let finished_at = cx.now().as_nanos();
        assert_eq!(host.stop(), Stopped::Joined);
        runner.shutdown();
        serve.join(&cx).await.expect("runner ended");
        (results, recording.ended(), finished_at)
    });
    let (results, ended, finished_at) = run.output;
    assert!(
        results
            .iter()
            .all(|(_, r)| r == &Ok(serde_json::json!("slept"))),
        "{results:?}"
    );
    // Every op ended at the same virtual instant, 5 s after the start: they
    // waited together. In sequence the last would end at 250 s.
    assert_eq!(ended.len(), 50);
    assert!(
        ended
            .iter()
            .all(|e| e.reason.is_none() && e.at == 5 * SECOND),
        "{ended:?}"
    );
    assert_eq!(finished_at, 6 * SECOND);
}

#[test]
fn cancelling_a_job_ends_its_op_and_the_late_completion_is_ignored() {
    let run = Lab::new("lua_runner_cancel").run(2, |cx| async move {
        let (runner, recording, host, mut serve) = start(&cx);
        let (tx, rx) = mpsc::channel();
        host.submit(job(1, "return sleep(5)", &tx)).expect("queued");
        host.submit(job(2, "return sleep(5)", &tx)).expect("queued");
        recording.wait_started(2);
        sleep(cx.now(), Duration::from_secs(1)).await;
        host.cancel(JobId(1));
        let first = rx.recv_timeout(HANG).expect("job 1");
        // The runner cancels job 1's region now: its sleep ends early and
        // the op reports it, a completion the host no longer waits for.
        sleep(cx.now(), Duration::from_secs(1)).await;
        sleep(cx.now(), Duration::from_secs(4)).await;
        let second = rx.recv_timeout(HANG).expect("job 2");
        let stats = host.stats().expect("stats");
        assert_eq!(host.stop(), Stopped::Joined);
        runner.shutdown();
        serve.join(&cx).await.expect("runner ended");
        (first, second, stats, recording.ended())
    });
    let (first, second, stats, ended) = run.output;
    assert_eq!(first, (JobId(1), Err(JobError::Cancelled)));
    assert_eq!(second, (JobId(2), Ok(serde_json::json!("slept"))));
    assert_eq!(stats.late_ignored, 1, "{stats:?}");
    assert_eq!((stats.cancelled, stats.finished), (1, 1));
    let cancelled: Vec<_> = ended.iter().filter(|e| e.reason.is_some()).collect();
    assert_eq!(cancelled.len(), 1, "{ended:?}");
    assert_eq!(cancelled[0].reason.as_deref(), Some("cancelled"));
    assert!(
        cancelled[0].at < 5 * SECOND,
        "the op waited out its sleep: {ended:?}"
    );
}

#[test]
fn stop_ends_the_thread_with_jobs_in_flight() {
    let run = Lab::new("lua_runner_stop").run(3, |cx| async move {
        let (runner, recording, host, mut serve) = start(&cx);
        let (tx, rx) = mpsc::channel();
        for i in 0..10 {
            host.submit(job(i, "return sleep(5)", &tx)).expect("queued");
        }
        recording.wait_started(10);
        sleep(cx.now(), Duration::from_secs(1)).await;
        // `Joined`: the thread ended within its 1 s bound (`STOP_WITHIN`).
        let stopped = host.stop();
        let results: Vec<_> = (0..10)
            .map(|_| rx.recv_timeout(HANG).expect("answered"))
            .collect();
        // The thread cancelled every job's region on its way out.
        sleep(cx.now(), Duration::from_secs(1)).await;
        let refused = host.submit(job(99, "return 1", &tx));
        runner.shutdown();
        serve.join(&cx).await.expect("runner ended");
        (stopped, results, refused, recording.ended())
    });
    let (stopped, results, refused, ended) = run.output;
    assert_eq!(stopped, Stopped::Joined);
    for (_, r) in &results {
        match r {
            Err(JobError::Script(e)) => assert_eq!(e.kind, ErrorKind::Stopped),
            other => panic!("{other:?}"),
        }
    }
    assert!(matches!(refused, Err(JobError::Unavailable(_))));
    assert_eq!(ended.len(), 10, "{ended:?}");
    assert!(
        ended
            .iter()
            .all(|e| e.reason.as_deref() == Some("cancelled") && e.at < 5 * SECOND),
        "{ended:?}"
    );
}

// bn-pba0: every job is work on the stop path.

mod stop_path {
    use std::os::unix::fs::PermissionsExt;
    use std::path::{Path, PathBuf};

    use teapot_engine::gate::load::{self, PassLocation, PassSource};
    use teapot_engine::gate::{Gate, GateSettings, RelayPolicy};
    use teapot_engine::lua::runner::{stop_job, submit};
    use teapot_engine::stop::{Resumed, StopController, StopReason, WorkKind};
    use teapot_lab::clock::LabClock;
    use teapot_lua::ScriptError;
    use teapot_lua::ops::OpError;

    use super::*;

    fn pass_text(revoked: bool) -> String {
        format!(
            r#"format = 1
id = "lua-stop"
name = "lua stop lab"

[approval]
owner = "Owner"
reference = "lab"
operator = "tester"
valid_from = "2029-12-31T00:00:00Z"
valid_until = "2030-01-01T01:00:00Z"
revoked = {revoked}

[[destination]]
label = "open"
address = "192.0.2.20"
protocol = "tcp"
ports = [80]
"#
        )
    }

    fn write_pass(path: &Path, text: &str) {
        std::fs::write(path, text).expect("write pass");
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).expect("chmod");
    }

    /// A gate over a valid pass file in `dir`, on the lab clock.
    fn bound_gate(dir: &Path) -> (Gate, PathBuf) {
        let path = dir.join("engagement.pass.toml");
        write_pass(&path, &pass_text(false));
        let gate = load::open(
            Some(&PassLocation {
                path: path.clone(),
                source: PassSource::Flag,
            }),
            GateSettings {
                relay: RelayPolicy::Block,
                required: false,
            },
            LabClock::default().shared(),
        );
        (gate, path)
    }

    fn stopped(result: &JobResult) -> &ScriptError {
        match result {
            Err(JobError::Script(e)) if e.kind == ErrorKind::Stopped => e,
            other => panic!("not stopped: {other:?}"),
        }
    }

    /// Acceptance (bn-pba0): a job sleeping 60 virtual seconds ends at once
    /// on `teapot stop` (the stop the command and the TUI stop key both
    /// call); the stop's report counts it; its result is kind `Stopped`
    /// with the reason. A job looping over waits ends the same way.
    #[test]
    fn teapot_stop_ends_a_sleeping_job_at_once_and_reports_it() {
        let run = Lab::new("lua_stop_operator").run(4, |cx| async move {
            let (runner, recording, host, mut serve) = start(&cx);
            let stop = StopController::new(
                Gate::unbound(GateSettings::default(), LabClock::default().shared()),
                LabClock::default().shared(),
            );
            let (tx, rx) = mpsc::channel();
            submit(&stop, &host, job(1, "sleep(60) return 'woke'", &tx)).expect("queued");
            submit(&stop, &host, job(2, "while true do sleep(1) end", &tx)).expect("queued");
            recording.wait_started(2);
            let in_flight: Vec<_> = stop.in_flight().into_iter().map(|(_, w)| w).collect();
            let before = cx.now().as_nanos();
            let record = stop.stop(StopReason::Operator, "teapot stop");
            // The scenario holds the virtual clock: the results come with no
            // virtual time passing.
            let mut results: Vec<_> = (0..2)
                .map(|_| rx.recv_timeout(HANG).expect("answered"))
                .collect();
            results.sort_by_key(|(id, _)| *id);
            let after = cx.now().as_nanos();
            let left = stop.in_flight().len();
            // A job submitted after a one-shot stop runs.
            submit(&stop, &host, job(3, "return 3", &tx)).expect("queued");
            let third = rx.recv_timeout(HANG).expect("job 3");
            let stats = host.stats().expect("stats");
            assert_eq!(host.stop(), Stopped::Joined);
            runner.shutdown();
            serve.join(&cx).await.expect("runner ended");
            (
                in_flight, before, after, record, results, left, third, stats,
            )
        });
        let (in_flight, before, after, record, results, left, third, stats) = run.output;
        assert_eq!(in_flight.len(), 2, "{in_flight:?}");
        assert!(in_flight.iter().all(|w| w.kind == WorkKind::Job));
        assert_eq!(in_flight[0].job, Some(stop_job(JobId(1))));
        assert_eq!(before, after, "the jobs waited on virtual time");
        // The stop's report counts both jobs.
        let mut cancelled: Vec<_> = record
            .cancelled
            .iter()
            .map(|c| (c.work.kind, c.work.job, c.work.label.clone()))
            .collect();
        cancelled.sort_by_key(|c| c.1);
        assert_eq!(
            cancelled,
            [
                (
                    WorkKind::Job,
                    Some(stop_job(JobId(1))),
                    "lua job 1 (eval)".to_owned()
                ),
                (
                    WorkKind::Job,
                    Some(stop_job(JobId(2))),
                    "lua job 2 (eval)".to_owned()
                ),
            ]
        );
        for (_, result) in &results {
            let e = stopped(result);
            assert!(e.message.contains("stopped (operator)"), "{e}");
            let stop = e.stop.as_ref().expect("the stop as a refusal");
            assert_eq!((stop.code, stop.reason.as_str()), (4, "operator"));
            assert_eq!(stop.fix, None, "an operator stop is one-shot");
        }
        assert_eq!(left, 0, "an ended job leaves the stop path");
        assert_eq!(third, (JobId(3), Ok(serde_json::json!(3))));
        assert_eq!(stats.cancelled, 2, "{stats:?}");
    }

    /// Acceptance (bn-pba0): a pass stop ends a running job with its
    /// reason and the resume fix; while it is latched a new job is refused
    /// (exit 4, the reason, `teapot resume`) and never runs; after the
    /// owner lifts it and `teapot resume`, jobs run again.
    #[test]
    fn a_pass_stop_ends_jobs_and_refuses_new_ones_until_resume() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().to_owned();
        let run = Lab::new("lua_stop_pass").run(5, move |cx| async move {
            let (runner, recording, host, mut serve) = start(&cx);
            let (gate, pass) = bound_gate(&path);
            let stop = StopController::new(gate.clone(), LabClock::default().shared());
            let (tx, rx) = mpsc::channel();
            submit(&stop, &host, job(1, "sleep(60) return 'woke'", &tx)).expect("queued");
            recording.wait_started(1);
            write_pass(&pass, &pass_text(true));
            let _ = gate.recheck();
            // What the stop watch does every second.
            let record = stop.sync().expect("the revocation acted on");
            let first = rx.recv_timeout(HANG).expect("job 1");
            let refused = submit(&stop, &host, job(2, "_G.ran = true return 2", &tx));
            let refused_done = rx.recv_timeout(HANG).expect("job 2's done");
            write_pass(&pass, &pass_text(false));
            let resumed = matches!(stop.resume(), Ok(Resumed::Lifted(_)));
            submit(&stop, &host, job(3, "return _G.ran == nil", &tx)).expect("queued");
            let third = rx.recv_timeout(HANG).expect("job 3");
            assert_eq!(host.stop(), Stopped::Joined);
            runner.shutdown();
            serve.join(&cx).await.expect("runner ended");
            (record, first, refused, refused_done, resumed, third)
        });
        let (record, first, refused, refused_done, resumed, third) = run.output;
        assert_eq!(record.reason, StopReason::PassRevoked);
        assert_eq!(record.cancelled.len(), 1);
        assert_eq!(record.cancelled[0].work.kind, WorkKind::Job);
        let e = stopped(&first.1);
        let stop = e.stop.as_ref().expect("the stop as a refusal");
        assert_eq!((stop.code, stop.reason.as_str()), (4, "pass-revoked"));
        assert!(
            stop.fix
                .as_deref()
                .is_some_and(|f| f.contains("teapot resume")),
            "{stop:?}"
        );
        let Err(JobError::Refused(OpError {
            code, reason, fix, ..
        })) = &refused
        else {
            panic!("not refused: {refused:?}");
        };
        assert_eq!((*code, reason.as_str()), (4, "pass-revoked"));
        assert_eq!(
            fix.as_deref(),
            Some("once the owner restores approval, run `teapot resume`"),
            "{fix:?}"
        );
        assert_eq!(
            refused_done,
            (JobId(2), refused.clone().map(|()| serde_json::Value::Null))
        );
        assert!(resumed);
        assert_eq!(
            third,
            (JobId(3), Ok(serde_json::json!(true))),
            "job 2 never ran"
        );
    }

    /// A job-scoped stop (`ceiling-reached`) ends that job only.
    #[test]
    fn a_job_scoped_stop_ends_only_that_job() {
        let run = Lab::new("lua_stop_job").run(6, |cx| async move {
            let (runner, recording, host, mut serve) = start(&cx);
            let stop = StopController::new(
                Gate::unbound(GateSettings::default(), LabClock::default().shared()),
                LabClock::default().shared(),
            );
            let (tx, rx) = mpsc::channel();
            submit(&stop, &host, job(1, "return sleep(5)", &tx)).expect("queued");
            submit(&stop, &host, job(2, "return sleep(5)", &tx)).expect("queued");
            recording.wait_started(2);
            let record = stop
                .stop_job(
                    stop_job(JobId(1)),
                    StopReason::CeilingReached,
                    "the requests ceiling is exhausted",
                )
                .expect("script stop");
            let first = rx.recv_timeout(HANG).expect("job 1");
            sleep(cx.now(), Duration::from_secs(6)).await;
            let second = rx.recv_timeout(HANG).expect("job 2");
            assert_eq!(host.stop(), Stopped::Joined);
            runner.shutdown();
            serve.join(&cx).await.expect("runner ended");
            (record, first, second)
        });
        let (record, first, second) = run.output;
        assert_eq!(record.cancelled.len(), 1);
        assert_eq!(first.0, JobId(1));
        let e = stopped(&first.1);
        assert_eq!(
            e.stop.as_ref().map(|s| s.reason.as_str()),
            Some("ceiling-reached")
        );
        assert_eq!(second, (JobId(2), Ok(serde_json::json!("slept"))));
    }
}
