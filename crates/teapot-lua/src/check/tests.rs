//! The scheduler against a fake runner and a fake clock (no runtime).

use std::sync::Condvar;
use std::time::Duration;

use super::*;
use crate::error::outside_coroutine;
use crate::ops::{Caller, CompletionFn, JobResult, OpError};

/// Hang guard only (rule 11): every wait here ends in microseconds.
const HANG: Duration = Duration::from_secs(30);

struct Started {
    job: JobId,
    op: OpId,
    request: OpRequest,
    done: Option<CompletionFn>,
}

/// Records every start; the test completes ops by hand, on a fake clock.
#[derive(Default)]
struct Fake {
    started: Mutex<Vec<Started>>,
    cancelled: Mutex<Vec<JobId>>,
    changed: Condvar,
    cancel_changed: Condvar,
    /// How many jobs were cancelled at each `all_ending`.
    all_ending: Mutex<Vec<usize>>,
}

impl Fake {
    fn wait_started(&self, n: usize) {
        let (guard, timeout) = self
            .changed
            .wait_timeout_while(self.started.lock().expect("lock"), HANG, |s| s.len() < n)
            .expect("lock");
        let len = guard.len();
        drop(guard);
        assert!(!timeout.timed_out(), "only {len} ops started");
    }

    fn wait_cancelled(&self, job: JobId) {
        let (guard, timeout) = self
            .cancel_changed
            .wait_timeout_while(self.cancelled.lock().expect("lock"), HANG, |c| {
                !c.contains(&job)
            })
            .expect("lock");
        drop(guard);
        assert!(!timeout.timed_out(), "job {job} was never cancelled");
    }

    /// Completes the ops whose sleep ends by `now`, as a clock at `now`
    /// would; returns how many.
    fn advance_to(&self, now: Duration) -> usize {
        let mut done = Vec::new();
        for s in self.started.lock().expect("lock").iter_mut() {
            if let (OpRequest::Sleep(d), Some(_)) = (&s.request, &s.done)
                && *d <= now
            {
                done.extend(s.done.take());
            }
        }
        let n = done.len();
        for d in done {
            d(Ok(OpValue::Unit));
        }
        n
    }
}

impl OpRunner for Fake {
    fn start(&self, job: JobId, op: OpId, request: OpRequest, done: CompletionFn) {
        self.started.lock().expect("lock").push(Started {
            job,
            op,
            request,
            done: Some(done),
        });
        self.changed.notify_all();
    }

    fn cancel(&self, job: JobId) {
        self.cancelled.lock().expect("lock").push(job);
        self.cancel_changed.notify_all();
    }

    fn all_ending(&self) {
        let cancelled = self.cancelled.lock().expect("lock").len();
        self.all_ending.lock().expect("lock").push(cancelled);
    }
}

/// bn-1n7ys: the runner decides for every job before the first is cancelled,
/// and only when every job ends.
#[test]
fn the_runner_hears_that_every_job_ends_before_the_first_cancel() {
    for abandoned in [false, true] {
        let fake = Arc::new(Fake::default());
        let host = host(&fake);
        let (tx, rx) = mpsc::channel();
        for id in 1..=3 {
            host.submit(eval(id, "return sleep(5)", &tx))
                .expect("queued");
        }
        fake.wait_started(3);
        host.cancel(JobId(1));
        let _ = rx.recv_timeout(HANG).expect("job 1 ended");
        fake.wait_cancelled(JobId(1));
        assert!(fake.all_ending.lock().expect("lock").is_empty());
        if abandoned {
            host.abandon(|_| JobError::Cancelled);
        } else {
            assert_eq!(host.stop(), Stopped::Joined);
        }
        for _ in 0..2 {
            let _ = rx.recv_timeout(HANG).expect("every job ended");
        }
        let heard = fake.all_ending.lock().expect("lock").first().copied();
        assert_eq!(heard, Some(1), "abandoned: {abandoned}");
    }
}

fn setup() -> Setup {
    install_test_sleep()
}

fn host(runner: &Arc<Fake>) -> CheckHost {
    let runner: Arc<dyn OpRunner> = Arc::clone(runner) as Arc<dyn OpRunner>;
    CheckHost::start(Limits::default(), runner, setup()).expect("start")
}

fn eval(id: u64, chunk: &str, results: &mpsc::Sender<(JobId, JobResult)>) -> Job {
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

#[test]
fn fifty_jobs_wait_together_not_in_sequence() {
    let fake = Arc::new(Fake::default());
    let host = host(&fake);
    let (tx, rx) = mpsc::channel();
    for i in 0..50 {
        host.submit(eval(i, &format!("return {{ i = {i}, r = sleep(5) }}"), &tx))
            .expect("queued");
    }
    // All fifty are parked on their op before the clock moves at all.
    fake.wait_started(50);
    assert_eq!(host.stats().expect("stats").waiting, 50);
    {
        let started = fake.started.lock().expect("lock");
        let mut jobs: Vec<u64> = started.iter().map(|s| s.job.0).collect();
        let mut ops: Vec<u64> = started.iter().map(|s| s.op.0).collect();
        drop(started);
        jobs.sort_unstable();
        ops.sort_unstable();
        ops.dedup();
        assert_eq!(jobs, (0..50).collect::<Vec<_>>());
        assert_eq!(ops.len(), 50, "op ids are unique");
    }
    assert_eq!(fake.advance_to(Duration::from_secs(4)), 0);
    // One step of the clock to 5 s ends every one of them.
    assert_eq!(fake.advance_to(Duration::from_secs(5)), 50);
    let mut seen = Vec::new();
    for _ in 0..50 {
        let (id, r) = rx.recv_timeout(HANG).expect("result");
        let v = r.expect("job ok");
        assert_eq!(v["r"], "slept");
        assert_eq!(v["i"], id.0);
        seen.push(id.0);
    }
    seen.sort_unstable();
    assert_eq!(seen, (0..50).collect::<Vec<_>>());
    let stats = host.stats().expect("stats");
    assert_eq!((stats.jobs, stats.waiting, stats.finished), (0, 0, 50));
    assert_eq!(host.stop(), Stopped::Joined);
}

#[test]
fn cancel_ends_the_op_and_a_late_completion_is_ignored() {
    let fake = Arc::new(Fake::default());
    let host = host(&fake);
    let (tx, rx) = mpsc::channel();
    host.submit(eval(1, "sleep(5); return 'never'", &tx))
        .expect("queued");
    host.submit(eval(2, "return sleep(5)", &tx))
        .expect("queued");
    fake.wait_started(2);
    host.cancel(JobId(1));
    let (id, r) = rx.recv_timeout(HANG).expect("cancelled");
    assert_eq!((id, r), (JobId(1), Err(JobError::Cancelled)));
    fake.wait_cancelled(JobId(1));
    // The cancelled op's completion arrives anyway: ignored, nothing resumes.
    assert_eq!(fake.advance_to(Duration::from_secs(5)), 2);
    let (id, r) = rx.recv_timeout(HANG).expect("job 2");
    assert_eq!((id, r), (JobId(2), Ok(serde_json::json!("slept"))));
    let stats = host.stats().expect("stats");
    assert_eq!(stats.late_ignored, 1);
    assert_eq!((stats.cancelled, stats.finished, stats.jobs), (1, 1, 0));
    assert!(rx.try_recv().is_err(), "job 1 answered twice");
    host.stop();
}

#[test]
fn stop_ends_the_thread_with_jobs_in_flight() {
    let fake = Arc::new(Fake::default());
    let host = host(&fake);
    let (tx, rx) = mpsc::channel();
    for i in 0..10 {
        host.submit(eval(i, "return sleep(5)", &tx))
            .expect("queued");
    }
    fake.wait_started(10);
    // `Joined` means the thread ended within `STOP_WITHIN` (1 s).
    assert_eq!(host.stop(), Stopped::Joined);
    for _ in 0..10 {
        let (_, r) = rx.recv_timeout(HANG).expect("answered");
        match r {
            Err(JobError::Script(e)) => assert_eq!(e.kind, ErrorKind::Stopped),
            other => panic!("{other:?}"),
        }
    }
    // Every job's ops were cancelled; completions now go nowhere.
    assert_eq!(fake.cancelled.lock().expect("lock").len(), 10);
    assert_eq!(fake.advance_to(Duration::from_secs(5)), 10);
    assert_eq!(host.stop(), Stopped::Already);
    assert!(host.stats().is_none());
    let refused = host.submit(eval(99, "return 1", &tx));
    assert!(matches!(refused, Err(JobError::Unavailable(_))));
    assert!(matches!(rx.recv_timeout(HANG), Ok((JobId(99), Err(_)))));
}

#[test]
fn yield_outside_a_coroutine_raises_the_defined_error() {
    let lua = Lua::new();
    setup()(&lua).expect("setup");
    let (ok, message): (bool, String) = lua
        .load("local ok, e = pcall(sleep, 1); return ok, tostring(e)")
        .eval()
        .expect("runs");
    assert!(!ok);
    assert!(message.contains(&outside_coroutine("sleep")), "{message}");
    assert!(!message.contains("spawn"), "{message}");
    // At a script's top level, uncaught, it is a load error naming the line.
    let error = lua
        .load("local x = 1\nsleep(1)")
        .set_name("=orders")
        .exec()
        .expect_err("raises");
    let error = script_error("orders", &error);
    assert_eq!(error.line, Some(2));
    assert_eq!(error.message, outside_coroutine("sleep"));
}

#[test]
fn an_op_error_is_raised_as_a_table_pcall_catches() {
    let fake = Arc::new(Fake::default());
    let host = host(&fake);
    let (tx, rx) = mpsc::channel();
    let chunk = "local ok, e = pcall(sleep, 1)\n\
                 assert(not ok and e.code == 4 and e.reason == 'out-of-scope')\n\
                 assert(e.fix == nil and tostring(e) == 'example.test is not in scope')\n\
                 sleep(1)";
    host.submit(eval(1, chunk, &tx)).expect("queued");
    fake.wait_started(1);
    let done = fake.started.lock().expect("lock")[0]
        .done
        .take()
        .expect("done");
    done(Err(OpError {
        code: 4,
        reason: "out-of-scope".into(),
        message: "example.test is not in scope".into(),
        fix: None,
    }));
    // The second op fails too, uncaught: the job fails with the message.
    fake.wait_started(2);
    let done = fake.started.lock().expect("lock")[1]
        .done
        .take()
        .expect("done");
    done(Err(OpError {
        code: 1,
        reason: "boom".into(),
        message: "it broke".into(),
        fix: None,
    }));
    let (_, r) = rx.recv_timeout(HANG).expect("result");
    match r {
        Err(JobError::Script(e)) => {
            assert_eq!(e.script, "eval");
            assert_eq!(e.kind, ErrorKind::Runtime);
            assert!(e.message.contains("it broke"), "{e}");
        }
        other => panic!("{other:?}"),
    }
    host.stop();
}

#[test]
fn errors_name_script_and_line_and_bad_yields_fail_the_job() {
    let fake = Arc::new(Fake::default());
    let host = host(&fake);
    let (tx, rx) = mpsc::channel();
    host.submit(eval(1, "local a = 1\nerror('boom')", &tx))
        .expect("queued");
    host.submit(eval(2, "coroutine.yield(42)", &tx))
        .expect("queued");
    host.submit(eval(3, "return function() end", &tx))
        .expect("queued");
    host.submit(eval(4, "return (", &tx)).expect("queued");
    let mut got: Vec<(JobId, JobResult)> = (0..4)
        .map(|_| rx.recv_timeout(HANG).expect("result"))
        .collect();
    got.sort_by_key(|(id, _)| *id);
    let kinds: Vec<_> = got
        .iter()
        .map(|(_, r)| match r {
            Err(JobError::Script(e)) => (e.kind, e.line, e.message.clone()),
            other => panic!("{other:?}"),
        })
        .collect();
    assert_eq!(kinds[0], (ErrorKind::Runtime, Some(2), "boom".to_owned()));
    assert_eq!(kinds[1].0, ErrorKind::Runtime);
    assert!(kinds[1].2.contains("not an operation"), "{:?}", kinds[1]);
    assert_eq!(kinds[2].0, ErrorKind::BadResult);
    assert_eq!(kinds[3].0, ErrorKind::Syntax);
    assert!(fake.started.lock().expect("lock").is_empty());
    host.stop();
}

#[test]
fn a_full_queue_refuses_at_once() {
    let fake: Arc<dyn OpRunner> = Arc::new(Fake::default());
    let limits = Limits {
        check_queue: 0,
        ..Limits::default()
    };
    let host = CheckHost::start(limits, fake, setup()).expect("start");
    let (tx, rx) = mpsc::channel();
    let r = host.submit(eval(1, "return 1", &tx));
    assert!(
        matches!(r, Err(JobError::Unavailable(ref m)) if m.contains("full")),
        "{r:?}"
    );
    assert!(matches!(rx.recv_timeout(HANG), Ok((JobId(1), Err(_)))));
    host.stop();
}

#[test]
fn split_position_reads_lua_positions() {
    assert_eq!(split_position("eval:3: boom"), Some((3, "boom")));
    assert_eq!(
        split_position("[string \"x\"]:12: a: b"),
        Some((12, "a: b"))
    );
    assert_eq!(split_position("no position: here"), None);
}

#[test]
fn the_host_is_shareable() {
    const fn shareable<T: Send + Sync>() {}
    shareable::<CheckHost>();
}

#[test]
fn the_engine_setup_installs_t() {
    let fake: Arc<dyn OpRunner> = Arc::new(Fake::default());
    let host = CheckHost::start(Limits::default(), fake, install_module()).expect("start");
    let (tx, rx) = mpsc::channel();
    host.submit(eval(1, "return type(require('teapot'))", &tx))
        .expect("queued");
    let (_, r) = rx.recv_timeout(HANG).expect("result");
    assert_eq!(r, Ok(serde_json::json!("table")));
    host.stop();
}

fn run_file_job(
    id: u64,
    name: &str,
    source: &str,
    args: &[&str],
    results: &mpsc::Sender<(JobId, JobResult)>,
) -> Job {
    let mut job = eval(id, "", results);
    job.kind = JobKind::RunFile {
        path: std::path::PathBuf::from(format!("/scripts/{name}.lua")),
        args: args.iter().map(|a| (*a).to_owned()).collect(),
        source: source.as_bytes().into(),
    };
    job.caller.script = Some(name.to_owned());
    job
}

#[test]
fn a_run_file_job_gets_its_arguments_and_t_and_may_wait() {
    let fake = Arc::new(Fake::default());
    let host = host(&fake);
    let (tx, rx) = mpsc::channel();
    host.submit(run_file_job(
        1,
        "probe",
        "local t = require('teapot'); local a, b = ...; return { a = a, b = b, n = select('#', ...), t = type(t), s = sleep(1) }",
        &["x", "y"],
        &tx,
    ))
    .expect("queued");
    fake.wait_started(1);
    fake.advance_to(Duration::from_secs(1));
    let (_, r) = rx.recv_timeout(HANG).expect("result");
    assert_eq!(
        r,
        Ok(serde_json::json!({"a": "x", "b": "y", "n": 2, "t": "table", "s": "slept"}))
    );
    host.stop();
}

#[test]
fn a_run_file_error_names_the_file_and_line() {
    let fake: Arc<dyn OpRunner> = Arc::new(Fake::default());
    let host = CheckHost::start(Limits::default(), fake, install_module()).expect("start");
    let (tx, rx) = mpsc::channel();
    host.submit(run_file_job(
        1,
        "broken",
        "local x = 1\nerror('boom')",
        &[],
        &tx,
    ))
    .expect("queued");
    let (_, r) = rx.recv_timeout(HANG).expect("result");
    let Err(JobError::Script(e)) = r else {
        panic!("{r:?}");
    };
    assert_eq!((e.script.as_str(), e.line), ("broken", Some(2)));
    assert!(e.message.contains("boom"), "{}", e.message);
    host.submit(run_file_job(2, "syntax", "x = = 1", &[], &tx))
        .expect("queued");
    let (_, r) = rx.recv_timeout(HANG).expect("result");
    let Err(JobError::Script(e)) = r else {
        panic!("{r:?}");
    };
    assert_eq!((e.script.as_str(), e.kind), ("syntax", ErrorKind::Syntax));
    host.stop();
}

// bn-pba0: a Canceller ends a job with the caller's error.

fn stop_error() -> JobError {
    JobError::Script(ScriptError::new(
        "eval",
        ErrorKind::Stopped,
        "stopped (operator)",
    ))
}

#[test]
fn a_canceller_ends_a_parked_job_with_its_error_and_cancels_its_op() {
    let fake = Arc::new(Fake::default());
    let host = host(&fake);
    let canceller = host.canceller();
    let (tx, rx) = mpsc::channel();
    host.submit(eval(1, "sleep(60); return 'never'", &tx))
        .expect("queued");
    fake.wait_started(1);
    canceller.cancel_with(JobId(1), stop_error());
    assert_eq!(
        rx.recv_timeout(HANG).expect("ended"),
        (JobId(1), Err(stop_error()))
    );
    fake.wait_cancelled(JobId(1));
    // A plain cancel of a finished job, and of an unknown one, does nothing.
    host.cancel(JobId(1));
    canceller.cancel_with(JobId(9), stop_error());
    let stats = host.stats().expect("stats");
    assert_eq!((stats.jobs, stats.cancelled), (0, 1), "{stats:?}");
    assert_eq!(host.stop(), Stopped::Joined);
}

#[test]
fn a_job_a_canceller_ended_before_it_began_never_runs() {
    let fake = Arc::new(Fake::default());
    let host = host(&fake);
    let canceller = host.canceller();
    // Hold the thread, so the job is still queued when it is ended.
    let (hold_tx, hold_rx) = mpsc::channel::<()>();
    host.run(Box::new(move |_, _| {
        let _ = hold_rx.recv_timeout(HANG);
    }))
    .unwrap_or_else(|_| panic!("queued"));
    let (tx, rx) = mpsc::channel();
    host.submit(eval(1, "sleep(1); return 'ran'", &tx))
        .expect("queued");
    canceller.cancel_with(JobId(1), stop_error());
    hold_tx.send(()).expect("release");
    assert_eq!(
        rx.recv_timeout(HANG).expect("ended"),
        (JobId(1), Err(stop_error()))
    );
    let stats = host.stats().expect("stats");
    assert_eq!(stats.ops_started, 0, "the job ran: {stats:?}");
    assert_eq!(host.stop(), Stopped::Joined);
}

// bn-240q: a stop reaches a spinning job at once; an abandoned state ends
// its jobs from the host side; no finalizers, no debug library.

/// A host whose jobs may call `mark()`, which counts in `marks`, and whose
/// resumes have no instruction limit (only a halt ends a spinner).
fn marking_host(runner: &Arc<Fake>, marks: &Arc<std::sync::atomic::AtomicU64>) -> CheckHost {
    let runner: Arc<dyn OpRunner> = Arc::clone(runner) as Arc<dyn OpRunner>;
    let marks = Arc::clone(marks);
    let limits = Limits {
        check_instructions: u64::MAX,
        ..Limits::default()
    };
    CheckHost::start(
        limits,
        runner,
        Box::new(move |lua| {
            setup()(lua)?;
            let mark = lua.create_function(move |_, ()| {
                marks.fetch_add(1, Ordering::Relaxed);
                Ok(())
            })?;
            lua.globals().set("mark", mark)
        }),
    )
    .expect("start")
}

fn wait_marks(marks: &std::sync::atomic::AtomicU64, n: u64) {
    let mut waited = Duration::ZERO;
    while marks.load(Ordering::Relaxed) < n {
        assert!(waited < HANG, "the job never ran");
        std::thread::sleep(Duration::from_millis(1));
        waited += Duration::from_millis(1);
    }
}

#[test]
fn a_stop_or_cancel_ends_a_spinning_job_within_one_hook_step() {
    use std::sync::atomic::AtomicU64;
    let fake = Arc::new(Fake::default());
    let marks = Arc::new(AtomicU64::new(0));
    let host = marking_host(&fake, &marks);
    let canceller = host.canceller();
    let (tx, rx) = mpsc::channel();
    // It catches its errors, too.
    let spin = "while true do pcall(function() while true do mark() end end) end";
    for (id, end) in [(1, true), (2, false)] {
        marks.store(0, Ordering::Relaxed);
        host.submit(eval(id, spin, &tx)).expect("queued");
        wait_marks(&marks, 1_000);
        if end {
            canceller.cancel_with(JobId(id), stop_error());
        } else {
            host.cancel(JobId(id));
        }
        // Read after the halt flag is set: what runs from here on is what
        // the hook lets through.
        let at_stop = marks.load(Ordering::Relaxed);
        let (got, result) = rx.recv_timeout(HANG).expect("ended");
        let after = marks.load(Ordering::Relaxed) - at_stop;
        assert_eq!(got, JobId(id));
        assert_eq!(
            result,
            Err(if end {
                stop_error()
            } else {
                JobError::Cancelled
            })
        );
        // A loop turn is several instructions; one hook step is 1,000.
        assert!(
            after <= u64::from(crate::limits::INSTRUCTION_STEP),
            "{after} turns after the stop"
        );
    }
    // The state goes on: a halt never reaches the next job.
    host.submit(eval(
        3,
        "for i = 1, 100000 do mark() end return 'done'",
        &tx,
    ))
    .expect("queued");
    assert_eq!(
        rx.recv_timeout(HANG).expect("ran"),
        (JobId(3), Ok(serde_json::json!("done")))
    );
    assert_eq!(host.stop(), Stopped::Joined);
}

#[test]
fn an_abandoned_host_ends_every_job_from_the_host_side_once() {
    let fake = Arc::new(Fake::default());
    let host = host(&fake);
    let (tx, rx) = mpsc::channel();
    host.submit(eval(1, "return sleep(60)", &tx))
        .expect("queued");
    fake.wait_started(1);
    // Hold the thread as a stuck resume would, and wait until it holds.
    let (hold_tx, hold_rx) = mpsc::channel::<()>();
    let (held_tx, held_rx) = mpsc::channel::<()>();
    host.run(Box::new(move |_, _| {
        let _ = held_tx.send(());
        let _ = hold_rx.recv_timeout(HANG);
    }))
    .unwrap_or_else(|_| panic!("queued"));
    held_rx.recv_timeout(HANG).expect("the thread is held");
    host.submit(eval(2, "return 2", &tx)).expect("queued");
    host.submit(eval(3, "return 3", &tx)).expect("queued");
    let ended = host.abandon(|job| JobError::Unavailable(format!("replaced while {job} waited")));
    assert_eq!(ended, 3);
    let mut got: Vec<(JobId, JobResult)> = (0..3)
        .map(|_| rx.recv_timeout(HANG).expect("ended"))
        .collect();
    got.sort_by_key(|(id, _)| *id);
    for (id, result) in got {
        assert_eq!(
            result,
            Err(JobError::Unavailable(format!("replaced while {id} waited")))
        );
    }
    fake.wait_cancelled(JobId(1));
    // Refused from now on; the thread, let go, ends without answering twice.
    let refused = host.submit(eval(4, "return 4", &tx));
    assert!(
        matches!(refused, Err(JobError::Unavailable(_))),
        "{refused:?}"
    );
    let _ = rx.recv_timeout(HANG).expect("the refusal's done");
    hold_tx.send(()).expect("release");
    assert!(
        rx.recv_timeout(Duration::from_millis(200)).is_err(),
        "a job answered twice"
    );
    assert_eq!(host.stop(), Stopped::Already);
}

#[test]
fn the_check_state_refuses_gc_and_has_no_debug_library() {
    let fake = Arc::new(Fake::default());
    let host = host(&fake);
    let (tx, rx) = mpsc::channel();
    host.submit(eval(
        1,
        "local ok, e = pcall(setmetatable, {}, { __gc = function() end }) return { ok = ok, refused = tostring(e):find('__gc field is refused', 1, true) ~= nil, debug = type(debug) }",
        &tx,
    ))
    .expect("queued");
    assert_eq!(
        rx.recv_timeout(HANG).expect("ran"),
        (
            JobId(1),
            Ok(serde_json::json!({ "ok": false, "refused": true, "debug": "nil" }))
        )
    );
    host.stop();
}

/// bn-36jp: which bundled active checks wait for the probe stage's
/// reaction, which screen their own timing, and which plan at the last path
/// segment only (plan 9.2 says why for each; a change here changes what a
/// standard scan sends).
#[test]
fn the_bundled_active_checks_declare_their_probe_gating() {
    use crate::loader::bundled::{ALL, LIBRARY};
    use crate::loader::{ScriptFile, check_setup, prepare};
    use crate::script::{Generation, ScriptId, Source};

    let lua = Lua::new();
    (check_setup(LIBRARY))(&lua).expect("setup");
    let files: Vec<ScriptFile> = ALL
        .iter()
        .filter(|b| b.name.starts_with("active-"))
        .map(|b| {
            ScriptFile::new(
                ScriptId::new(b.name, Source::Bundled, None),
                b.text.as_bytes().to_vec(),
            )
        })
        .collect();
    let mut got: Vec<(String, bool, bool, bool, u32)> =
        prepare(&lua, Generation(1), &files, &|| {})
            .into_iter()
            .flat_map(|r| r.expect("loads").checks)
            .map(|c| {
                (
                    c.id.clone(),
                    c.needs_reaction,
                    c.timing,
                    c.last_segment,
                    c.payloads.standard,
                )
            })
            .collect();
    got.sort();
    let want: Vec<(String, bool, bool, bool, u32)> = [
        // (id, waits for a reaction, timing, last segment only, standard sends)
        ("cmdi.oob", false, false, false, 2),
        ("cmdi.time", false, true, false, 1),
        ("cors.reflect", false, false, false, 2),
        ("crlf.header", true, false, false, 3),
        ("exposed.files", false, false, true, 40),
        ("host.header", false, false, false, 2),
        ("redirect.open", false, false, false, 8),
        ("sqli.boolean", true, false, false, 8),
        ("sqli.driver-error", true, false, false, 4),
        ("sqli.error", true, false, false, 4),
        ("sqli.time", false, true, false, 3),
        ("ssrf.oob", false, false, false, 4),
        ("ssti.arith", true, false, false, 8),
        ("ssti.oob", false, false, false, 2),
        ("ssti.stored", false, false, false, 1),
        ("traversal.file", true, false, false, 13),
        ("xss.reflected", true, false, false, 6),
        ("xss.stored", false, false, false, 1),
        ("xxe.inband", false, false, false, 4),
        ("xxe.oob", false, false, false, 2),
    ]
    .into_iter()
    .map(|(id, r, t, l, n)| (id.to_owned(), r, t, l, n))
    .collect();
    assert_eq!(got, want);
}
