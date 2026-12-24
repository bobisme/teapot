//! The acknowledgement owns the cancellation guard before a waiter reads it.
use super::{
    CHALLENGE_NOTICES_LISTED, JobRecords, JobSpec, JobState, Jobs, JobsParts, MemoryRecords,
    RequestTarget, WaitOwner,
};
use crate::allocator::Allocator;
use crate::clock::{Clock, SharedClock};
use crate::gate::load;
use crate::gate::refusal::{Refusal, RefusalCode};
use crate::gate::window::{Refused, RequestTime, Window, WindowRefused};
use crate::gate::{GateSettings, RelayPolicy};
use crate::pipeline::capture::CaptureEvent;
use crate::stop::{StopController, StopReason, StopRecord};
use asupersync::channel::oneshot;
use serde_json::json;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use teapot_api::registry::AuditRecord;
use teapot_api::registry::audit::MemorySink;
use teapot_lab::driver::Lab;
use teapot_store::config::jobs::JobLimits;

#[derive(Debug)]
struct FixedClock;

struct JobsCommandCtx {
    jobs: Jobs,
    backends: crate::upstream::backend::BackendChoice,
}

impl crate::commands::projects::ProjectCtx for JobsCommandCtx {
    fn explicit(&self) -> Option<&Path> {
        None
    }
}

impl crate::commands::jobs::JobsCtx for JobsCommandCtx {
    fn live(&self) -> Option<crate::commands::jobs::Live<'_>> {
        Some(crate::commands::jobs::Live {
            jobs: &self.jobs,
            stop: &self.jobs.inner.parts.stop,
            clock: &self.jobs.inner.parts.clock,
            backends: &self.backends,
        })
    }

    fn known_names(&self) -> teapot_api::registry::Known {
        teapot_api::registry::Known::EMPTY
    }
}

impl Clock for FixedClock {
    fn now_utc(&self) -> time::OffsetDateTime {
        time::OffsetDateTime::from_unix_timestamp(0).expect("fixed timestamp")
    }

    fn monotonic(&self) -> std::time::Duration {
        std::time::Duration::ZERO
    }
}

fn jobs() -> (Jobs, Arc<MemoryRecords>) {
    jobs_with(JobLimits::default())
}

fn jobs_with(limits: JobLimits) -> (Jobs, Arc<MemoryRecords>) {
    let clock: SharedClock = Arc::new(FixedClock);
    let gate = load::open(
        None,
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
    let records = MemoryRecords::new();
    let jobs = Jobs::new(JobsParts {
        stop,
        window,
        allocator: Allocator::off(),
        clock,
        scope: gate.scope().clone(),
        gate,
        instance: "wait-test".to_owned(),
        limits,
        records: Arc::clone(&records) as Arc<dyn JobRecords>,
        challenge_host_limit: 3,
        challenge_solve: true,
    });
    (jobs, records)
}

#[test]
fn websocket_job_unit_takes_exactly_one_reserved_unit() {
    Lab::new("websocket reserved accounting").run(0, move |cx| async move {
        let (jobs, _) = jobs();
        let job = jobs
            .start(&cx, JobSpec::new("crawl", json!({})))
            .await
            .expect("job");
        let job_ref = job.job_ref();
        let held = jobs
            .allocator()
            .reserve(&cx, crate::allocator::Draw::units(2))
            .await
            .expect("reserve");
        let reserved = crate::allocator::ReservedUnits::new(held);
        *super::locked(&job_ref.shared.units) =
            crate::allocator::UnitSource::Reserved(reserved.clone());
        let destination = teapot_core::flow::Destination {
            scheme: teapot_core::flow::Scheme::Http,
            host: "example.test".to_owned(),
            port: 80,
        };
        let mut unit = crate::websocket::inject::job_injection_unit(&cx, &job_ref, &destination)
            .await
            .expect("unit");
        assert_eq!(
            reserved.left(),
            1,
            "the reservation must lose exactly one unit"
        );
        unit.use_one().expect("one use");
        assert!(
            unit.use_one().is_err(),
            "the injection cannot consume a second unit"
        );
        assert_eq!(reserved.left(), 1);
        let _ = job.finish(json!({}));
    });
}

#[test]
fn websocket_job_unit_draws_one_shared_unit() {
    Lab::new("websocket shared accounting").run(0, move |cx| async move {
        let (jobs, _) = jobs();
        let job = jobs
            .start(&cx, JobSpec::new("crawl", json!({})))
            .await
            .expect("job");
        let job_ref = job.job_ref();
        assert!(matches!(
            job_ref.units(),
            crate::allocator::UnitSource::Shared
        ));
        let destination = teapot_core::flow::Destination {
            scheme: teapot_core::flow::Scheme::Http,
            host: "example.test".to_owned(),
            port: 80,
        };
        let mut unit = crate::websocket::inject::job_injection_unit(&cx, &job_ref, &destination)
            .await
            .expect("unit");
        unit.use_one().expect("one use");
        assert!(
            unit.use_one().is_err(),
            "a shared injection reservation has one unit"
        );
        let _ = job.finish(json!({}));
    });
}

/// bn-168tn: scope refuses an injection before the job admits it. Each counts
/// once toward `[jobs] max-refused`, by both ways in; a dry run and an
/// injection the gate never judged count nothing.
#[test]
fn a_websocket_injection_refused_before_its_admission_counts_once() {
    use crate::websocket::inject::{ConnectionSpec, InjectError, Intent, Registry, tests};
    use teapot_core::flow::{
        ConnectionFacts, Destination, FlowId, Headers, HttpVersion, Request, RequestLine, Scheme,
        Timing, WireBytes, WsDirection, WsOpcode,
    };
    let (_tmp, _dir, _acquired, supervisor) = tests::capture();
    let capture = supervisor.handle();
    Lab::new("websocket refusal accounting").run(0, move |cx| async move {
        let (jobs, _) = jobs_with(JobLimits {
            max_refused: 3,
            ..JobLimits::default()
        });
        let job = jobs
            .start(&cx, JobSpec::new("crawl", json!({})))
            .await
            .expect("job");
        let job_ref = job.job_ref();
        let clock: SharedClock = Arc::new(FixedClock);
        let mut headers = Headers::new();
        headers.push(b"host".to_vec(), b"example.test".to_vec());
        let registry = Registry::default();
        let flow = FlowId(7);
        let _live = registry.register(ConnectionSpec {
            flow,
            request: Request {
                line: Some(RequestLine {
                    method: WireBytes::from(b"GET".as_slice()),
                    target: WireBytes::from(b"/ws".as_slice()),
                    version: HttpVersion::Http11,
                }),
                headers,
                body: None,
                trailers: None,
                raw_head: WireBytes(Vec::new()),
                anomalies: Vec::new(),
                timing: Timing::starting(clock.now_utc()),
            },
            destination: Destination {
                scheme: Scheme::Http,
                host: "example.test".to_owned(),
                port: 80,
            },
            facts: ConnectionFacts::default(),
            gate: Arc::new(jobs.inner.parts.gate.clone()),
            lease: crate::gate::Lease::never().guard(),
            allocator: Allocator::off(),
            capture: Some(capture.clone()),
            clock,
            simulated_evidence_scheduler: true,
            stop: None,
            job: Some(job_ref.clone()),
        });
        let (to, text) = (WsDirection::ClientToServer, WsOpcode::Text);
        assert!(matches!(
            registry.preflight(flow, to, text, b"dry run"),
            Err(InjectError::Refused(_))
        ));
        assert!(matches!(
            registry.inject(&cx, flow, to, text, vec![0xff]).await,
            Err(InjectError::InvalidUtf8)
        ));
        assert_eq!(job_ref.counters().refused, 0, "nothing refused by the gate");
        for n in 1..=3 {
            assert_eq!(job_ref.ending(), None, "before refusal {n}");
            let words = b"words".to_vec();
            let refused = if n == 1 {
                registry.inject(&cx, flow, to, text, words).await
            } else {
                // As `flows ws send` does it.
                let event = tests::intent_event();
                let intent = Intent::begin(&cx, capture.clone(), event, true)
                    .await
                    .expect("intent");
                registry
                    .inject_for_intent(&cx, flow, to, text, words, None, intent)
                    .await
            };
            assert_eq!(refused.expect_err("refused").reason(), "out-of-scope");
            assert_eq!(job_ref.counters().refused, n);
        }
        assert_eq!(job_ref.ending(), Some(JobState::RefusedLimit));
        assert_eq!(job_ref.admissions(), (0, 0));
        let (_, listed) = job_ref.refusals();
        for one in json!(listed).as_array().expect("listed") {
            assert_eq!(one["reason"], "out-of-scope");
            assert_eq!(one["what"], "http://example.test:80/ws");
        }
        let _ = job.finish(json!({}));
    });
    supervisor.shutdown().expect("writer shutdown");
}

#[test]
fn waiter_lost_before_send_or_before_receive_stops_the_started_job() {
    for before_send in [true, false] {
        Lab::new("wait owner handoff").run(0, move |cx| async move {
            let (jobs, records) = jobs();
            let job = jobs
                .start(&cx, JobSpec::new("scan", json!({})))
                .await
                .expect("job");
            let id = job.id();
            let (tx, rx) = oneshot::channel();
            if before_send {
                drop(rx);
                let _ = tx.send_blocking((id.0, Some(WaitOwner::new(&jobs, id))));
            } else {
                tx.send_blocking((id.0, Some(WaitOwner::new(&jobs, id))))
                    .ok()
                    .expect("queued");
                drop(rx);
            }
            assert_eq!(job.ending(), Some(JobState::Stopped));
            let outcome = job.finish(json!({}));
            assert_eq!(outcome.reason.as_deref(), Some("caller-gone"));
            let row = records.get(id.0).expect("row");
            assert_eq!(row.end.expect("end").reason.as_deref(), Some("caller-gone"));
        });
    }
}

#[test]
fn detached_disconnect_and_disarmed_waits_leave_the_job_running() {
    // A timeout disarms before returning a still-running result.
    for mode in ["detached", "timeout"] {
        Lab::new("wait owner disarm").run(0, move |cx| async move {
            let (jobs, _) = jobs();
            let job = jobs
                .start(&cx, JobSpec::new("scan", json!({})))
                .await
                .expect("job");
            let id = job.id();
            if mode == "detached" {
                let (tx, rx) = oneshot::channel::<(u64, Option<WaitOwner>)>();
                drop(rx);
                let _ = tx.send_blocking((id.0, None));
            } else {
                let mut owner = WaitOwner::new(&jobs, id);
                owner.disarm();
                drop(owner);
            }
            assert_eq!(job.ending(), None, "{mode}");
            let outcome = job.finish(json!({}));
            assert_eq!(outcome.state, JobState::Completed, "{mode}");
            assert_eq!(outcome.reason, None, "{mode}");
        });
    }
}

#[test]
fn normal_completion_then_disarm_preserves_the_completed_result() {
    Lab::new("wait owner completion").run(0, |cx| async move {
        let (jobs, records) = jobs();
        let job = jobs
            .start(&cx, JobSpec::new("scan", json!({})))
            .await
            .expect("job");
        let id = job.id();
        let mut owner = WaitOwner::new(&jobs, id);
        let outcome = job.finish(json!({}));
        owner.disarm();
        drop(owner);
        assert_eq!(outcome.state, JobState::Completed);
        assert_eq!(outcome.reason, None);
        let row = records.get(id.0).expect("row");
        assert_eq!(row.end.expect("end").state, JobState::Completed);
    });
}

#[test]
fn explicit_job_stop_retains_operator_reason() {
    Lab::new("operator stop reason").run(0, |cx| async move {
        let (jobs, records) = jobs();
        let job = jobs
            .start(&cx, JobSpec::new("scan", json!({})))
            .await
            .expect("job");
        let id = job.id();
        assert!(jobs.stop_job(id, "operator stopped it").is_some());
        let outcome = job.finish(json!({}));
        assert_eq!(outcome.state, JobState::Stopped);
        assert_eq!(outcome.reason.as_deref(), Some("operator"));
        let row = records.get(id.0).expect("row");
        assert_eq!(row.end.expect("end").reason.as_deref(), Some("operator"));
    });
}

#[derive(Clone, Copy, Debug)]
enum FirstStop {
    Caller,
    JobOperator,
    EngineOperator,
    TimeBudget,
    Ceiling,
}

#[test]
fn competing_stops_keep_one_reason_for_waited_jobs() {
    for kind in ["scan", "crawl", "fuzz"] {
        for (first, state, row_reason, reason, tag, scoped) in [
            (
                FirstStop::Caller,
                JobState::Stopped,
                "caller-gone",
                StopReason::CallerGone,
                "caller-gone",
                true,
            ),
            (
                FirstStop::JobOperator,
                JobState::Stopped,
                "operator",
                StopReason::Operator,
                "operator-stopped",
                true,
            ),
            (
                FirstStop::EngineOperator,
                JobState::Stopped,
                "operator",
                StopReason::Operator,
                "operator-stopped",
                false,
            ),
            (
                FirstStop::TimeBudget,
                JobState::Budget,
                "budget-time",
                StopReason::JobBudget,
                "job-budget",
                true,
            ),
            (
                FirstStop::Ceiling,
                JobState::PassStop,
                "ceiling-reached",
                StopReason::CeilingReached,
                "ceiling-reached",
                true,
            ),
        ] {
            Lab::new("waited job competing stops").run(0, move |cx| async move {
                assert_competing_stop(&cx, kind, first, (state, row_reason, reason, tag, scoped))
                    .await;
            });
        }
    }
}

async fn assert_competing_stop(
    cx: &asupersync::Cx,
    kind: &str,
    first: FirstStop,
    expected: (JobState, &str, StopReason, &str, bool),
) {
    let (state, row_reason, reason, tag, scoped) = expected;
    let (jobs, records) = jobs();
    let stop = &jobs.inner.parts.stop;
    let audit = Arc::new(MemorySink::new());
    stop.attach_audit(audit.clone());
    let job = jobs
        .start(
            cx,
            JobSpec::new(kind, json!({})).max_time(Duration::from_secs(3)),
        )
        .await
        .expect("job");
    let id = job.id();
    let owner = WaitOwner::new(&jobs, id);
    let first_ticket = stop.admit(job.work("first ticket")).expect("ticket");
    let target = RequestTarget::new("http", "app.example", 80);
    let mut request = job
        .admit(cx, "in-flight request", &target)
        .await
        .expect("request");
    request.connected();
    request.ticket().sent(23);
    let caller = if matches!(first, FirstStop::Caller) {
        let other = jobs.clone();
        first_ticket.on_interrupt(Box::new(move |_| {
            assert!(other.stop_job(id, "late operator").is_none());
        }));
        Some(owner)
    } else {
        // Disconnect during interruption delivery while the job
        // is still active and another ticket is held open.
        first_ticket.on_interrupt(Box::new(move |_| drop(owner)));
        None
    };
    match first {
        FirstStop::Caller => drop(caller),
        FirstStop::JobOperator => {
            assert!(jobs.stop_job(id, "job operator").is_some());
        }
        FirstStop::EngineOperator => {
            stop.stop(StopReason::Operator, "engine operator");
        }
        FirstStop::TimeBudget => {
            asupersync::time::sleep(cx.now(), Duration::from_secs(4)).await;
        }
        FirstStop::Ceiling => {
            assert!(
                stop.stop_job(id, StopReason::CeilingReached, "ceiling")
                    .is_some()
            );
        }
    }
    let case = format!("{kind} {first:?}");
    let interruption = request.ticket().interruption().expect(&case);
    assert_eq!(interruption.reason, reason, "{case}");
    assert_eq!(interruption.sent_before_stop, 23, "{case}");
    assert!(
        matches!(
            &interruption.capture_events(jobs.inner.parts.clock.now_utc())[0],
            CaptureEvent::Tag(actual) if actual == tag
        ),
        "{case}"
    );
    let late = stop.admit(job.work("late replay ticket")).expect("ticket");
    let late = late.check().expect_err("the job already stopped");
    assert_eq!(late.reason, reason, "{case}");
    assert_eq!(late.sent_before_stop, 0, "{case}");
    let history = stop.status().history;
    assert_eq!(history.len(), 1, "{case}: {history:?}");
    assert_eq!(history[0].reason, reason, "{case}");
    assert_eq!(history[0].job, scoped.then_some(id), "{case}");
    let audit = audit.records();
    assert_eq!(audit.len(), 1, "{case}: {audit:?}");
    assert_eq!(audit[0].reason.as_deref(), Some(reason.as_str()), "{case}");
    assert_eq!(
        audit[0].args["job"],
        json!(scoped.then_some(id.0)),
        "{case}"
    );
    drop(request);
    let outcome = job.finish(json!({}));
    assert_eq!(outcome.state, state, "{case}");
    assert_eq!(outcome.reason.as_deref(), Some(row_reason), "{case}");
    let end = records.get(id.0).expect("row").end.expect("end");
    assert_eq!(end.state, state, "{case}");
    assert_eq!(end.reason, outcome.reason, "{case}");
    assert_eq!(end.counters, outcome.counters, "{case}");
    assert_eq!(end.counters.sent, 1, "{case}");
    assert_eq!(end.counters.units, 1, "{case}");
}

#[test]
fn caller_loss_after_the_jobs_own_end_emits_no_stop() {
    for kind in ["scan", "crawl", "fuzz"] {
        for (state, reason) in [
            (JobState::Completed, "completed"),
            (JobState::Failed, "job-failed"),
        ] {
            Lab::new("waited job terminal before disconnect").run(0, move |cx| async move {
                let (jobs, records) = jobs();
                let stop = &jobs.inner.parts.stop;
                let audit = Arc::new(MemorySink::new());
                stop.attach_audit(audit.clone());
                let job = jobs
                    .start(&cx, JobSpec::new(kind, json!({})).max_requests(1))
                    .await
                    .expect("job");
                let id = job.id();
                let owner = WaitOwner::new(&jobs, id);
                let target = RequestTarget::new("http", "app.example", 80);
                let request = job.admit(&cx, "request", &target).await.expect("request");
                request.sent();
                let ticket = stop.admit(job.work("remaining ticket")).expect("ticket");
                // Interleave between setting the end and recording its row.
                job.shared.end_itself(state, reason, "");
                drop(owner);
                assert!(ticket.interruption().is_none());
                assert_eq!(stop.status().history, [] as [StopRecord; 0]);
                assert_eq!(audit.records(), [] as [AuditRecord; 0]);
                let outcome = job.finish(json!({}));
                let end = records.get(id.0).expect("row").end.expect("end");
                assert_eq!(end.state, state, "{kind}");
                assert_eq!(
                    end.reason.as_deref(),
                    (state != JobState::Completed).then_some(reason),
                    "{kind}"
                );
                assert_eq!(end.counters, outcome.counters, "{kind}");
                assert_eq!(end.counters.sent, 1, "{kind}");
                assert_eq!(end.counters.units, 1, "{kind}");
            });
        }
    }
}

/// An end that lets admitted requests finish.
#[derive(Clone, Copy, Debug)]
enum SoftEnd {
    Requests,
    Refusals,
    Window,
}

/// Every stop with a job's scope.
#[derive(Clone, Copy, Debug)]
enum JobStop {
    Operator,
    Caller,
    TimeBudget,
    Ceiling,
    Reserved,
    Shutdown,
}

/// bn-2yj11: a soft end lets admitted requests finish only until a stop.
#[test]
fn every_job_stop_cuts_what_a_soft_end_left_and_keeps_that_end() {
    for soft in [SoftEnd::Requests, SoftEnd::Refusals, SoftEnd::Window] {
        for (how, reason) in [
            (JobStop::Operator, StopReason::Operator),
            (JobStop::Caller, StopReason::CallerGone),
            (JobStop::TimeBudget, StopReason::JobBudget),
            (JobStop::Ceiling, StopReason::CeilingReached),
            (JobStop::Reserved, StopReason::CeilingReached),
            (JobStop::Shutdown, StopReason::EngineStopping),
        ] {
            Lab::new("a stop after a soft end").run(0, move |cx| async move {
                assert_stop_after_a_soft_end(&cx, soft, how, reason).await;
            });
        }
    }
}

async fn assert_stop_after_a_soft_end(
    cx: &asupersync::Cx,
    soft: SoftEnd,
    how: JobStop,
    reason: StopReason,
) {
    let case = format!("{soft:?} {how:?}");
    let (jobs, records) = jobs();
    let stop = &jobs.inner.parts.stop;
    let spec = JobSpec::new("scan", json!({}))
        .max_requests(2)
        .max_time(Duration::from_secs(3));
    let job = jobs.start(cx, spec).await.expect("job");
    let id = job.id();
    let owner = WaitOwner::new(&jobs, id);
    let target = RequestTarget::new("http", "app.example", 80);
    let mut sending = job.admit(cx, "in flight", &target).await.expect("request");
    sending.connected();
    sending.ticket().sent(23);
    // Another host: this one has its one turn taken.
    let other = RequestTarget::new("http", "other.example", 80);
    let mut waiting = job.admit(cx, "waiting", &other).await.expect("request");
    // The transport has it, and has written none of it.
    waiting.connected();

    let end = match soft {
        SoftEnd::Requests => {
            assert!(job.admit(cx, "over budget", &target).await.is_err());
            (JobState::Budget, "budget-requests")
        }
        SoftEnd::Refusals => {
            while job.refuse("out-of-scope", "http://other.example/").is_ok() {}
            (JobState::RefusedLimit, "refused-limit")
        }
        SoftEnd::Window => {
            let refusal = Box::new(Refusal::new(
                RefusalCode::Pass(hallpass::RefusalCode::WindowTooShort),
                "too short",
            ));
            job.window_refused(&Refused::Window(WindowRefused { refusal }));
            (JobState::PassStop, "window-too-short")
        }
    };
    assert_eq!(job.ending(), Some(end.0), "{case}");
    assert!(sending.ticket().interruption().is_none(), "{case}");
    assert!(waiting.ticket().interruption().is_none(), "{case}");

    match how {
        JobStop::Operator => assert!(jobs.stop_job(id, "stop").is_some(), "{case}"),
        JobStop::Caller => drop(owner),
        JobStop::TimeBudget => {
            asupersync::time::sleep(cx.now(), Duration::from_secs(4)).await;
        }
        JobStop::Ceiling => {
            let record = stop.stop_job(id, StopReason::CeilingReached, "ceiling");
            assert!(record.is_some(), "{case}");
        }
        JobStop::Reserved => {
            let scope = stop.job_stop_scope(id).expect("the job is registered");
            stop.stop_reserved_job(scope, "ceiling");
        }
        JobStop::Shutdown => assert_eq!(jobs.shutdown("stopping"), 1, "{case}"),
    }
    let cut = sending.ticket().interruption().expect(&case);
    assert_eq!((cut.reason, cut.sent_before_stop), (reason, 23), "{case}");
    let cut = waiting.ticket().interruption().expect(&case);
    assert_eq!((cut.reason, cut.sent_before_stop), (reason, 0), "{case}");
    assert!(jobs.stop_job(id, "again").is_none(), "{case}: cut already");
    let history = stop.status().history;
    assert_eq!(history.len(), 1, "{case}: {history:?}");
    // The job itself and its two requests.
    assert_eq!(history[0].cancelled.len(), 3, "{case}: {history:?}");

    drop((sending, waiting));
    let _ = job.finish(json!({}));
    let row = records.get(id.0).expect("row").end.expect("end");
    assert_eq!(
        (row.state, row.reason.as_deref()),
        (end.0, Some(end.1)),
        "{case}"
    );
}

/// bn-1bpsq: a job out of its budget that is over keeps its end, but a request
/// it still has in flight is cut with the engine.
#[test]
fn the_shutdown_cuts_what_a_job_that_is_over_has_in_flight() {
    Lab::new("the shutdown after a job's end").run(0, |cx| async move {
        let (jobs, records) = jobs();
        let spec = JobSpec::new("scan", json!({})).max_requests(1);
        let job = jobs.start(&cx, spec).await.expect("job");
        let id = job.id();
        let target = RequestTarget::new("http", "app.example", 80);
        let mut sending = job.admit(&cx, "in flight", &target).await.expect("request");
        sending.connected();
        sending.ticket().sent(23);
        assert!(job.admit(&cx, "over budget", &target).await.is_err());
        let _ = job.finish(json!({}));
        assert!(sending.ticket().interruption().is_none());

        assert_eq!(jobs.shutdown("stopping"), 0, "it does not run any more");
        let cut = sending.ticket().interruption().expect("cut");
        assert_eq!(
            (cut.reason, cut.sent_before_stop),
            (StopReason::EngineStopping, 23)
        );
        let row = records.get(id.0).expect("row").end.expect("end");
        assert_eq!(
            (row.state, row.reason.as_deref()),
            (JobState::Budget, Some("budget-requests"))
        );
    });
}

#[test]
fn challenge_notice_bound_preserves_a_dropped_switch_and_error_undo() {
    Lab::new("bounded challenge notices").run(0, |cx| async move {
        let (jobs, records) = jobs();
        let job = jobs
            .start(&cx, JobSpec::new("scan", json!({})))
            .await
            .expect("job");
        let id = job.id().0;
        let job_ref = job.job_ref();
        for n in 0..CHALLENGE_NOTICES_LISTED {
            job_ref.record_challenge_notice(crate::challenge::SwitchNotice {
                host: format!("host-{n}.example.test"),
                vendor: "cloudflare".to_owned(),
                outcome: crate::challenge::SwitchOutcome::Disabled,
                undo: None,
                flow: None,
                missing: None,
            });
        }
        job_ref.record_challenge_notice(crate::challenge::SwitchNotice {
            host: "switched-after-bound.example.test".to_owned(),
            vendor: "cloudflare".to_owned(),
            outcome: crate::challenge::SwitchOutcome::Switched,
            undo: Some(teapot_api::registry::CommandLine::fixed(
                crate::challenge::AUTO_IMPERSONATE_OFF,
            )),
            flow: None,
            missing: None,
        });
        let live = jobs.challenge_notice_summary(id);
        assert_eq!(live.notices.len(), CHALLENGE_NOTICES_LISTED);
        assert_eq!(live.dropped, 1);
        assert!(live.dropped_switched);

        let ctx = JobsCommandCtx {
            jobs: jobs.clone(),
            backends: crate::upstream::backend::BackendChoice::default(),
        };
        let reply =
            crate::commands::jobs::challenge_advice(&ctx, id, teapot_api::registry::Reply::new(()));
        let overflow = reply.advice.last().expect("overflow envelope advice");
        assert_eq!(reply.advice.len(), CHALLENGE_NOTICES_LISTED + 1);
        assert_eq!(overflow.kind, "challenge-backend-truncated");
        assert!(overflow.message.contains("1 additional"));
        assert_eq!(
            overflow.command.as_deref(),
            Some(crate::challenge::AUTO_IMPERSONATE_OFF)
        );
        let error = crate::commands::jobs::challenge_result::<()>(
            &ctx,
            id,
            Err(teapot_api::registry::CommandError::system(
                "job-failed",
                "post-start failure",
            )),
        )
        .expect_err("error envelope");
        let overflow = error.advice().last().expect("error overflow advice");
        assert_eq!(overflow.kind, "challenge-backend-truncated");
        assert_eq!(
            overflow.command.as_deref(),
            Some(crate::challenge::AUTO_IMPERSONATE_OFF)
        );

        let outcome = job.finish(json!({}));
        assert_eq!(
            outcome.result["challenge_notices"].as_array().map(Vec::len),
            Some(CHALLENGE_NOTICES_LISTED)
        );
        assert_eq!(outcome.result["challenge_notices_dropped"], 1);
        assert_eq!(outcome.result["challenge_notices_dropped_switched"], true);
        assert_eq!(
            outcome.result["challenge_notices_dropped_undo"],
            crate::challenge::AUTO_IMPERSONATE_OFF
        );
        let retained = jobs.challenge_notice_summary(id);
        assert_eq!(retained, live);
        assert_eq!(
            records
                .get(id)
                .and_then(|row| row.end)
                .expect("stored end")
                .result["challenge_notices_dropped"],
            1
        );
        assert_eq!(
            records
                .get(id)
                .and_then(|row| row.end)
                .expect("stored end")
                .result["challenge_notices_dropped_switched"],
            true
        );
    });
}

#[test]
fn a_solve_error_is_masked_and_bounded_when_the_job_keeps_it() {
    Lab::new("bounded solve errors").run(0, |cx| async move {
        let (jobs, _records) = jobs();
        let job = jobs
            .start(&cx, JobSpec::new("scan", json!({})))
            .await
            .expect("job");
        let id = job.id().0;
        let job_ref = job.job_ref();
        let huge = format!("cdp: {}", "x".repeat(1024 * 1024));
        job_ref.record_challenge_solve_error("a.example.test", &huge);
        job_ref.record_challenge_solve_error(
            "b.example.test",
            "browser failed: https://alice:TopSecret123@host/",
        );
        let errors = jobs.challenge_solve_errors(id);
        assert_eq!(errors.len(), 2);
        assert!(errors[0].1.len() <= crate::clearance::jobs::NotCleared::MAX_REASON);
        assert!(!errors[1].1.contains("TopSecret123"), "{}", errors[1].1);
        job_ref.record_challenge_solve_error(
            "c.example.test",
            "Page.navigate failed: password%3DTopSecret123",
        );
        let errors = jobs.challenge_solve_errors(id);
        assert!(!errors[2].1.contains("TopSecret123"), "{}", errors[2].1);
    });
}

/// bn-1bws5: a job's automatic switch offers `upstream override clear` only
/// while the running engine still has that override; once it is gone (an
/// operator cleared it, or the notice outlived the engine that set it) the
/// advice says so and offers the persistent command instead.
#[test]
fn switch_advice_offers_the_clear_only_while_the_override_is_in_effect() {
    Lab::new("switch advice follows the live override").run(0, |cx| async move {
        let (jobs, _records) = jobs();
        let job = jobs
            .start(&cx, JobSpec::new("scan", json!({})))
            .await
            .expect("job");
        let id = job.id().0;
        job.job_ref()
            .record_challenge_notice(crate::challenge::SwitchNotice {
                host: "app.example.test".to_owned(),
                vendor: "cloudflare".to_owned(),
                outcome: crate::challenge::SwitchOutcome::Switched,
                undo: Some(crate::challenge::override_clear_command("app.example.test")),
                flow: Some(9),
                missing: None,
            });
        let ctx = JobsCommandCtx {
            jobs: jobs.clone(),
            backends: crate::upstream::backend::BackendChoice::default(),
        };
        let host = teapot_core::names::canonical::canonicalize_server_name(b"app.example.test")
            .expect("host");
        ctx.backends.set_override(
            host.clone(),
            Some(teapot_core::flow::connection::UpstreamBackend::Impersonate),
        );
        let advice = |ctx: &JobsCommandCtx| {
            crate::commands::jobs::challenge_advice(ctx, id, teapot_api::registry::Reply::new(()))
                .advice
                .into_iter()
                .find(|advice| advice.kind == "challenge-backend")
                .expect("switch advice")
        };
        let active = advice(&ctx);
        assert_eq!(
            active.command.as_deref(),
            Some("teapot upstream override clear app.example.test")
        );

        ctx.backends
            .clear_override(&host, time::macros::datetime!(2026-12-01 12:00 UTC))
            .expect("cleared");
        let ended = advice(&ctx);
        assert_eq!(
            ended.command.as_deref(),
            Some("teapot upstream backend set app.example.test impersonate")
        );
        assert!(!ended.message.contains("override clear"), "{ended:?}");
        assert!(
            ended
                .message
                .contains("the running engine has no runtime override for it now"),
            "{ended:?}"
        );
        drop(job.finish(json!({})));
    });
}
