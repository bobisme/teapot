//! Order the real spend worker against job and script lifetimes.
use std::future::{Future, poll_fn};
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::pin::{Pin, pin};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::task::Poll;
use std::time::Duration;

use asupersync::Cx;
use asupersync::channel::oneshot;
use asupersync::runtime::{JoinError, TaskHandle};
use hallpass::{SpendOutcome, SpendRequest, StateDir};
use serde_json::{Value, json};
use teapot_core::flow::connection::{ConnectionFacts, Destination, Scheme};
use teapot_core::flow::message::{HttpVersion, Request, RequestLine, Timing};
use teapot_core::flow::{Headers, Origin};
use teapot_core::scope::{Scope, ScopeEntry};
use teapot_store::backup::GcGate;
use teapot_store::blob::BlobConfig;
use teapot_store::budget::{CaptureSupervisor, SupervisorParts, SystemProbes};
use teapot_store::config::budget::BudgetConfig;
use teapot_store::config::jobs::JobLimits;
use teapot_store::project::{Acquired, ProjectDir};
use teapot_store::writer::WriterConfig;
use time::{OffsetDateTime, macros::datetime};

use super::listener::JobTraffic;
use super::{JobRecords, JobRef, JobSpec, JobState, Jobs, JobsParts, RequestTarget, WaitOwner};
use crate::allocator::{AllocError, Allocator, COUNTER, Draw, SpendOn, Spender, StateDirSpender};
use crate::clock::{Clock, SharedClock};
use crate::commands::projects::EngineAudit;
use crate::dispatch::{ConnContext, ConnSettings};
use crate::engine::NoResolver;
use crate::gate::load::{self, PassLocation, PassSource};
use crate::gate::window::{RequestTime, Window};
use crate::gate::{Gate, GateSettings};
use crate::pipeline::gate::GateQuery;
use crate::pipeline::provenance::FlowProvenance;
use crate::relay::http1::RelayParts;
use crate::runtime::{self, RuntimeSettings};
use crate::stop::{JobId, StopController, StopReason, StopRecord, Ticket, Work, WorkKind};
use crate::upstream::dial::TcpDialer;

const GUARD: Duration = Duration::from_secs(30);
const BASE: OffsetDateTime = datetime!(2030-01-01 00:00 UTC);

#[derive(Debug, Default)]
struct TestClock(AtomicU64);

impl Clock for TestClock {
    fn now_utc(&self) -> OffsetDateTime {
        BASE + self.monotonic()
    }

    fn monotonic(&self) -> Duration {
        Duration::from_secs(self.0.load(Ordering::Relaxed))
    }
}

/// Hold the first spend while the next reservation is actually queued.
#[derive(Debug)]
struct HeldSpend {
    real: StateDirSpender,
    barrier: Mutex<Option<(oneshot::Sender<()>, mpsc::Receiver<()>)>>,
}

impl Spender for HeldSpend {
    fn spend(
        &self,
        pass: &Path,
        request: &SpendRequest<'_>,
        now: OffsetDateTime,
    ) -> Result<SpendOutcome, hallpass::Error> {
        let barrier = self.barrier.lock().expect("barrier").take();
        if let Some((entered, release)) = barrier {
            entered.send_blocking(()).expect("first spend is running");
            release.recv_timeout(GUARD).expect("release first spend");
        }
        self.real.spend(pass, request, now)
    }
}

struct World {
    _dir: tempfile::TempDir,
    project: ProjectDir,
    acquired: Acquired,
    capture: CaptureSupervisor,
    pass: PathBuf,
    clock: Arc<TestClock>,
    gate: Gate,
    stop: StopController,
    allocator: Allocator,
    entered: oneshot::Receiver<()>,
    release: mpsc::Sender<()>,
}

impl World {
    fn new() -> Self {
        let dir = tempfile::tempdir().expect("tempdir");
        let project = ProjectDir::new(dir.path());
        let acquired = project.acquire("reservation-test").expect("project");
        let pass = dir.path().join("engagement.pass.toml");
        std::fs::write(
            &pass,
            r#"format = 1
id = "reservation-test"
name = "Reservation test"
[approval]
owner = "Owner"
reference = "test"
operator = "Tester"
valid_from = "2029-12-31T00:00:00Z"
valid_until = "2030-01-02T00:00:00Z"
revoked = false
[[destination]]
label = "sink"
address = "192.0.2.20"
protocol = "tcp"
ports = [81]
[ceilings]
requests = 1
"#,
        )
        .expect("pass");
        std::fs::set_permissions(&pass, std::fs::Permissions::from_mode(0o600)).expect("chmod");
        let clock = Arc::new(TestClock::default());
        let shared: SharedClock = clock.clone();
        let gate = load::open(
            Some(&PassLocation {
                path: pass.clone(),
                source: PassSource::Flag,
            }),
            GateSettings::default(),
            shared.clone(),
        );
        let mut scope = Scope::default();
        let host = ScopeEntry::parse("192.0.2.20").expect("scope");
        assert_eq!(scope.add(host), Ok(true));
        gate.scope().replace(scope);
        let stop = StopController::new(gate.clone(), shared.clone());
        let capture = CaptureSupervisor::start(
            SupervisorParts {
                dir: project.clone(),
                writer: WriterConfig::default(),
                blobs: BlobConfig::default(),
                budget: BudgetConfig {
                    min_free: 16 * 1024 * 1024,
                    ..BudgetConfig::default()
                },
                probes: Arc::new(SystemProbes),
                clock: Arc::new(|| BASE),
                gate: GcGate::new(),
            },
            &acquired.lock,
        )
        .expect("capture supervisor");
        stop.attach_audit(Arc::new(EngineAudit::new(capture.handle())));
        let (entered_tx, entered) = oneshot::channel();
        let (release, release_rx) = mpsc::channel();
        let spender = Arc::new(HeldSpend {
            real: StateDirSpender(StateDir::new(dir.path().join("hallpass"))),
            barrier: Mutex::new(Some((entered_tx, release_rx))),
        });
        let allocator = Allocator::with(&gate, &stop, &shared, spender, SpendOn::Thread);
        Self {
            _dir: dir,
            project,
            acquired,
            capture,
            pass,
            clock,
            gate,
            stop,
            allocator,
            entered,
            release,
        }
    }

    fn jobs(&self, records: Arc<dyn JobRecords>) -> Jobs {
        let clock: SharedClock = self.clock.clone();
        Jobs::new(JobsParts {
            allocator: self.allocator.clone(),
            clock: clock.clone(),
            gate: self.gate.clone(),
            scope: self.gate.scope().clone(),
            stop: self.stop.clone(),
            window: Window::new(
                self.gate.clone(),
                self.stop.clone(),
                clock,
                RequestTime::default(),
            ),
            instance: "reservation-test".to_owned(),
            limits: JobLimits::default(),
            records,
            challenge_host_limit: 3,
            challenge_solve: true,
        })
    }

    async fn queue_browser(&self, cx: &Cx, job: &JobRef) -> TaskHandle<String> {
        let ctx = ConnContext {
            allocator: self.allocator.clone(),
            stop: Some(self.stop.clone()),
            ..ConnContext::new(
                self.clock.clone(),
                Arc::new(NoResolver),
                Arc::new(TcpDialer),
                ConnSettings::new(GUARD, GUARD),
            )
        }
        .with_relay(RelayParts::new(Arc::new(self.gate.clone()), Vec::new()));
        let (queued, mut pending) = oneshot::channel();
        let browser_job = job.clone();
        let browser = job
            .spawn(move |cx| browser_reservation(cx, browser_job, ctx, queued))
            .expect("browser");
        pending
            .recv(cx)
            .await
            .expect("browser reached the allocator");
        assert_eq!(
            job.jobs.inner.lanes.in_flight(),
            1,
            "browser holds its turn"
        );
        browser
    }

    fn check_reopened(self, id: JobId, case: End) {
        self.capture.shutdown().expect("flush capture");
        drop(self.acquired);
        let _reopened = self
            .project
            .acquire("after-restart")
            .expect("reopen project");
        let conn = teapot_store::open::open_read(&self.project).expect("reopen store");
        let row = teapot_store::jobs::get(&conn, id.0)
            .expect("read job row")
            .expect("job row");
        let (state, reason, stop) = case.expected();
        assert_eq!(row.state, state.as_str(), "{case:?}");
        assert_eq!(row.end_reason.as_deref(), reason, "{case:?}");
        assert_eq!((row.counters.sent, row.counters.units), (0, 0), "{case:?}");
        let audit: Vec<_> = teapot_store::audit::recent(&conn, 10)
            .expect("read audit")
            .into_iter()
            .filter(|event| event.command == "stop")
            .filter_map(|event| {
                let args: Value = serde_json::from_str(&event.args).expect("audit args");
                (args["job"] == id.0).then_some(event.reason)
            })
            .collect();
        assert_eq!(
            audit,
            stop.into_iter()
                .map(|stop| Some(stop.as_str().to_owned()))
                .collect::<Vec<_>>(),
            "{case:?}"
        );
        let loaded = hallpass::load(&self.pass).expect("pass");
        assert_eq!(hallpass::tally(&loaded).expect("ledger").spent(COUNTER), 1);
    }
}

async fn poll_once<F: Future>(mut future: Pin<&mut F>) -> Poll<F::Output> {
    poll_fn(|task| Poll::Ready(future.as_mut().poll(task))).await
}

async fn browser_reservation(
    cx: Cx,
    job: JobRef,
    ctx: ConnContext<NoResolver, TcpDialer>,
    queued: oneshot::Sender<()>,
) -> String {
    let traffic = JobTraffic::new(job, Origin::Crawl);
    let destination = Destination::of_authority(b"192.0.2.20:81", Scheme::Http).expect("host");
    let mut headers = Headers::default();
    headers.push("Host", "192.0.2.20:81");
    let request = Request {
        line: Some(RequestLine {
            method: "GET".into(),
            target: "/".into(),
            version: HttpVersion::Http11,
        }),
        headers,
        body: None,
        trailers: None,
        raw_head: "GET / HTTP/1.1\r\nHost: 192.0.2.20:81\r\n\r\n".into(),
        anomalies: Vec::new(),
        timing: Timing::starting(BASE),
    };
    let query = GateQuery {
        request: &request,
        destination: &destination,
        provenance: &FlowProvenance::originated(Origin::Crawl, None),
        facts: &ConnectionFacts::default(),
    };
    let mut reserve = pin!(traffic.decide_request(&cx, &ctx, &query));
    assert!(poll_once(reserve.as_mut()).await.is_pending());
    queued
        .send_blocking(())
        .expect("browser reservation queued");
    reserve
        .await
        .expect_err("browser must not proceed")
        .code()
        .to_owned()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum End {
    Caller,
    Operator,
    Budget,
    Complete,
    Ceiling,
}

impl End {
    const fn expected(self) -> (JobState, Option<&'static str>, Option<StopReason>) {
        match self {
            Self::Caller => (
                JobState::Stopped,
                Some("caller-gone"),
                Some(StopReason::CallerGone),
            ),
            Self::Operator => (
                JobState::Stopped,
                Some("operator"),
                Some(StopReason::Operator),
            ),
            Self::Budget => (
                JobState::Budget,
                Some("budget-time"),
                Some(StopReason::JobBudget),
            ),
            Self::Complete => (JobState::Completed, None, None),
            Self::Ceiling => (
                JobState::PassStop,
                Some("ceiling-reached"),
                Some(StopReason::CeilingReached),
            ),
        }
    }
}

fn on_runtime<F: Future>(future: F) -> F::Output {
    runtime::build(RuntimeSettings::new(2))
        .expect("runtime")
        .runtime
        .block_on(future)
}

#[test]
fn waited_browser_crawl_keeps_caller_gone_after_a_queued_ceiling_refusal() {
    check_queued_job(End::Caller);
}

#[test]
fn queued_ceiling_refusal_respects_operator_budget_completion_and_live_jobs() {
    for case in [End::Operator, End::Budget, End::Complete, End::Ceiling] {
        check_queued_job(case);
    }
}

fn parented_lua_child(
    stop: &StopController,
    parent: JobId,
) -> (Ticket, Arc<Mutex<Vec<StopReason>>>) {
    // A macro compute/check coroutine is a separate Lua id, but its
    // stop-path ticket belongs to this row-backed parent job.
    let child = stop
        .admit(Work::new(WorkKind::Job, "lua compute child").in_job(parent))
        .expect("parented Lua child");
    let interrupts = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::clone(&interrupts);
    child.on_interrupt(Box::new(move |interruption| {
        seen.lock()
            .expect("child interruptions")
            .push(interruption.reason);
    }));
    (child, interrupts)
}

fn assert_child_end(
    child: &Ticket,
    interrupts: &Mutex<Vec<StopReason>>,
    winner: Option<StopReason>,
    case: End,
) {
    assert_eq!(
        child.interruption().map(|interruption| interruption.reason),
        winner,
        "the parent reason reaches its Lua child: {case:?}"
    );
    assert_eq!(
        *interrupts.lock().expect("child interruptions"),
        winner.into_iter().collect::<Vec<_>>(),
        "the Lua child is interrupted exactly once: {case:?}"
    );
}

fn check_queued_job(case: End) {
    let mut world = World::new();
    let records =
        Arc::new(super::WriterRecords::start(world.capture.handle()).expect("job writer"));
    let jobs = world.jobs(records.clone());
    let id = on_runtime(async {
        let cx = Cx::current().expect("context");
        let mut blocker = pin!(world.allocator.reserve(&cx, Draw::one()));
        assert!(poll_once(blocker.as_mut()).await.is_pending());
        world.entered.recv(&cx).await.expect("spend entered");
        let kind = if case == End::Caller { "crawl" } else { "scan" };
        let job = jobs
            .start(
                &cx,
                JobSpec::new(kind, json!({})).max_time(Duration::from_secs(10)),
            )
            .await
            .expect("job");
        let id = job.id();
        let mut owner = Some(WaitOwner::new(&jobs, id));
        let (child, child_interrupts) = parented_lua_child(&world.stop, id);
        let job_draw = Draw::units(1).in_job(id);
        let mut reserve = Box::pin(world.allocator.reserve(&cx, job_draw));
        let browser = if case == End::Caller {
            Some(world.queue_browser(&cx, &job).await)
        } else {
            assert!(poll_once(reserve.as_mut()).await.is_pending());
            None
        };
        match case {
            End::Caller => {
                drop(owner.take());
                let mut browser = browser.expect("browser reservation");
                match browser.join(&cx).await {
                    Ok(code) => assert_eq!(code, "cancelled"),
                    Err(JoinError::Cancelled(_)) => {}
                    Err(other) => panic!("browser task did not cancel: {other:?}"),
                }
            }
            End::Operator => {
                assert!(jobs.stop_job(id, "operator stopped it").is_some());
            }
            End::Budget => {
                world.clock.0.store(11, Ordering::Relaxed);
                let target = RequestTarget::new("http", "192.0.2.20", 81);
                assert!(job.admit(&cx, "over time", &target).await.is_err());
            }
            End::Complete | End::Ceiling => {}
        }
        let outcome = if case == End::Ceiling {
            world.release.send(()).expect("release worker");
            assert!(matches!(
                reserve.await,
                Err(AllocError::CeilingReached { .. })
            ));
            job.finish(json!({}))
        } else {
            drop(reserve);
            let outcome = job.finish(json!({}));
            assert!(
                world.stop.job_stop_scope(id).is_none(),
                "life ticket dropped"
            );
            world
                .release
                .send(())
                .expect("release worker after deregistration");
            outcome
        };
        drop(owner);
        let mut unit = blocker.await.expect("the unrelated unit");
        unit.use_one().expect("charge the unrelated request");
        // This fill queues behind the job's fill, so the late rejection and
        // any attempted publication completed before this assertion.
        assert!(matches!(
            world.allocator.reserve(&cx, Draw::one()).await,
            Err(AllocError::CeilingReached { .. })
        ));
        let (state, reason, stop) = case.expected();
        assert_eq!(outcome.state, state, "{case:?}");
        assert_eq!(outcome.reason.as_deref(), reason, "{case:?}");
        assert_child_end(&child, &child_interrupts, stop, case);
        drop(child);
        let scopes: Vec<_> = world
            .stop
            .status()
            .history
            .into_iter()
            .filter(|record| record.job == Some(id))
            .map(|record| record.reason)
            .collect();
        assert_eq!(scopes, stop.into_iter().collect::<Vec<_>>(), "{case:?}");
        let accounting = world.allocator.status().expect("request status");
        assert_eq!(
            (accounting.spent, accounting.ledger, accounting.left),
            (Some(1), Some(1), Some(0))
        );
        id
    });
    assert!(records.flush(GUARD), "flush job rows");
    drop(jobs);
    drop(records);
    world.check_reopened(id, case);
}

#[test]
fn queued_script_refusal_cannot_stop_a_replacement_lifetime() {
    let mut world = World::new();
    on_runtime(async {
        let cx = Cx::current().expect("context");
        let id = JobId(23);
        let script = || {
            world
                .stop
                .admit_untracked_job(id, Work::new(WorkKind::Job, "script"))
                .expect("script")
        };
        let life = script();
        let mut blocker = pin!(world.allocator.reserve(&cx, Draw::one()));
        assert!(poll_once(blocker.as_mut()).await.is_pending());
        world.entered.recv(&cx).await.expect("spend entered");
        let mut queued = pin!(world.allocator.reserve(&cx, Draw::one().in_job(id)));
        assert!(poll_once(queued.as_mut()).await.is_pending());
        drop(life);
        let replacement = script();
        world.release.send(()).expect("release worker");
        blocker
            .await
            .expect("unrelated unit")
            .use_one()
            .expect("charge");
        assert!(matches!(
            queued.await,
            Err(AllocError::CeilingReached { .. })
        ));
        assert!(replacement.interruption().is_none());
        assert_eq!(world.stop.status().history, [] as [StopRecord; 0]);
        assert!(matches!(
            world.allocator.reserve(&cx, Draw::one().in_job(id)).await,
            Err(AllocError::CeilingReached { .. })
        ));
        assert_eq!(
            replacement
                .interruption()
                .expect("live script stopped")
                .reason,
            StopReason::CeilingReached
        );
        assert_eq!(world.stop.status().history.len(), 1);
    });
    world.capture.shutdown().expect("flush capture");
}
