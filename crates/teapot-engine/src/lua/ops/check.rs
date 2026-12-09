//! The active check context's operations (plan 8.2, 9.2; bn-2hj1).
//!
//! A scan (bn-8gw9) runs one active check on one endpoint and point with
//! [`run_active`]: the call is registered here under its Lua job id, the
//! check state runs `run(ctx)` (`teapot_lua::api::check_ctx`), and each
//! `ctx:send`, `ctx:baseline` and `ctx:report` the coroutine yields comes
//! to [`run`] through the runner, in the job's own region:
//!
//! - `ctx:send(edit)`: the payload is written at the run's point with
//!   `teapot_core::points::write` (always from the original request), then
//!   admitted in the scan job ([`JobRef::admit`]: budget, lane, stop,
//!   window) and sent through `ctx.sessions` (the gate, scope and allocator
//!   are its), origin `scan`, the job's id, tags `scan` and `check:<id>`,
//!   no redirect followed. No second sender, gate check or limiter.
//!   Refusals that end nothing come back as data and cost no unit; a job
//!   that ended raises its state word (`budget`, `stopped`, ...), and a
//!   send after that ends the Lua job.
//! - `ctx:baseline()`: the scan's baseline ([`GivenBaseline`], the probe
//!   stage's), else the original request sent
//!   the registration's `baselines` times (once per run, then cached).
//! - `ctx:report{...}`: one `CheckReport` to the findings recorder
//!   (`crate::findings`), with the run's point, endpoint, session and job,
//!   tested `scanned`; evidence only from flows this run sent.
//!
//! - `ctx:timing{...}` (bn-bgg0): the measurement of `crate::scan::timing`
//!   on the host's exclusive timing lane ([`JobRef::timing_lane`]): every
//!   payload is written first (a skip refuses before the lane is taken),
//!   then each probe is admitted by the lane ([`TimingLane::admit`]: one at
//!   a time, the job's budget, stop and window) and sent through the same
//!   session sender, never retried, waiting at most its delay plus
//!   `timing::SLACK` and cut `timing::GRACE` later, in band (bn-tte3,
//!   [`send_on_lane`]: its flow ends `interrupted`, tagged `deadline` and
//!   `outcome-unknown`). The lane is let go when
//!   the measurement ends, on every path (the lane is dropped: a refusal,
//!   an error, an ended job, a cancelled Lua job or scan); the host opens
//!   to other requests only once a probe still in flight has closed its
//!   connection (bn-3h1n, `send_message`). Probes count
//!   against the run's timing allowance (`check_ctx::TIMING_PROBES`, for a
//!   check that declares `timing = true`) and in [`ActiveOutcome::sent`].
//!
//! `ctx:differs` runs in the check state (`teapot_core::baseline`), not
//! here.
//!
//! bn-34w5: those are the only ways the check's run sends. Any other
//! operation of the registered job that is not a read (`t.http.send`,
//! `t.http.send_all`, `t.sessions.check`, a `t.cmd` that is not a
//! read-only built-in) is refused with `not-in-check` before it runs
//! ([`refusal`]), so the scan's budget and count cover every request the
//! check causes.
//!
//! The response a check sees is bounded before it crosses to the check
//! thread: the decoded body at `check_ctx::MAX_BODY` bytes, the headers at
//! `check_ctx::MAX_HEADERS` fields. No value of the request, payload or
//! response is logged or formatted into an error here.
//!
//! Owner: bn-2hj1 (M5, notes/m5-layout.md).

use std::collections::{BTreeSet, HashMap};
use std::sync::{Arc, LazyLock, Mutex, PoisonError};

use asupersync::Cx;
use asupersync::channel::oneshot;
use serde_json::Value;
use teapot_api::registry::CommandError;
use teapot_core::decode::{Limits as DecodeLimits, decode_body};
use teapot_core::edit::{ApplyOptions, Edit, EditList};
use teapot_core::findings::{
    Confidence, Endpoint, Evidence, EvidenceRole, FindingSource, TestKind,
};
use teapot_core::flow::body::Completeness;
use teapot_core::flow::{Destination, FlowId, Headers, Origin, Request, WireBytes};
use teapot_core::points::{self, Location, Point, write};
use teapot_core::scan::Profile;
use teapot_core::session::SessionRef;
use teapot_core::shape::{Input, Shape};
use teapot_lua::api::check::CheckReg;
use teapot_lua::api::check_ctx::{
    ActiveCall, CheckOp, CheckResponse, CheckValue, GivenBaseline, MAX_BODY, MAX_REPORTS,
    PointEdit, ReportRequest, ResponseClass, TIMING_PROBES, TimingRequest, TimingResult,
};
use teapot_lua::error::{ErrorKind, Reason};
use teapot_lua::handoff::{BodyState, FlowSnapshot};
use teapot_lua::ops::{
    Caller, Job, JobError, JobId, JobKind, JobResult, OpError, OpRequest, OpResult, OpValue,
};

use crate::engine::EngineCtx;
use crate::findings::{CheckInfo, CheckReport, FindingWrite, point_ref};
use crate::jobs::{AdmitError, JobEnded, JobRef, ProbeError, RequestTarget, TimingLane};
use crate::replay::{Message, Outcome, Send, SendError};
use crate::scan::timing::{self, Interrupted, Measurement, Outcome as TimingOutcome, Probe};
use crate::sessions::{SendOptions, SessionRequest, SessionSend, SessionSendError};
use crate::stop::{StopReason, WorkKind};
use crate::upstream::dial::Dial;
use crate::upstream::resolve::Resolve;

/// The tag on every flow a check sends (with `check:<id>`).
pub const TAG: &str = "scan";

/// Most flows one run remembers as its own (evidence is checked against
/// them); past it, later flows cannot be evidence.
const MAX_OWN_FLOWS: usize = 4_096;

/// The reason of an operation from a job that is not an active call.
pub const NOT_IN_ACTIVE_CHECK: &str = "not-in-active-check";

/// The reason of a send past the registration's `payloads`.
pub const PAYLOAD_CEILING: &str = "payload-ceiling";

/// The reason of `ctx:baseline` with no baseline to give.
pub const NO_BASELINE: &str = "no-baseline";

/// The reason of a report past [`MAX_REPORTS`].
pub const REPORT_LIMIT: &str = "report-limit";

/// The reason of `ctx:send` in a run with no point.
pub const NO_POINT: &str = "no-point";

/// bn-10kc: the reason of an `append` edit on a macro step's endpoint
/// (`macro_append`).
pub const MACRO_TARGET: &str = "macro-target";

/// bn-10kc: the reason of an edit when a macro step's fresh request has no
/// point with the run point's id (`fresh_point`).
pub const POINT_MISSING: &str = "point-missing";

/// bn-10kc: the reason of an `append` edit whose point a macro step bound
/// to a value other than the one the check read (`written`).
pub const VALUE_CHANGED: &str = "value-changed";

/// bn-bgg0: the reason of `ctx:timing` from a check that does not declare
/// `timing = true` (the scan's estimate counts no timing for it).
pub const TIMING_NOT_DECLARED: &str = "timing-not-declared";

// ---- What a scan hands over -------------------------------------------------------

/// One endpoint's request, ready for writes: shared by every point and
/// check the scan runs on it.
#[derive(Clone)]
pub struct ActiveTarget {
    /// The base flow, with its bodies (`ctx.flow`).
    pub flow: Arc<FlowSnapshot>,
    /// Its request as captured.
    pub request: Request,
    /// The request body, content-decoded: what the points were read from.
    pub body: Vec<u8>,
    /// The body as captured when a content-coding was removed.
    pub raw_body: Option<Vec<u8>>,
    /// The request's points ([`points::extract`] with the scan's options).
    pub points: Arc<[Point]>,
    /// Where every send goes (the base flow's destination; a payload never
    /// moves it).
    pub destination: Destination,
    /// The endpoint findings are recorded against.
    pub endpoint: Endpoint,
    /// Every send's parent flow: the base flow's id; for a `--macro` scan
    /// (bn-3w0b) the first baseline sample once there is one, else none.
    pub parent: Option<FlowId>,
    /// The names the request sets itself (a macro step's own headers and
    /// cookies, `SendOptions::set_by_caller`); empty for a flow of history.
    pub set_by_caller: BTreeSet<String>,
    /// bn-3w0b: the macro step this endpoint is (`scan start --macro`): every
    /// send builds the request with the current values first
    /// (`crate::scan::fresh`). `None` for a flow of history.
    pub macro_link: Option<Arc<crate::scan::fresh::MacroLink>>,
}

impl std::fmt::Debug for ActiveTarget {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ActiveTarget")
            .field("flow", &self.flow.flow.id)
            .field("body", &self.body.len())
            .field("points", &self.points.len())
            .field("endpoint", &self.endpoint.shape_key)
            .finish_non_exhaustive()
    }
}

/// Why a flow cannot be a scan's target.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum TargetError {
    /// The flow has no destination.
    #[error("the flow has no destination")]
    NoDestination,
    /// The request line did not parse (no shape).
    #[error("the flow's request line did not parse")]
    NoShape,
    /// The request body was not kept whole (too large, streamed).
    #[error("the flow's request body was not kept whole")]
    BodyNotKept,
}

impl ActiveTarget {
    /// The target of `flow` (loaded with its bodies, as `t.flows.get` gives
    /// it), with the points `options` select.
    ///
    /// # Errors
    ///
    /// [`TargetError`]: nothing to write into.
    pub fn from_snapshot(
        flow: Arc<FlowSnapshot>,
        options: &points::Options,
    ) -> Result<Self, TargetError> {
        let destination = flow
            .flow
            .destination
            .clone()
            .ok_or(TargetError::NoDestination)?;
        let (body, raw_body) = match &flow.request_body {
            BodyState::None => (Vec::new(), None),
            BodyState::Buffered { decoded, raw } => (decoded.clone(), raw.clone()),
            _ => return Err(TargetError::BodyNotKept),
        };
        let request = flow.flow.request.clone();
        let endpoint = endpoint_of(&destination, &request).ok_or(TargetError::NoShape)?;
        let points: Arc<[Point]> = points::points(&request, &body, options).into();
        let parent = Some(flow.flow.id);
        Ok(Self {
            flow,
            request,
            body,
            raw_body,
            points,
            destination,
            endpoint,
            parent,
            set_by_caller: BTreeSet::new(),
            macro_link: None,
        })
    }

    /// bn-3w0b: a macro step's request (built by the runner, nothing sent)
    /// as a target: `flow` stands for it as `ctx.flow`; the parent and the
    /// names the step sets are the caller's to fill.
    ///
    /// # Errors
    ///
    /// [`TargetError::NoShape`] when the request line does not parse.
    pub fn of_macro_step(
        request: Request,
        body: Option<Vec<u8>>,
        destination: Destination,
        flow: Arc<FlowSnapshot>,
        options: &points::Options,
    ) -> Result<Self, TargetError> {
        let body = body.unwrap_or_default();
        let endpoint = endpoint_of(&destination, &request).ok_or(TargetError::NoShape)?;
        let points: Arc<[Point]> = points::points(&request, &body, options).into();
        Ok(Self {
            flow,
            request,
            body,
            raw_body: None,
            points,
            destination,
            endpoint,
            parent: None,
            set_by_caller: BTreeSet::new(),
            macro_link: None,
        })
    }

    /// The point with `id` in this target (a fresh build of a macro step
    /// has the planned points under the same ids).
    #[must_use]
    pub fn point(&self, id: &str) -> Option<&Point> {
        self.points.iter().find(|p| p.id.as_str() == id)
    }

    /// bn-3w0b: the request with `value` written at the point `id` (a
    /// reproduction's payload carried into a fresh build); `None` when there
    /// is no such point or it cannot take the value.
    #[must_use]
    pub fn with_value(&self, id: &str, value: &[u8]) -> Option<(Request, Option<Vec<u8>>)> {
        let point = self.point(id)?;
        let edited = write::write(
            &self.source(),
            point,
            value,
            &write::Options::default(),
            None,
        )
        .edited?;
        let body = edited.body().map(<[u8]>::to_vec);
        Some((edited.request, body))
    }

    fn source(&self) -> write::Source<'_> {
        let src = write::Source::new(&self.request, &self.body, &self.points);
        self.raw_body
            .as_ref()
            .map_or(src, |raw| src.with_raw_body(raw))
    }

    /// The unmodified request as a message.
    #[must_use]
    pub fn original(&self) -> Option<Message> {
        let supplied = self.raw_body.as_deref().or_else(|| {
            let coded = self.request.headers.contains(b"content-encoding");
            (!coded && !self.body.is_empty()).then_some(self.body.as_slice())
        });
        let edited = EditList::new()
            .apply(&self.request, supplied, &ApplyOptions::default())
            .ok()?;
        let body = edited.body().map(<[u8]>::to_vec);
        Some(Message::Request {
            request: Box::new(edited.request),
            body,
        })
    }
}

/// The endpoint (shape) of a request to `dest`.
#[must_use]
pub fn endpoint_of(dest: &Destination, request: &Request) -> Option<Endpoint> {
    let shape = Shape::of(&Input::from_request(dest, request, &[])?);
    Some(Endpoint {
        shape_key: shape.key().as_str().to_owned(),
        scheme: shape.scheme().to_owned(),
        host: shape.host().to_owned(),
        port: shape.port(),
        method: shape.method().to_owned(),
        template: shape.template().to_owned(),
    })
}

/// One run of one active check: what [`run_active`] takes.
#[derive(Clone)]
pub struct ActiveRun {
    /// The scan job every send is admitted in.
    pub job: JobRef,
    /// The session the sends go as (`None`: the request as captured).
    pub session: Option<SessionRef>,
    /// The script that registered the check.
    pub script: String,
    /// The check's registration (title, severity, `payloads`, `baselines`).
    pub check: CheckReg,
    /// The scan's profile: picks the `payloads` ceiling.
    pub profile: Profile,
    /// The endpoint.
    pub target: Arc<ActiveTarget>,
    /// The point under test (one of `target.points`); `None` for a check
    /// that tests the endpoint as a whole.
    pub point: Option<Point>,
    /// The scan's baseline of this endpoint (`ctx:baseline` gives it as
    /// is): from the probe stage's `EndpointProbes.base` (bn-2x8g),
    /// `GivenBaseline { baseline: Arc::new(b.baseline().clone()), flows,
    /// blocked: b.blocked }`. Its flows may be evidence of the run.
    pub baseline: Option<GivenBaseline>,
    /// What the probe stage saw at the point (`ctx.point.probe`).
    pub probe: Option<Value>,
    /// bn-1b46: every finding writer lifecycle belongs to this run's
    /// retained scan slot, so cancellation cannot race report application.
    pub on_finding: Option<OnFinding>,
}

/// bn-1b46: the finding-writer lifecycle an [`ActiveRun`] reports to.
pub type OnFinding = crate::findings::FindingLifecycle;

impl std::fmt::Debug for ActiveRun {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ActiveRun")
            .field("job", &self.job.id())
            .field("script", &self.script)
            .field("check", &self.check.id)
            .field("profile", &self.profile)
            .field("target", &self.target)
            .field("point", &self.point.as_ref().map(|p| p.id.as_str()))
            .finish_non_exhaustive()
    }
}

/// What one [`run_active`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActiveOutcome {
    /// The Lua job of the run.
    pub lua_job: JobId,
    /// `run`'s plain return value (ignored by a scan), or why the run
    /// ended without one (a script error, a stop, `teapot stop`).
    pub result: JobResult,
    /// The Lua host refused the submission before accepting the job.
    pub submission_refused: bool,
    /// Payload sends admitted (sent or refused after admission).
    pub sent: u32,
    /// Baseline requests sent.
    pub baselines: u32,
    /// Sends refused before admission (write skips, the ceiling,
    /// `host-blocked`) and after it (the gate, the session).
    pub refused: u32,
    /// The findings `ctx:report` recorded (row ids).
    pub findings: Vec<i64>,
    /// The scan job's end, when a send found it over.
    pub ended: Option<JobEnded>,
    /// bn-3m6r: a send of the run was skipped because the job found the
    /// target down (`host-unreachable`): the run did not test the endpoint.
    pub target_down: bool,
}

// ---- The calls in flight ----------------------------------------------------------

/// One registered call.
struct Active {
    run: ActiveRun,
    state: Mutex<RunState>,
}

#[derive(Default)]
struct RunState {
    /// Report admission closes before the pipeline can apply this run's slot.
    closed: bool,
    /// `ctx:send` calls that were written (the `payloads` ceiling counts
    /// them, refused or not).
    attempts: u32,
    sent: u32,
    baselines: u32,
    refused: u32,
    reports: u32,
    findings: Vec<i64>,
    own: BTreeSet<FlowId>,
    baseline: Option<Arc<[CheckResponse]>>,
    ended: Option<JobEnded>,
    /// bn-3m6r: a send was skipped as `host-unreachable`.
    target_down: bool,
    /// bn-bgg0: `ctx:timing` probes admitted (against `TIMING_PROBES`).
    timing: u32,
    /// bn-2evr: the last `not-in-check` the run was answered with.
    last_refusal: Option<OpError>,
}

impl RunState {
    fn own(&mut self, flow: Option<FlowId>) {
        if let Some(flow) = flow
            && self.own.len() < MAX_OWN_FLOWS
        {
            self.own.insert(flow);
        }
    }
}

/// Every active call in flight, by Lua job id (ids are process-wide,
/// `crate::lua::next_job_id`).
static CALLS: LazyLock<Mutex<HashMap<JobId, Arc<Active>>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

fn calls() -> std::sync::MutexGuard<'static, HashMap<JobId, Arc<Active>>> {
    CALLS.lock().unwrap_or_else(PoisonError::into_inner)
}

fn active(job: JobId) -> Option<Arc<Active>> {
    calls().get(&job).cloned()
}

fn state(active: &Active) -> std::sync::MutexGuard<'_, RunState> {
    active.state.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Active calls in flight for the scan job `job` (0 once each
/// [`run_active`] of it returned).
#[must_use]
pub fn active_calls_of(job: crate::stop::JobId) -> usize {
    calls().values().filter(|a| a.run.job.id() == job).count()
}

/// bn-34w5: the `not-in-check` refusal of an active check's direct send.
///
/// `Some` when Lua job `job` runs an active check's `run(ctx)` and
/// `request` is neither one of the check context's own operations nor a
/// read; `None` otherwise (and for every other job).
///
/// An active check sends only through `ctx:send` and `ctx:timing`, which
/// the scan job counts against its budget, `--max-requests`, the payloads
/// ceiling, the pass and its `sent` count. A direct `t.http.send`,
/// `t.http.send_all`, `t.sessions.check`, `t.sessions.get` with values, or
/// `t.cmd` of anything but a built-in read-only command that sends nothing
/// (so never a script command, whose job would not be this call's) would
/// leave that count, so it is refused before it runs (`super::run`): it
/// sends nothing and costs no unit. The rule is the passive one
/// (`teapot_lua::check::not_a_read`); the check's own operations
/// (`OpRequest::Check`: `ctx:send`, `ctx:baseline`, `ctx:report`,
/// `ctx:timing`) and the `t.findings` reads pass. `ctx:differs` and
/// `ctx.point:with` run in the check state and yield nothing.
#[must_use]
pub fn refusal(engine: &EngineCtx, job: JobId, request: &OpRequest) -> Option<OpError> {
    if matches!(request, OpRequest::Check(_) | OpRequest::Findings(_)) {
        return None;
    }
    let call = active(job)?;
    // Only a `t.cmd` needs the list of read-only commands.
    let commands = if matches!(request, OpRequest::Cmd { .. }) {
        crate::checks::passive::read_only_commands(engine)
    } else {
        Arc::from(Vec::new())
    };
    let api = teapot_lua::check::not_a_read(request, &commands)?;
    let api = match request {
        OpRequest::Cmd { name, .. } => format!("t.cmd(\"{name}\")"),
        _ => api.to_owned(),
    };
    let error = not_in_check(&api);
    // bn-2evr: kept, so a run that ends on it uncaught is named by its reason.
    state(&call).last_refusal = Some(error.clone());
    Some(error)
}

/// The `not-in-check` error of `api` in an active check's run.
#[must_use]
pub fn not_in_check(api: &str) -> OpError {
    Reason::NotInCheck.error(
        format!(
            "{api} is refused in an active check: an active check sends only through ctx:send and ctx:timing, which the scan job counts against its budget, --max-requests, the payloads ceiling and the pass; a send or change of its own would not be counted, so nothing was sent"
        ),
        Some(
            "send with ctx:send(ctx.point:with(payload)) or measure with ctx:timing{...}, which the scan counts; reads (t.flows, t.findings, t.sessions.list, a read-only t.cmd) still work"
                .to_owned(),
        ),
    )
}

/// Takes the call out of the registry and cancels its Lua job, when
/// [`run_active`] returns or its future is dropped.
struct Registered<'a> {
    id: JobId,
    call: &'a Active,
    child: Option<super::super::ParentedJob>,
}

impl Drop for Registered<'_> {
    fn drop(&mut self) {
        // An operation can keep the Arc it looked up before removal. Close
        // admission under the same lock it uses to start a finding write.
        state(self.call).closed = true;
        calls().remove(&self.id);
    }
}

/// Runs one active check on one endpoint and point (module doc).
///
/// It registers the call, queues `run(ctx)` in the check state and waits
/// for it. Never fails: a refusal, an error and a
/// stop are in the outcome. When the future is dropped (the scan was
/// cancelled), the Lua job is cancelled with it.
pub async fn run_active(cx: &Cx, engine: &EngineCtx, run: ActiveRun) -> ActiveOutcome {
    let id = crate::lua::next_job_id();
    let call = ActiveCall {
        script: run.script.clone(),
        check: run.check.id.clone(),
        flow: Arc::clone(&run.target.flow),
        point: run.point.clone(),
        probe: run.probe.clone(),
        macro_target: run.target.macro_link.is_some(),
    };
    let caller = Caller {
        script: Some(run.script.clone()),
        depth: 0,
    };
    let registered = Arc::new(Active {
        run,
        state: Mutex::new(RunState::default()),
    });
    calls().insert(id, Arc::clone(&registered));
    let mut guard = Registered {
        id,
        call: &registered,
        child: None,
    };
    let (tx, mut rx) = oneshot::channel::<JobResult>();
    let job = Job {
        id,
        kind: JobKind::Active(Box::new(call)),
        caller,
        done: Box::new(move |result| {
            let _ = tx.send_blocking(result);
        }),
    };
    let result = match engine.lua.submit_in_job(registered.run.job.id(), job) {
        Err(error) => Err(error),
        Ok(child) => {
            guard.child = Some(child);
            rx.recv(cx).await.unwrap_or(Err(JobError::Cancelled))
        }
    };
    let submission_refused = guard.child.is_none();
    drop(guard);
    let mut st = state(&registered);
    // bn-2evr: Lua hands the host a raised table as its text only. A run that
    // ends on the error text of its own `not-in-check` ends as that refusal,
    // so the scan names its reason (a script's passive call does the same).
    let result = match (result, st.last_refusal.take()) {
        (Err(JobError::Script(e)), Some(refused))
            if e.kind == ErrorKind::Runtime && e.message.ends_with(&refused.message) =>
        {
            Err(JobError::Refused(refused))
        }
        (result, _) => result,
    };
    ActiveOutcome {
        lua_job: id,
        result,
        submission_refused,
        sent: st.sent,
        baselines: st.baselines,
        refused: st.refused,
        findings: std::mem::take(&mut st.findings),
        ended: st.ended.take(),
        target_down: st.target_down,
    }
}

// ---- The operations ---------------------------------------------------------------

/// Runs one `ctx` operation of Lua job `job`.
///
/// # Errors
///
/// [`OpError`]: the job is not an active call (`not-in-active-check`), the
/// scan job ended (its state word, exit 4), no baseline, a recorder
/// refusal (its word), the report limit.
pub async fn run(cx: &Cx, engine: &EngineCtx, job: JobId, op: CheckOp) -> OpResult {
    let Some(call) = active(job) else {
        return Err(not_in_active_check());
    };
    // A job that already ended: the check sent again after the error, so
    // its run ends here.
    let over = state(&call).ended.clone();
    if let Some(ended) = over {
        let error = ended_error(&ended);
        engine
            .lua
            .cancel_job_with(job, JobError::Refused(error.clone()));
        return Err(error);
    }
    let result = match op {
        CheckOp::Send(edit) => send(cx, engine, &call, &edit).await,
        CheckOp::Baseline => baseline(cx, engine, &call).await,
        CheckOp::Report(report) => report_one(cx, engine, &call, &report).await,
        // bn-bgg0: `CheckOp::Timing` (the exclusive timing lane).
        CheckOp::Timing(request) => Box::pin(timing(cx, engine, job, &call, &request)).await,
        _ => Err(OpError {
            code: 1,
            reason: "not-available".to_owned(),
            message: "this ctx operation is not available yet".to_owned(),
            fix: None,
        }),
    };
    if let Err(error) = &result {
        tracing::debug!(%job, reason = %error.reason, "ctx operation refused");
    }
    result
}

fn not_in_active_check() -> OpError {
    OpError {
        code: 1,
        reason: NOT_IN_ACTIVE_CHECK.to_owned(),
        message: "ctx operations work only in an active check's run, which a scan calls".to_owned(),
        fix: None,
    }
}

/// The error a script sees when the scan job is over.
fn ended_error(ended: &JobEnded) -> OpError {
    OpError {
        code: 4,
        reason: ended.state.as_str().to_owned(),
        message: format!(
            "the scan job {} has ended ({}); {}",
            ended.id, ended.reason, ended.message
        ),
        fix: None,
    }
}

fn response(value: CheckResponse) -> OpResult {
    Ok(OpValue::Check(CheckValue::Response(Box::new(value))))
}

async fn send(cx: &Cx, engine: &EngineCtx, call: &Active, edit: &PointEdit) -> OpResult {
    let run = &call.run;
    let Some(point) = &run.point else {
        state(call).refused += 1;
        return response(CheckResponse::refused(
            NO_POINT,
            "this run tests the endpoint as a whole: it has no point to write at",
        ));
    };
    let ceiling = run.check.payloads.of(run.profile);
    let spent = state(call).attempts >= ceiling;
    if spent {
        state(call).refused += 1;
        return response(CheckResponse::refused(
            PAYLOAD_CEILING,
            format!(
                "check {} declares {ceiling} payload sends a run in the {} profile; it sent them all (raise `payloads` in t.check.active)",
                run.check.id,
                profile_word(run.profile)
            ),
        ));
    }
    if let Some(refused) = macro_append(call, edit) {
        state(call).refused += 1;
        return response(refused);
    }
    let label = format!("scan {} at {}", run.check.id, point.id.as_str());
    if let Some(link) = &run.target.macro_link {
        // bn-3w0b: the request with the current values, the payload written
        // at the point of the same id (it wins over a value there).
        state(call).attempts += 1;
        let key = format!("check:{}:{}", run.check.id, point.id.as_str());
        let make = |target: &ActiveTarget| {
            let at = fresh_point(target, point)?;
            written(target, at, edit, &point.value)
        };
        let answer = Box::pin(via_link(
            cx,
            engine,
            call,
            link,
            &key,
            &make,
            label,
            Kind::Payload,
        ))
        .await;
        return answer.map(|r| OpValue::Check(CheckValue::Response(Box::new(r))));
    }
    let message = match written(&run.target, point, edit, &point.value) {
        Ok(message) => message,
        Err(refusal) => {
            state(call).refused += 1;
            return response(*refusal);
        }
    };
    state(call).attempts += 1;
    let answer = Box::pin(send_message(
        cx,
        engine,
        call,
        &run.target,
        message,
        label,
        Kind::Payload,
        None,
    ))
    .await;
    answer.map(|r| OpValue::Check(CheckValue::Response(Box::new(r))))
}

/// bn-3w0b: the reason of `ctx:timing` in a `--macro-each request` scan,
/// and of a reproduction it keeps whole: a single-use value cannot be
/// carried through the timing lane's repeated probes.
pub const MACRO_SINGLE_USE: &str = "macro-single-use";

/// bn-3w0b: one send to a `--macro` scan's endpoint through its link
/// (`crate::scan::fresh`): the request with the current values (`make`
/// writes the payload into it), and the expiry protocol: a control, and one
/// retry after the earlier steps ran again. A refusal `make` returns is the
/// answer (nothing sent).
#[allow(
    clippy::too_many_arguments,
    reason = "send_message's arguments, the link and the request's key"
)]
async fn via_link(
    cx: &Cx,
    engine: &EngineCtx,
    call: &Active,
    link: &crate::scan::fresh::MacroLink,
    key: &str,
    make: &(dyn Fn(&ActiveTarget) -> Result<Message, Box<CheckResponse>> + Sync),
    label: String,
    kind: Kind,
) -> Result<CheckResponse, OpError> {
    use crate::scan::fresh::{Next, Phase, class_of};
    let run = &call.run;
    let mut turn = link.turn(key);
    let mut first: Option<CheckResponse> = None;
    loop {
        let target = match link
            .target(cx, engine, &run.job, run.session.as_ref())
            .await
        {
            Ok(target) => target,
            Err(stop) => return Err(link_stopped(call, stop)),
        };
        let (message, kind) = match turn.phase() {
            Phase::Send => match make(&target) {
                Ok(message) => (message, kind),
                Err(refusal) => {
                    state(call).refused += 1;
                    return Ok(*refusal);
                }
            },
            Phase::Control => match target.original() {
                Some(message) => (message, Kind::Baseline),
                None => {
                    return Ok(first.take().unwrap_or_else(|| {
                        CheckResponse::refused(
                            NO_BASELINE,
                            "the endpoint's request cannot be rebuilt for a control",
                        )
                    }));
                }
            },
        };
        let r = Box::pin(send_message(
            cx,
            engine,
            call,
            &target,
            message,
            label.clone(),
            kind,
            None,
        ))
        .await?;
        let class = match r.class {
            ResponseClass::Answered => Some(class_of(r.status, false)),
            ResponseClass::Blocked => Some(class_of(r.status, true)),
            ResponseClass::Unknown | ResponseClass::Refused => None,
        };
        match turn.answered(class) {
            Next::Done => return Ok(r),
            Next::Control => first = Some(r),
            Next::Retry => {}
            Next::KeepFirst => return Ok(first.take().unwrap_or(r)),
        }
    }
}

/// bn-3w0b: the error a check sees when the macro link cannot give a
/// request: the job's end, or an earlier step that failed (the scan stops).
fn link_stopped(call: &Active, stop: crate::scan::fresh::LinkStop) -> OpError {
    match stop {
        crate::scan::fresh::LinkStop::Budget => OpError {
            code: 4,
            reason: "stage-budget".to_owned(),
            message: "the finding's request budget is spent".to_owned(),
            fix: None,
        },
        crate::scan::fresh::LinkStop::Ended(ended) => {
            let error = ended_error(&ended);
            state(call).ended = Some(ended);
            error
        }
        crate::scan::fresh::LinkStop::Failed(e) => OpError {
            code: 4,
            reason: e.reason().to_owned(),
            message: e.message().to_owned(),
            fix: None,
        },
    }
}

/// bn-10kc (review cr-wbzw8t round 6, the lead's rollback): an `append`
/// edit is refused on a macro step's endpoint. Every send there is built
/// from a fresh run of the macro, and nothing proves the fresh request is
/// the one the check read: the endpoint can drift (`/users/tea` becoming
/// `/orders/tea`), and a point id can name another parameter (a lossy or
/// overlong name, a path ordinal under a changed route). A plain edit
/// replaces the whole value, so a check that writes `value .. payload`
/// sends the value it validated; an append would extend a value it never
/// read. `ctx.macro` tells a script to do the former.
fn macro_append(call: &Active, edit: &PointEdit) -> Option<CheckResponse> {
    (edit.append && call.run.target.macro_link.is_some()).then(|| {
        CheckResponse::refused(
            MACRO_TARGET,
            "an append edit is refused on a macro step's endpoint, whose request is built anew \
             for every send (ctx.macro is true): write the value and the payload together; \
             nothing was sent",
        )
    })
}

/// bn-10kc (review cr-wbzw8t round 5): the point of `target` with the run
/// point's id, which every edit is written at. With a macro `target` is a
/// fresh build of the step; when it has no point of that id (the step's
/// request changed shape), nothing is written: falling back to the planned
/// point would write at its old position in a request where that position
/// is another parameter, and the answer would be credited to the run's
/// point. Every edit, plain or appended, is refused (`point-missing`).
fn fresh_point<'a>(
    target: &'a ActiveTarget,
    point: &Point,
) -> Result<&'a Point, Box<CheckResponse>> {
    target.point(point.id.as_str()).ok_or_else(|| {
        Box::new(CheckResponse::refused(
            POINT_MISSING,
            format!(
                "the request the macro built has no point {}: nothing was written or sent",
                point.id.as_str()
            ),
        ))
    })
}

/// The request with `edit` written at `point` (always from the original);
/// the refusal when the point cannot take it.
///
/// `captured` is the value of the run's point, the one the check read as
/// `ctx.point.value`. bn-10kc (review cr-wbzw8t round 4): an `append` edit
/// puts its tail after the value of `point`, and with a macro `point` is
/// the point of the same id in a fresh target whose value a macro step may
/// have bound anew (`--macro-each request`, an expiry retry). The check
/// decided on `captured` (active-sqli's grammar, say), so an append edit
/// is refused (`value-changed`) unless the value it extends is that value.
fn written(
    target: &ActiveTarget,
    point: &Point,
    edit: &PointEdit,
    captured: &str,
) -> Result<Message, Box<CheckResponse>> {
    if edit.append && point.value != captured {
        return Err(Box::new(CheckResponse::refused(
            VALUE_CHANGED,
            format!(
                "the payload goes after the value of point {}, and a macro step bound a value there other than the one the check read: nothing was sent",
                point.id.as_str()
            ),
        )));
    }
    if edit.document {
        if point.location != Location::Xml {
            return Err(Box::new(CheckResponse::refused(
                "not-xml",
                format!(
                    "the document edit is only available at an XML point, not {}",
                    point.location
                ),
            )));
        }
        let mut edits = EditList::new();
        if let Err(error) = edits.push(Edit::Body {
            content: WireBytes::from(edit.payload.clone()),
        }) {
            return Err(Box::new(CheckResponse::refused(
                "not-written",
                format!("the XML document edit was refused: {error}"),
            )));
        }
        let supplied = target.raw_body.as_deref().or_else(|| {
            let coded = target.request.headers.contains(b"content-encoding");
            (!coded && !target.body.is_empty()).then_some(target.body.as_slice())
        });
        let edited = match edits.apply(&target.request, supplied, &ApplyOptions::default()) {
            Ok(edited) => edited,
            Err(error) => {
                return Err(Box::new(CheckResponse::refused(
                    "not-written",
                    format!("the XML document edit was refused: {error}"),
                )));
            }
        };
        let body = edited.body().map(<[u8]>::to_vec);
        return Ok(Message::Request {
            request: Box::new(edited.request),
            body,
        });
    }
    let options = write::Options {
        jwt: edit.jwt,
        raw: false,
    };
    // bn-10kc: an `append` edit keeps the captured value as captured.
    let outcome = if edit.append {
        write::write_appended(&target.source(), point, &edit.payload, &options, None)
    } else {
        write::write(&target.source(), point, &edit.payload, &options, None)
    };
    let Some(edited) = outcome.edited else {
        let skip = outcome
            .report
            .skip
            .map_or("not-written", write::SkipReason::as_str);
        return Err(Box::new(CheckResponse::refused(
            skip,
            format!(
                "the payload cannot be written at point {}: {skip}",
                point.id.as_str()
            ),
        )));
    };
    let body = edited.body().map(<[u8]>::to_vec);
    Ok(Message::Request {
        request: Box::new(edited.request),
        body,
    })
}

/// bn-bgg0: a `ctx:timing` that measured nothing (data, no unit).
fn timing_refused(call: &Active, word: &str, message: String) -> OpResult {
    state(call).refused += 1;
    Ok(OpValue::Check(CheckValue::Timing(Box::new(
        TimingResult::refused(word, message),
    ))))
}

/// bn-bgg0: what a `ctx:timing` needs before it takes the lane.
struct TimingReady {
    /// The run's timing probes before this measurement.
    before: u32,
    /// What the run's timing allowance has left.
    left: u32,
    /// The control, then the two delays, written at the point.
    messages: Vec<Message>,
    /// The lane's and every probe's label.
    label: String,
}

/// bn-bgg0: every refusal a `ctx:timing` can meet before the lane (no
/// point, undeclared, no allowance left, a payload the point cannot take),
/// with nothing held and nothing sent.
fn timing_ready(
    call: &Active,
    target: &ActiveTarget,
    request: &TimingRequest,
) -> Result<TimingReady, OpResult> {
    let run = &call.run;
    let Some(point) = &run.point else {
        return Err(timing_refused(
            call,
            NO_POINT,
            "this run tests the endpoint as a whole: it has no point to write at".to_owned(),
        ));
    };
    if !run.check.timing {
        return Err(timing_refused(
            call,
            TIMING_NOT_DECLARED,
            format!(
                "check {} does not declare `timing = true` in t.check.active, so the scan's estimate counts no timing requests for it",
                run.check.id
            ),
        ));
    }
    let before = state(call).timing;
    let left = TIMING_PROBES.saturating_sub(before);
    if left < timing::BASE_PROBES {
        return Err(timing_refused(
            call,
            PAYLOAD_CEILING,
            format!(
                "check {}: a timing measurement needs {} requests and the run's timing allowance ({TIMING_PROBES}) has {left} left",
                run.check.id,
                timing::BASE_PROBES
            ),
        ));
    }
    // bn-36jp: the screen is a payload send: it needs one of the check's
    // declared payloads.
    let ceiling = run.check.payloads.of(run.profile);
    if request.screen && state(call).attempts >= ceiling {
        return Err(timing_refused(
            call,
            PAYLOAD_CEILING,
            format!(
                "check {}: a screened measurement sends its screen as a payload, and the run has sent the {ceiling} it declares in the {} profile (raise `payloads` in t.check.active)",
                run.check.id,
                profile_word(run.profile)
            ),
        ));
    }
    for edit in [&request.control, &request.delays[0].0, &request.delays[1].0] {
        if let Some(refused) = macro_append(call, edit) {
            return Err(timing_refused(
                call,
                MACRO_TARGET,
                refused.message.unwrap_or_default(),
            ));
        }
    }
    // Every payload is written before the lane is taken: a point that
    // cannot take one refuses with nothing held and nothing sent.
    let mut messages = Vec::with_capacity(3);
    let captured = point.value.as_str();
    let point = match fresh_point(target, point) {
        Ok(point) => point,
        Err(refusal) => {
            return Err(timing_refused(
                call,
                POINT_MISSING,
                refusal.message.unwrap_or_default(),
            ));
        }
    };
    for edit in [&request.control, &request.delays[0].0, &request.delays[1].0] {
        match written(target, point, edit, captured) {
            Ok(message) => messages.push(message),
            Err(refusal) => {
                let word = refusal.refused.unwrap_or_default();
                return Err(timing_refused(
                    call,
                    &word,
                    refusal.message.unwrap_or_default(),
                ));
            }
        }
    }
    Ok(TimingReady {
        before,
        left,
        messages,
        label: format!("timing {} at {}", run.check.id, point.id.as_str()),
    })
}

/// bn-3w0b: the target a `ctx:timing` measures: a macro step's values are
/// bound once before the lane (no control inside a measurement); with
/// `--macro-each request` a value is single-use and the lane's probes
/// cannot each carry a fresh one (refused as data, nothing sent).
async fn timing_target(
    cx: &Cx,
    engine: &EngineCtx,
    call: &Active,
) -> Result<Arc<ActiveTarget>, OpResult> {
    let run = &call.run;
    let Some(link) = &run.target.macro_link else {
        return Ok(Arc::clone(&run.target));
    };
    if link.each() == crate::macros::step::MacroEach::Request {
        return Err(timing_refused(
            call,
            MACRO_SINGLE_USE,
            "ctx:timing measures on one held lane, and --macro-each request needs the macro's earlier steps before every request; nothing was sent".to_owned(),
        ));
    }
    link.target(cx, engine, &run.job, run.session.as_ref())
        .await
        .map_err(|stop| Err(link_stopped(call, stop)))
}

/// bn-bgg0: `ctx:timing{...}` (module doc; the measurement is
/// `crate::scan::timing`). `job` is the Lua job (the round orders' seed).
async fn timing(
    cx: &Cx,
    engine: &EngineCtx,
    job: JobId,
    call: &Active,
    request: &TimingRequest,
) -> OpResult {
    let target = match Box::pin(timing_target(cx, engine, call)).await {
        Ok(target) => target,
        Err(refused) => return refused,
    };
    let TimingReady {
        before,
        left,
        messages,
        label,
    } = match timing_ready(call, &target, request) {
        Ok(ready) => ready,
        Err(refused) => return refused,
    };
    let delays = [request.delays[0].1, request.delays[1].1];
    let cap = engine.sessions.replay().settings().time.head;
    // bn-36jp: a screen is one more probe on the same hold.
    let hold = if request.screen {
        timing::screened_hold(delays, cap)
    } else {
        timing::hold_for(delays, cap)
    };
    let lane = match take_lane(cx, call, &target, &label, hold).await {
        Ok(lane) => lane,
        Err(ended_or_refused) => return ended_or_refused,
    };
    // bn-36jp: the screen, on the held lane. A fast answer lets the lane go
    // at once; a slow one goes on into the measurement with the lane still
    // held (never let go and taken again).
    if request.screen {
        let screen = Screen {
            lane: &lane,
            message: messages[1].clone(),
            delay: delays[0],
            cap,
        };
        if let Some(result) = Box::pin(screen.send(cx, engine, call, &target, &label)).await? {
            lane.release();
            return Ok(OpValue::Check(CheckValue::Timing(Box::new(result))));
        }
    }
    let mut measurement = Measurement::new(delays, timing::seed_of(job.0, before), left);
    let mut evidence: Vec<(CheckResponse, EvidenceRole)> = Vec::new();
    while let Some(probe) = measurement.next_probe() {
        let (message, asked, role) = match probe {
            Probe::Control => (
                messages[0].clone(),
                std::time::Duration::ZERO,
                EvidenceRole::Control,
            ),
            Probe::Delay(i) => (messages[1 + i].clone(), delays[i], EvidenceRole::Evidence),
        };
        let seen = lane.relayed_seen();
        state(call).timing += 1;
        let on = OnLane {
            lane: &lane,
            wait: timing::wait_for(asked, cap),
        };
        // An ended job returns here with `?`: the lane is dropped with it.
        let r = Box::pin(send_message(
            cx,
            engine,
            call,
            &target,
            message,
            label.clone(),
            Kind::Timing,
            Some(on),
        ))
        .await?;
        let disturbed = lane.relayed_seen() > seen;
        match r.class {
            ResponseClass::Answered => {
                measurement.record(r.elapsed, disturbed);
                evidence.push((r, role));
            }
            ResponseClass::Blocked => measurement.interrupt(Interrupted::Blocked),
            ResponseClass::Unknown => measurement.interrupt(Interrupted::NoAnswer),
            ResponseClass::Refused => {
                let word = r.refused.unwrap_or_default();
                measurement.interrupt(if word == crate::jobs::lanes::LANE_EXPIRED {
                    Interrupted::LaneExpired
                } else {
                    Interrupted::Refused(word)
                });
            }
        }
    }
    lane.release();
    let verdict = measurement.verdict();
    let confidence =
        (verdict.outcome == TimingOutcome::Confirmed).then_some(if verdict.tentative {
            Confidence::Tentative
        } else {
            Confidence::Firm
        });
    Ok(OpValue::Check(CheckValue::Timing(Box::new(TimingResult {
        verdict: verdict.outcome.as_str().to_owned(),
        reason: verdict.reason,
        message: verdict.message,
        confidence,
        detail: verdict.detail,
        evidence,
    }))))
}

/// The host's exclusive timing lane for `target`, held for `hold`: the
/// job's end as the error, a refusal as data.
async fn take_lane(
    cx: &Cx,
    call: &Active,
    target: &ActiveTarget,
    label: &str,
    hold: std::time::Duration,
) -> Result<TimingLane, OpResult> {
    let destination = &target.destination;
    let at = RequestTarget::new(
        destination.scheme.as_str(),
        destination.host.clone(),
        destination.port,
    );
    match call
        .run
        .job
        .timing_lane(cx, label.to_owned(), &at, hold)
        .await
    {
        Ok(lane) => Ok(lane),
        Err(AdmitError::Ended(ended)) => {
            let error = ended_error(&ended);
            state(call).ended = Some(ended);
            Err(Err(error))
        }
        Err(AdmitError::Skipped(skipped)) => {
            Err(timing_refused(call, skipped.reason, skipped.message))
        }
    }
}

/// bn-36jp: a `ctx:timing` screen: the first delay, once, on the held lane.
struct Screen<'a> {
    lane: &'a TimingLane,
    message: Message,
    delay: std::time::Duration,
    cap: std::time::Duration,
}

impl Screen<'_> {
    /// Sends the screen as a payload send (counted against the check's
    /// `payloads`): `None` when the point is a suspect and the measurement
    /// goes on, else the result the check gets. The job's end is the error.
    async fn send(
        self,
        cx: &Cx,
        engine: &EngineCtx,
        call: &Active,
        target: &ActiveTarget,
        label: &str,
    ) -> Result<Option<TimingResult>, OpError> {
        state(call).attempts += 1;
        let on = OnLane {
            lane: self.lane,
            wait: timing::wait_for(self.delay, self.cap),
        };
        let r = Box::pin(send_message(
            cx,
            engine,
            call,
            target,
            self.message,
            label.to_owned(),
            Kind::Payload,
            Some(on),
        ))
        .await?;
        Ok(timing::screen_passes(&r, self.delay))
    }
}

const fn profile_word(profile: Profile) -> &'static str {
    match profile {
        Profile::Quick => "quick",
        Profile::Standard => "standard",
        Profile::Thorough => "thorough",
    }
}

/// One admission and one send of `message` in the scan job: the response
/// object, or the job's end as an error.
/// What a send is, for the counts.
#[derive(Clone, Copy)]
enum Kind {
    Payload,
    Baseline,
    /// bn-bgg0: a `ctx:timing` probe (counted as a payload send).
    Timing,
}

/// bn-bgg0: a probe on a held timing lane, and how long it waits.
#[derive(Clone, Copy)]
struct OnLane<'a> {
    lane: &'a TimingLane,
    wait: std::time::Duration,
}

/// One admission for a check's send: through the job's gate, or (bn-bgg0)
/// on a held timing lane. The outer error is the job's end; the inner one
/// is a refusal the check sees as data.
async fn admit_one(
    cx: &Cx,
    call: &Active,
    label: &str,
    target: &RequestTarget,
    on_lane: Option<OnLane<'_>>,
) -> Result<Result<crate::jobs::Admission, CheckResponse>, OpError> {
    let job = &call.run.job;
    let admitted = match on_lane {
        None => job
            .admit(cx, label.to_owned(), target)
            .await
            .map_err(ProbeError::Admit),
        Some(on) => on.lane.admit(cx, label.to_owned()).await,
    };
    match admitted {
        Ok(a) => Ok(Ok(a)),
        Err(ProbeError::Admit(AdmitError::Ended(ended))) => {
            let error = ended_error(&ended);
            state(call).ended = Some(ended);
            Err(error)
        }
        Err(ProbeError::Admit(AdmitError::Skipped(skipped))) => {
            let mut st = state(call);
            st.refused += 1;
            st.target_down |= skipped.reason == crate::jobs::unreachable::HOST_UNREACHABLE;
            drop(st);
            Ok(Err(CheckResponse::refused(skipped.reason, skipped.message)))
        }
        // bn-bgg0: the lane ended: by a stop of the job (its end), or by
        // its hold's time (data: nothing was sent).
        Err(ProbeError::Lapsed(lapsed)) => {
            if let Some(ended) = ending_of(job, &lapsed.message) {
                let error = ended_error(&ended);
                state(call).ended = Some(ended);
                return Err(error);
            }
            Ok(Err(CheckResponse::refused(lapsed.reason, lapsed.message)))
        }
    }
}

/// The send itself: on a held timing lane, [`send_on_lane`]. Never
/// retried: the options leave `retry_unknown_once` off.
async fn deliver(
    cx: &Cx,
    engine: &EngineCtx,
    request: SessionRequest,
    on_lane: Option<OnLane<'_>>,
) -> Result<crate::sessions::SessionSent, SessionSendError> {
    // Boxed: a send's future is large (clippy large_futures).
    match on_lane {
        None => Box::pin(engine.sessions.send(cx, request)).await,
        Some(on) => Box::pin(send_on_lane(cx, &engine.sessions, request, on.wait)).await,
    }
}

/// bn-bgg0, bn-tte3: a timing probe's send through `sessions`. It waits at
/// most `wait` for its head and between body reads, and is cut
/// [`timing::GRACE`] later whatever the peer does (a body that drips for
/// ever).
///
/// The cut is in band (`SessionSend::with_deadline`, as `doctor --target`
/// cuts, bn-1968): the send's ticket is interrupted then, so the send
/// closes its connection and, once its flow has started, ends it
/// `interrupted`, tagged `deadline` and `outcome-unknown`, with what was
/// written. The send is never dropped mid-flight, so no flow is left live.
/// The waits before the request (the session's CSRF turn) end at the same
/// deadline, and no login or retry follows the answer, so the probe returns
/// by its wait plus the grace whatever holds the session. A cut before the
/// first byte is `SendError::Stopped` with the reason `deadline`: nothing
/// was sent.
///
/// # Errors
///
/// As `SessionSend::send`.
pub async fn send_on_lane<R: Resolve + 'static, D: Dial>(
    cx: &Cx,
    sessions: &SessionSend<R, D>,
    request: SessionRequest,
    wait: std::time::Duration,
) -> Result<crate::sessions::SessionSent, SessionSendError> {
    let cut = wait + timing::GRACE;
    let message = format!(
        "the timing probe was cut {} ms after it began (its wait and {} ms more)",
        cut.as_millis(),
        timing::GRACE.as_millis()
    );
    let sessions = sessions
        .with_response_timeout(wait)
        .with_deadline(cx.now() + cut, &message);
    Box::pin(sessions.send(cx, request)).await
}

/// bn-tte3: whether `error` is a send's own deadline ([`send_on_lane`]),
/// reached before its first byte.
fn cut_before_writing(error: &SessionSendError) -> bool {
    matches!(
        error,
        SessionSendError::Send(SendError::Stopped(interruption))
            if interruption.reason == StopReason::Deadline
    )
}

/// The job's end when a stop reached it (`None`: it goes on).
fn ending_of(job: &JobRef, message: &str) -> Option<JobEnded> {
    job.ending().map(|state| JobEnded {
        id: job.id().0,
        state,
        reason: "stopped".to_owned(),
        message: message.to_owned(),
    })
}

#[allow(
    clippy::too_many_arguments,
    reason = "the call, the target (bn-3w0b: a macro step's current build) and the send"
)]
async fn send_message(
    cx: &Cx,
    engine: &EngineCtx,
    call: &Active,
    target: &ActiveTarget,
    message: Message,
    label: String,
    kind: Kind,
    on_lane: Option<OnLane<'_>>,
) -> Result<CheckResponse, OpError> {
    let run = &call.run;
    let job = &run.job;
    let destination = &target.destination;
    let request_target = RequestTarget::new(
        destination.scheme.as_str(),
        destination.host.clone(),
        destination.port,
    );
    let admission = match admit_one(cx, call, &label, &request_target, on_lane).await? {
        Ok(admission) => admission,
        Err(refusal) => return Ok(refusal),
    };
    {
        let mut st = state(call);
        match kind {
            Kind::Payload | Kind::Timing => st.sent += 1,
            Kind::Baseline => st.baselines += 1,
        }
    }
    let mut send = Send::replay(message, destination.clone(), target.parent);
    send.origin = Origin::Scan;
    send.kind = WorkKind::Job;
    send.label = label;
    send.follow = 0;
    send.keep_answer = true;
    send.tags = vec![TAG.to_owned(), format!("check:{}", run.check.id)];
    send.job = Some(job.id());
    let mut options = SendOptions::default().in_job(job.clone());
    if !target.set_by_caller.is_empty() {
        options = options.set_by_caller(target.set_by_caller.iter().cloned());
    }
    let request = SessionRequest::new(send, run.session.clone()).with_options(options);
    // bn-3h1n: a timing probe's admission holds its host closed (even once
    // the lane has ended: `jobs::lanes`, "The timing lane" 5), so it is
    // settled only after the send's connection is closed: the send drops
    // its stream before it returns (bn-tte3: a probe cut at its wait too,
    // in band), and a cancelled run drops the send (the awaited future)
    // before `admission` (declared first). Keep that order.
    let delivered = deliver(cx, engine, request, on_lane).await;
    let answered = match delivered {
        Ok(answered) => answered,
        Err(error) => {
            let e = CommandError::from(&error);
            let what = format!("check {}", run.check.id);
            admission.refused(e.reason(), &what);
            state(call).refused += 1;
            if cut_before_writing(&error) {
                // bn-tte3: a timing probe whose deadline came before its
                // request was written (a wait for the session's CSRF turn,
                // the dial): nothing was sent, so it is settled as every
                // stop before the first byte is (refused, the host's turn
                // given back). The measurement reads it as no answer.
                let mut r = CheckResponse::refused(
                    e.reason(),
                    "the timing probe's deadline passed before its request was written; nothing was sent",
                );
                r.class = ResponseClass::Unknown;
                r.refused = None;
                return Ok(r);
            }
            if let Some(blocked) = error.blocked() {
                job.record_block(&request_target.host, Some(&blocked));
                let mut r = CheckResponse::refused(blocked.reason(), blocked.describe());
                r.class = ResponseClass::Blocked;
                r.blocked = Some(blocked.reason().to_owned());
                return Ok(r);
            }
            let reason = match &error {
                SessionSendError::Paused { .. } => "session-paused".to_owned(),
                _ => e.reason().to_owned(),
            };
            return Ok(CheckResponse::refused(reason, e.message().to_owned()));
        }
    };
    admission.sent();
    let blocked = answered.blocked().cloned();
    if !answered.job_block_accounted() {
        job.record_block(&request_target.host, blocked.as_ref());
    }
    // As `t.http.send`: the flow is readable (and evidence) once this
    // returns.
    engine.replay.committed().await;
    let Some(hop) = answered.replayed.hops.into_iter().next() else {
        job.error();
        let mut r = CheckResponse::refused("outcome-unknown", "the send recorded no hop");
        r.class = ResponseClass::Unknown;
        r.refused = None;
        return Ok(r);
    };
    state(call).own(hop.flow);
    hop_response(call, job, hop, blocked.as_ref())
}

/// What the check sees of a sent hop; the job's end when a stop cut it.
fn hop_response(
    call: &Active,
    job: &JobRef,
    hop: crate::replay::Hop,
    blocked: Option<&crate::challenge::Blocked>,
) -> Result<CheckResponse, OpError> {
    match &hop.outcome {
        Outcome::Complete => {}
        Outcome::Unknown { .. } => {
            job.error();
            let mut r = CheckResponse::refused(
                "outcome-unknown",
                format!(
                    "{} and no whole answer came; it is not sent again",
                    crate::replay::physical_emission_description(
                        "the request",
                        hop.sent_bytes,
                        hop.sent_bytes_known,
                    )
                ),
            );
            r.class = ResponseClass::Unknown;
            r.refused = None;
            r.flow = hop.flow;
            r.status = hop.status;
            return Ok(r);
        }
        Outcome::Stopped { .. } => {
            if let Some(ended) = job.ending().map(|state| JobEnded {
                id: job.id().0,
                state,
                reason: "stopped".to_owned(),
                message: "a stop cut the send in flight".to_owned(),
            }) {
                let error = ended_error(&ended);
                state(call).ended = Some(ended);
                return Err(error);
            }
            let mut r = CheckResponse::refused("stopped", "a stop cut the send in flight");
            r.class = ResponseClass::Unknown;
            r.refused = None;
            r.flow = hop.flow;
            return Ok(r);
        }
    }
    Ok(bounded_response(hop, blocked))
}

/// The response object of a whole hop, bounded (module doc).
fn bounded_response(
    hop: crate::replay::Hop,
    blocked: Option<&crate::challenge::Blocked>,
) -> CheckResponse {
    let answer = hop.answer.map(|a| *a);
    let headers = answer
        .as_ref()
        .and_then(|a| a.response.as_ref())
        .map_or_else(Headers::default, |r| {
            CheckResponse::bounded_headers(&r.headers)
        });
    let complete = answer
        .as_ref()
        .is_none_or(|a| a.response_complete == Completeness::Complete);
    let full_headers = answer
        .as_ref()
        .and_then(|a| a.response.as_ref())
        .map_or_else(Headers::default, |r| r.headers.clone());
    let wire = answer.and_then(|a| a.response_body).unwrap_or_default();
    let (body, cut) = decoded(&full_headers, &wire);
    CheckResponse {
        class: if blocked.is_some() {
            ResponseClass::Blocked
        } else {
            ResponseClass::Answered
        },
        status: hop.status,
        headers,
        body,
        length: hop.length.unwrap_or(wire.len() as u64),
        truncated: cut || !complete,
        elapsed: hop.elapsed,
        blocked: blocked.map(|b| match b {
            crate::challenge::Blocked::Challenge { vendor, signature } => {
                format!("{vendor}/{signature}")
            }
            crate::challenge::Blocked::EgressBlocked => b.reason().to_owned(),
        }),
        flow: hop.flow,
        refused: None,
        message: None,
    }
}

/// The body content-decoded and cut at [`MAX_BODY`]; true when cut.
fn decoded(headers: &Headers, wire: &[u8]) -> (Vec<u8>, bool) {
    let limits = DecodeLimits {
        max_output: MAX_BODY,
        ..DecodeLimits::default()
    };
    match decode_body(headers, wire, &limits) {
        Ok(d) if !d.codings.is_empty() => {
            let cut = !d.is_complete();
            (d.data, cut)
        }
        _ => {
            let kept = wire.get(..MAX_BODY).unwrap_or(wire);
            (kept.to_vec(), kept.len() < wire.len())
        }
    }
}

async fn baseline(cx: &Cx, engine: &EngineCtx, call: &Active) -> OpResult {
    let run = &call.run;
    if let Some(given) = &run.baseline {
        let mut st = state(call);
        for flow in &given.flows {
            st.own(Some(*flow));
        }
        drop(st);
        return Ok(OpValue::Check(CheckValue::Given(given.clone())));
    }
    let cached = state(call).baseline.clone();
    if let Some(samples) = cached {
        return Ok(OpValue::Check(CheckValue::Baseline(samples.to_vec())));
    }
    let wanted = run.check.baselines;
    if wanted == 0 {
        return Err(OpError {
            code: 1,
            reason: NO_BASELINE.to_owned(),
            message: format!(
                "the scan gave check {} no baseline here, and it declares no baseline requests (set `baselines` in t.check.active)",
                run.check.id
            ),
            fix: None,
        });
    }
    let Some(message) = run.target.original() else {
        return Err(OpError {
            code: 1,
            reason: NO_BASELINE.to_owned(),
            message: "the endpoint's request cannot be rebuilt for a baseline".to_owned(),
            fix: None,
        });
    };
    let mut samples = Vec::new();
    for _ in 0..wanted {
        let label = format!("scan {} baseline", run.check.id);
        let r = if let Some(link) = &run.target.macro_link {
            // bn-3w0b: the unmodified step with the current values.
            let key = format!("baseline:{}", run.check.id);
            let make = |target: &ActiveTarget| {
                target.original().ok_or_else(|| {
                    Box::new(CheckResponse::refused(
                        NO_BASELINE,
                        "the endpoint's request cannot be rebuilt for a baseline",
                    ))
                })
            };
            Box::pin(via_link(
                cx,
                engine,
                call,
                link,
                &key,
                &make,
                label,
                Kind::Baseline,
            ))
            .await?
        } else {
            Box::pin(send_message(
                cx,
                engine,
                call,
                &run.target,
                message.clone(),
                label,
                Kind::Baseline,
                None,
            ))
            .await?
        };
        if matches!(r.class, ResponseClass::Answered | ResponseClass::Blocked) {
            samples.push(r);
        }
    }
    if samples.is_empty() {
        return Err(OpError {
            code: 1,
            reason: NO_BASELINE.to_owned(),
            message: "no baseline request got an answer".to_owned(),
            fix: None,
        });
    }
    let samples: Arc<[CheckResponse]> = samples.into();
    state(call).baseline = Some(Arc::clone(&samples));
    Ok(OpValue::Check(CheckValue::Baseline(samples.to_vec())))
}

/// What `ctx:report` records under (bn-89xq).
fn info_of(check: &CheckReg) -> CheckInfo {
    CheckInfo {
        id: check.id.clone(),
        title: check.title.clone(),
        description: check.description.clone().unwrap_or_default(),
        remediation: check.remediation.clone().unwrap_or_default(),
        severity: check.severity,
        confidence: check.confidence,
        source: FindingSource::Active,
    }
}

async fn report_one(
    cx: &Cx,
    engine: &EngineCtx,
    call: &Active,
    report: &ReportRequest,
) -> OpResult {
    let run = &call.run;
    #[cfg(feature = "test-hooks")]
    let pause = engine.findings.pause_before_report_admission();
    let admission = admit_report(call, report);
    #[cfg(feature = "test-hooks")]
    if let Some(pause) = pause {
        pause.report_admission(admission.is_ok());
    }
    let (evidence, write) = admission?;
    let mut out = CheckReport::new(run.target.endpoint.clone());
    out.point = run.point.as_ref().map(|p| {
        let mut point = point_ref(p);
        // bn-1455: a run that reports several things at one point names each.
        if let Some(name) = &report.point {
            point.id = format!("{}#{name}", point.id);
        }
        point
    });
    out.severity = report.severity;
    out.confidence = Some(report.confidence);
    out.title.clone_from(&report.title);
    out.detail = report.detail.clone();
    out.evidence = evidence;
    out.session = run.job.session().map(str::to_owned);
    out.job = Some(run.job.id().0);
    out.tested = Some(TestKind::Scanned);
    // bn-1b46: the run's sink hears the id from the store writer the moment
    // the row is committed, so a cancel between the commit and this return
    // cannot lose it (the sink is not called from here).
    let recorded = engine
        .findings
        .record_started(cx, &info_of(&run.check), out, write)
        .await;
    match recorded {
        Ok(outcome) => {
            state(call).findings.push(outcome.recorded.id);
            Ok(OpValue::Check(CheckValue::Reported {
                finding: outcome.recorded.id,
                new: outcome.recorded.new,
            }))
        }
        Err(error) => Err(OpError {
            code: if error.reason() == "invalid" { 1 } else { 4 },
            reason: error.reason().to_owned(),
            message: format!("ctx:report: {error}"),
            fix: None,
        }),
    }
}

/// Admits a report against [`MAX_REPORTS`] and starts its write lifecycle
/// before deregistration can let the scheduler check for pending writes.
/// Evidence is limited to flows this run sent or was given.
fn admit_report(
    call: &Active,
    report: &ReportRequest,
) -> Result<(Vec<Evidence>, Option<FindingWrite>), OpError> {
    let run = &call.run;
    let mut st = state(call);
    if st.closed {
        drop(st);
        return Err(not_in_active_check());
    }
    if st.reports >= MAX_REPORTS {
        drop(st);
        return Err(OpError {
            code: 1,
            reason: REPORT_LIMIT.to_owned(),
            message: format!(
                "check {} reported {MAX_REPORTS} times in one run; a run reports at most that many",
                run.check.id
            ),
            fix: None,
        });
    }
    st.reports += 1;
    let evidence: Vec<Evidence> = report
        .evidence
        .iter()
        .filter(|e| st.own.contains(&e.flow))
        .map(|e| Evidence {
            flow: Some(e.flow),
            role: e.role,
            note: serde_json::json!({}),
        })
        .collect();
    let write = run.on_finding.clone().map(OnFinding::begin);
    drop(st);
    Ok((evidence, write))
}

#[cfg(test)]
mod tests {
    use super::*;
    use teapot_core::flow::Body;

    /// A target as a macro step builds it, at `target`.
    fn step(target: &str) -> ActiveTarget {
        use teapot_core::flow::connection::Scheme;
        use teapot_core::flow::{
            Annotations, ConnectionFacts, Flow, FlowState, HttpVersion, Origin, Provenance,
            RequestLine, Timing,
        };
        let timing: Timing = serde_json::from_str(
            r#"{"start":"2026-11-19T10:00:00Z","headers_done":null,"body_done":null}"#,
        )
        .expect("timing");
        let destination = Destination {
            scheme: Scheme::Http,
            host: "shop.example".to_owned(),
            port: 80,
        };
        let request = Request {
            line: Some(RequestLine {
                method: "GET".into(),
                target: target.into(),
                version: HttpVersion::Http11,
            }),
            headers: Headers::default(),
            body: Some(Body::complete_bytes(Vec::new())),
            trailers: None,
            raw_head: WireBytes::default(),
            anomalies: vec![],
            timing,
        };
        let flow = Arc::new(FlowSnapshot {
            flow: Flow {
                http_version: None,
                h2_stream: None,
                id: FlowId(1),
                state: FlowState::Complete,
                origin: Origin::Proxy,
                parent: None,
                provenance: Provenance::Relayed,
                destination: Some(destination.clone()),
                connection: ConnectionFacts::default(),
                request: request.clone(),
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
        });
        ActiveTarget::of_macro_step(
            request,
            None,
            destination,
            flow,
            &points::Options::default(),
        )
        .expect("target")
    }

    fn append(tail: &str) -> PointEdit {
        PointEdit {
            payload: tail.as_bytes().to_vec(),
            jwt: false,
            document: false,
            append: true,
        }
    }

    /// bn-10kc (review cr-wbzw8t round 4): with a macro, every send is
    /// written into a fresh build of the step (`send`'s `make`, which
    /// `via_link` calls again for an expiry retry), at the point of the same
    /// id. When a macro step bound that point to another value than the one
    /// the check read and validated (here a quote), no append edit is
    /// written, so nothing is sent: the probes of sqli.error,
    /// sqli.driver-error and sqli.boolean all refuse `value-changed`. The
    /// value the check read still takes them, and a plain edit (which does
    /// not extend the value) is unaffected.
    #[test]
    fn an_append_edit_refuses_a_value_a_macro_bound_anew() {
        let planned = step("/s?q=tea&n=1");
        let captured = planned.point("p1:query:q").expect("q").value.clone();
        let fresh = step("/s?q=te'a&n=1");
        let at = fresh.point("p1:query:q").expect("q");
        let tails = [
            "",
            "''",
            "'",
            "')",
            "' AND '1'='1",
            "' AND '1'='2",
            "%' AND 1=1 AND '%'='",
        ];
        for tail in tails {
            let refused = written(&fresh, at, &append(tail), &captured).expect_err(tail);
            assert_eq!(refused.refused.as_deref(), Some(VALUE_CHANGED), "{tail}");
            let same = planned.point("p1:query:q").expect("q");
            assert!(
                written(&planned, same, &append(tail), &captured).is_ok(),
                "{tail}"
            );
        }
        let plain = PointEdit {
            append: false,
            ..append("x")
        };
        assert!(written(&fresh, at, &plain, &captured).is_ok());
    }

    /// Review cr-wbzw8t round 5: a fresh build whose request has no point
    /// of the run point's id, but the same value at the old position (a
    /// query or form parameter renamed, a path or multipart field moved),
    /// takes no edit at all: the planned point is never written at in its
    /// place. This is the send path's `make` and the timing path's point.
    #[test]
    fn a_fresh_request_without_the_point_takes_no_edit() {
        let form = |name: &str| {
            let mut t = step("/f");
            let body = format!("{name}=tea&n=1").into_bytes();
            t.request
                .headers
                .push("Content-Type", "application/x-www-form-urlencoded");
            t.request.body = Some(Body::complete_bytes(body.clone()));
            t.points = points::points(&t.request, &body, &points::Options::default()).into();
            t.body = body;
            t
        };
        let multipart = |name: &str| {
            let mut t = step("/m");
            let body = format!(
                "--B\r\nContent-Disposition: form-data; name=\"{name}\"\r\n\r\ntea\r\n--B--\r\n"
            )
            .into_bytes();
            t.request
                .headers
                .push("Content-Type", "multipart/form-data; boundary=B");
            t.request.body = Some(Body::complete_bytes(body.clone()));
            t.points = points::points(&t.request, &body, &points::Options::default()).into();
            t.body = body;
            t
        };
        let cases = [
            (step("/s?q=tea&n=1"), step("/s?x=tea&n=1"), "p1:query:q"),
            (form("q"), form("x"), "p1:form:q"),
            (step("/a/tea"), step("/tea"), "p1:path:2"),
            (multipart("q"), multipart("x"), "p1:multipart:q"),
        ];
        for (planned, fresh, id) in cases {
            let point = planned
                .point(id)
                .unwrap_or_else(|| panic!("{id} in {:?}", planned.points));
            assert!(fresh.point(id).is_none(), "{id}");
            let refused = fresh_point(&fresh, point).expect_err(id);
            assert_eq!(refused.refused.as_deref(), Some(POINT_MISSING), "{id}");
            assert!(fresh_point(&planned, point).is_ok(), "{id}");
        }
    }

    #[test]
    fn a_body_is_cut_at_the_bound() {
        let wire = vec![b'a'; MAX_BODY + 10];
        let (body, cut) = decoded(&Headers::default(), &wire);
        assert_eq!(body.len(), MAX_BODY);
        assert!(cut);
        let (body, cut) = decoded(&Headers::default(), b"short");
        assert_eq!(body, b"short");
        assert!(!cut);
    }
}
