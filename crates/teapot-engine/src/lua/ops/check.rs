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
//! - `ctx:readback{...}` (bn-3bhm): a second-order check's read-back. The
//!   pages are chosen here ([`readback`], `crate::scan::readback`): each
//!   same-origin redirect target of the run's own submissions, then the
//!   GET pages of the endpoint's origin that history knows, none whose
//!   target carries the run's marker, each a fresh GET in the
//!   submissions' scope (`readback_get`), at most
//!   `READBACK_PER_RUN` a run and the scan's cap. Each page is a GET sent as
//!   `ctx:send` sends (admitted in the job, the session sender), counted in
//!   [`ActiveOutcome::readbacks`]; only a whole `200` answer is read and
//!   given to the check; a page known and not read is counted in
//!   [`ActiveOutcome::unread`], and so is every known page of a stored
//!   check that sent and never read back (at least 1), and a read-back
//!   that read no page whole (at least 1, even with no page to read). The
//!   scan writes both in the run's `endpoint_tests` row, and a row with
//!   `unread` above 0 is never a clean evaluation.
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

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::{Arc, LazyLock, Mutex, PoisonError};

use asupersync::Cx;
use asupersync::channel::oneshot;
use serde_json::Value;
use teapot_api::registry::CommandError;
use teapot_core::decode::{Limits as DecodeLimits, decode_body};
use teapot_core::edit::{ApplyOptions, Edit, EditList, JsonPath, Segment};
use teapot_core::findings::{
    Confidence, Endpoint, Evidence, EvidenceRole, FindingSource, TestKind,
};
use teapot_core::flow::body::Completeness;
use teapot_core::flow::{Destination, FlowId, Headers, Origin, Request, WireBytes};
use teapot_core::points::{self, Address, Location, Point, write};
use teapot_core::scan::{Profile, READBACK_PER_RUN};
use teapot_core::scope::OutOfScope;
use teapot_core::session::SessionRef;
use teapot_core::shape::{Input, Shape};
use teapot_lua::api::check::CheckReg;
use teapot_lua::api::check_ctx::{
    ActiveCall, CheckOp, CheckResponse, CheckValue, GivenBaseline, MAX_BODY, MAX_REPORTS,
    NONCE_LETTERS, OobResult, PointEdit, ReadPage, ReadbackRequest, ReadbackResult, ReportRequest,
    ResponseClass, TIMING_PROBES, TimingRequest, TimingResult,
};
use teapot_lua::error::{ErrorKind, Reason};
use teapot_lua::handoff::{BodyState, FlowSnapshot};
use teapot_lua::ops::{
    Caller, Job, JobError, JobId, JobKind, JobResult, OpError, OpRequest, OpResult, OpValue,
};

use crate::challenge::{Blocked, HostStop};
use crate::engine::EngineCtx;
use crate::findings::{CheckInfo, CheckReport, FindingWrite, point_ref};
use crate::jobs::{AdmitError, JobEnded, JobRef, ProbeError, RequestTarget, TimingLane};
use crate::replay::{Message, Outcome, Send, SendError};
use crate::scan::run::{Loss, Why};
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

/// bn-10kc, bn-1899: the reasons of an edit a macro step's fresh request
/// cannot take at the run's point (`fresh_point`,
/// `crate::scan::fresh::same_point`).
pub use crate::scan::fresh::{ENDPOINT_CHANGED, POINT_CHANGED, POINT_MISSING};

/// bn-10kc: the reason of an `append` edit whose point a macro step bound
/// to a value other than the one the check read (`written`).
pub const VALUE_CHANGED: &str = "value-changed";

/// bn-bgg0: the reason of `ctx:timing` from a check that does not declare
/// `timing = true` (the scan's estimate counts no timing for it).
pub const TIMING_NOT_DECLARED: &str = "timing-not-declared";

/// bn-3bhm: the reason of `ctx:readback` from a check that does not declare
/// `stored = true`.
pub const READBACK_NOT_DECLARED: &str = "readback-not-declared";

/// bn-3bhm: the reason of a second `ctx:readback` in one run.
pub const READBACK_ONCE: &str = "readback-once";

/// bn-3bhm: the reason of `ctx:readback` on a `--macro` scan: the pages of
/// history would not carry the values the macro bound.
pub const READBACK_MACRO: &str = "macro-target";

// ---- What a scan hands over -------------------------------------------------------

/// One endpoint's request, ready for writes: shared by every point and
/// check the scan runs on it.
#[derive(Clone)]
pub struct ActiveTarget {
    /// The base flow, with its bodies (`ctx.flow`).
    pub flow: Arc<FlowSnapshot>,
    /// Its request as a new send starts from it
    /// ([`crate::replay::replay_source`]).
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
    pub set_by_caller: teapot_core::session::csrf::CallerSet,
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
        // bn-2phr: every probe is a new send from the stored flow, so it
        // starts from the replay source (a clearance flow's captured
        // identity is not sent again).
        let request =
            crate::replay::replay_source(&flow.flow).map_err(|_| TargetError::BodyNotKept)?;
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
            set_by_caller: teapot_core::session::csrf::CallerSet::default(),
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
            set_by_caller: teapot_core::session::csrf::CallerSet::default(),
            macro_link: None,
        })
    }

    /// The point with `id` in this target (a fresh build of a macro step
    /// has the planned points under the same ids).
    #[must_use]
    pub fn point(&self, id: &str) -> Option<&Point> {
        self.points.iter().find(|p| p.id.as_str() == id)
    }

    /// bn-3w0b: the request with `value` written at `point`, one of this
    /// target's points (a reproduction's payload carried into a fresh
    /// build, at the point `crate::scan::fresh::same_point` proved the
    /// finding's); `None` when it cannot take the value.
    #[must_use]
    pub fn with_value(&self, point: &Point, value: &[u8]) -> Option<(Request, Option<Vec<u8>>)> {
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
        self.edited(&EditList::new()).ok()
    }

    /// The request with `edits` applied to it as captured; the edit list's
    /// refusal as text.
    fn edited(&self, edits: &EditList) -> Result<Message, String> {
        let supplied = self.raw_body.as_deref().or_else(|| {
            let coded = self.request.headers.contains(b"content-encoding");
            (!coded && !self.body.is_empty()).then_some(self.body.as_slice())
        });
        let edited = edits
            .apply(&self.request, supplied, &ApplyOptions::default())
            .map_err(|e| e.to_string())?;
        let body = edited.body().map(<[u8]>::to_vec);
        Ok(Message::Request {
            request: Box::new(edited.request),
            body,
        })
    }

    /// bn-76hd: a blind run's path-fetch control: the request as captured
    /// (every point, the run's included, holding its captured value) with
    /// `control` written as every payload of the run carries it
    /// ([`with_control`] at `point`).
    fn path_control(
        &self,
        point: &Point,
        control: &OobResult,
    ) -> Result<Message, Box<CheckResponse>> {
        let refused = |why: String| {
            Box::new(CheckResponse::refused(
                CONTROL_UNSENT,
                format!("the path-fetch control could not be written: {why}"),
            ))
        };
        let message = self.edited(&EditList::new()).map_err(refused)?;
        with_control(message, point, control).map_err(refused)
    }
}

/// bn-76hd (review th-366m2l): `message` with the control label's names
/// ([`crate::oob_blind::control_params`]) written in the carrier of `point`
/// where no application acts on them, and in the query (`crate::oob_blind`
/// module docs, "Sends"): one rule per carrier, in this one place. A
/// carrier with no such place refuses, with why: the payload then does not
/// go.
fn with_control(message: Message, point: &Point, control: &OobResult) -> Result<Message, String> {
    let Message::Request { request, body } = message else {
        return Err("a raw request has no place for it".to_owned());
    };
    let params = crate::oob_blind::control_params(control);
    let mut edits = EditList::new();
    let mut push = |edit: Edit| edits.push(edit).map_err(|e| e.to_string());
    for (name, value) in &params {
        push(Edit::Query {
            name: name.clone(),
            value: value.clone(),
        })?;
    }
    let (location, address) = carrier(point);
    match location {
        // The query copy is the slot; a path has no other (docs/oob.md).
        Location::Query | Location::Path => {}
        Location::Form => {
            for (name, value) in &params {
                push(Edit::Form {
                    name: name.clone(),
                    value: value.clone(),
                })?;
            }
        }
        Location::Cookie => {
            for (name, value) in &params {
                push(Edit::Cookie {
                    name: name.clone(),
                    value: value.clone(),
                })?;
            }
        }
        Location::Header => {
            for (name, value) in &params {
                push(Edit::Header {
                    name: crate::oob_blind::control_header(name),
                    value: Some(value.clone()),
                })?;
            }
        }
        Location::Json => {
            let Address::Json { path } = address else {
                return Err("a JSON point without its path".to_owned());
            };
            let object = object_of(path).ok_or("the JSON value is in no object")?;
            for (name, value) in &params {
                let mut segments = object.segments().to_vec();
                segments.push(Segment::Key(name.clone()));
                push(Edit::JsonAdd {
                    path: JsonPath::new(segments),
                    value: Value::String(value.clone()),
                })?;
            }
        }
        Location::Xml | Location::Multipart => {
            if request.headers.contains(b"content-encoding") {
                return Err("the body is coded".to_owned());
            }
            let current = body.as_deref().unwrap_or_default();
            let content = if location == Location::Xml {
                xml_with_comment(current, &params)?
            } else {
                multipart_with_parts(&request, current, &params)?
            };
            push(Edit::Body {
                content: WireBytes::from(content),
            })?;
        }
        // A location with no rule here (a nested value whose outer one is
        // not known) has no place: refused.
        other => return Err(format!("a {other} point has no place for it")),
    }
    let edited = edits
        .apply(&request, body.as_deref(), &ApplyOptions::default())
        .map_err(|e| e.to_string())?;
    let body = edited.body().map(<[u8]>::to_vec);
    Ok(Message::Request {
        request: Box::new(edited.request),
        body,
    })
}

/// bn-76hd: where a point's value travels: its location and address, or
/// for a value inside another value, the outermost one's.
fn carrier(point: &Point) -> (Location, &Address) {
    let (mut location, mut address) = (point.location, &point.address);
    while let Address::Nested { outer, .. } = address {
        location = outer.location;
        address = &outer.address;
    }
    (location, address)
}

/// bn-76hd: the path of the object that holds the JSON value at `path`
/// (through any arrays it is in); `None` when no object holds it.
fn object_of(path: &JsonPath) -> Option<JsonPath> {
    let mut segments = path.segments().to_vec();
    while let Some(last) = segments.pop() {
        if matches!(last, Segment::Key(_)) {
            return Some(JsonPath::new(segments));
        }
    }
    None
}

/// bn-76hd: an XML document with a comment after it that holds `params`
/// (`name=value`, space-separated): after the root element, where a parser
/// keeps it out of every element. A value a comment cannot hold refuses.
fn xml_with_comment(body: &[u8], params: &[(String, String)]) -> Result<Vec<u8>, String> {
    let mut text = String::new();
    for (name, value) in params {
        if value.contains("--") || value.ends_with('-') || value.chars().any(char::is_control) {
            return Err(format!("an XML comment cannot hold {name}"));
        }
        text.push(' ');
        text.push_str(name);
        text.push('=');
        text.push_str(value);
    }
    let mut out = body.to_vec();
    out.extend_from_slice(format!("\n<!--{text} -->").as_bytes());
    Ok(out)
}

/// bn-76hd: a `multipart/form-data` body with one more part per `params`
/// before its close delimiter. A body whose type or framing is not the
/// strict one refuses.
fn multipart_with_parts(
    request: &Request,
    body: &[u8],
    params: &[(String, String)],
) -> Result<Vec<u8>, String> {
    let not = || "the multipart body has no strict boundary".to_owned();
    let content_type = request
        .headers
        .get(b"content-type")
        .and_then(|v| std::str::from_utf8(v).ok())
        .ok_or_else(not)?;
    let boundary =
        teapot_core::multipart::strict_multipart_boundary(content_type).map_err(|_| not())?;
    let framed = teapot_core::multipart::frame(body, &boundary, usize::MAX);
    let (Some((close, _)), true) = (framed.close, framed.whole()) else {
        return Err(not());
    };
    let mut parts = Vec::new();
    for (name, value) in params {
        parts.extend_from_slice(
            format!(
                "--{boundary}\r\nContent-Disposition: form-data; name=\"{name}\"\r\n\r\n{value}\r\n"
            )
            .as_bytes(),
        );
    }
    let mut out = body.to_vec();
    out.splice(close..close, parts);
    Ok(out)
}

/// bn-76hd: a payload that carries a blind run's label is refused when the
/// run's path-fetch control was not sent and recorded first.
pub const CONTROL_UNSENT: &str = "oob-control-unsent";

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
    /// bn-3bhm: the pages the scan's second-order checks read back, and
    /// the scan's cap (`ctx:readback`); `None` for a scan without them.
    pub readback: Option<Arc<crate::scan::readback::ReadbackSet>>,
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
    /// bn-2dm1e, bn-34b72, bn-3hyqs: what the run asked for and did not get, one
    /// for each reason and vendor.
    pub lost: Vec<Loss>,
    /// bn-3bhm: read-back pages admitted (`ctx:readback`).
    pub readbacks: u32,
    /// bn-3bhm: read-back pages known and not read: a run with any is not
    /// a clean evaluation.
    pub unread: u32,
    /// bn-3bhm: why pages the sender refused are unread (`reason: words`),
    /// at most [`MAX_UNREAD_REASONS`], each once.
    pub unread_reasons: Vec<String>,
    /// bn-283t: what a blind check's `ctx:oob` did; `None` when the run
    /// never called it.
    pub oob: Option<RunOob>,
}

/// bn-283t: one run's label (`ctx:oob`) and the sends that carried it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RunOob {
    /// The label.
    pub label: Option<String>,
    /// bn-76hd: the label and its path-fetch control.
    pub labels: Option<Arc<crate::oob_blind::Labels>>,
    /// Why there is none (the run is unevaluated).
    pub refused: Option<String>,
    /// bn-76hd: the control was sent and recorded.
    pub control_sent: bool,
    /// bn-76hd: why the control was not sent: every payload that carries
    /// the label is then refused.
    pub control_refused: Option<String>,
    /// Sends that carried it, recorded.
    pub sends: u32,
    /// Sends that carried it and could not be recorded (no flow, or the
    /// store refused): a callback of theirs cannot become a finding, so the
    /// run is unevaluated.
    pub unrecorded: u32,
}

/// bn-3bhm: the most distinct reasons a run keeps for unread pages.
pub const MAX_UNREAD_REASONS: usize = 8;

/// bn-3bhm: why the read-back answer `r` is unread, when the sender says:
/// blocked or challenged (no solve runs for a read-back), else its refusal.
fn unread_reason(r: &CheckResponse) -> Option<String> {
    let message = r.message.as_deref().unwrap_or("");
    if r.class == ResponseClass::Blocked {
        let what = r
            .blocked
            .as_deref()
            .or(r.refused.as_deref())
            .unwrap_or("blocked");
        return Some(format!(
            "{}: the read-back was answered {what}; no challenge solve or retry runs for a read-back, so the page is unread",
            crate::scan::readback::CHALLENGED
        ));
    }
    r.refused
        .as_ref()
        .map(|reason| format!("{reason}: {message}"))
}

/// Keep `why` in `reasons`, once, up to [`MAX_UNREAD_REASONS`].
fn note_reason(reasons: &mut Vec<String>, why: String) {
    if reasons.len() < MAX_UNREAD_REASONS && !reasons.contains(&why) {
        reasons.push(why);
    }
}

// ---- The calls in flight ----------------------------------------------------------

/// One registered call.
struct Active {
    run: ActiveRun,
    /// bn-3bhm: the run's marker letters ([`ActiveCall::nonce`]): a
    /// read-back target that carries them is never read.
    nonce: String,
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
    /// bn-2dm1e, bn-34b72: what the run asked for and did not get.
    lost: Vec<Loss>,
    /// bn-3hyqs: what it asked for and has no answer to yet
    /// ([`RunState::asked`]).
    unanswered: BTreeMap<Asked, Unanswered>,
    /// `ctx:timing` measurements begun.
    measurements: u32,
    /// bn-bgg0: `ctx:timing` probes admitted (against `TIMING_PROBES`).
    timing: u32,
    /// bn-2evr: the last `not-in-check` the run was answered with.
    last_refusal: Option<OpError>,
    /// bn-3bhm: `ctx:readback` was called.
    readback_done: bool,
    /// bn-3bhm: read-back pages admitted.
    readbacks: u32,
    /// bn-3bhm: read-back pages known and not read.
    unread: u32,
    /// bn-3bhm: why refused pages are unread.
    unread_reasons: Vec<String>,
    /// bn-283t: `ctx:oob` was called: its label, refusal and sends.
    oob: Option<RunOob>,
    /// bn-283t: the labels the send being made carries (bn-76hd: a
    /// payload's, its point's label and its control's).
    carrying: Option<Carried>,
}

/// bn-3hyqs: what a check asks for: the same again is the same entry.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum Asked {
    /// A payload, and how it is written: `jwt`, `document`, `append`.
    Payload(Vec<u8>, [bool; 3]),
    /// The run's path-fetch control.
    Control,
    /// `ctx:baseline`.
    Baseline,
    /// The run's measurement of this number.
    Timing(u32),
    /// A page read back, by its target.
    Page(Vec<u8>),
}

/// bn-3hyqs: a request with no answer so far.
struct Unanswered {
    why: Why,
    /// How often it was asked.
    requests: u64,
    /// The last flow that asked.
    flow: Option<FlowId>,
}

/// bn-76hd: the labels one send carries, recorded as its sends
/// (`crate::oob_blind::record_send`).
#[derive(Debug, Clone, PartialEq, Eq)]
struct Carried {
    /// A payload's: the point's label and its control label; the run's own
    /// control request's: the control label.
    labels: Vec<String>,
    /// The send is the run's own control request.
    control: bool,
}

impl RunState {
    /// bn-3hyqs: how the check's request `what` ended: `r`, and why it is no
    /// answer when it is none.
    ///
    /// A request with no answer is a loss. The target may have died of the
    /// payload, a filter may have dropped the connection, or the line was slow:
    /// nobody can tell from here, and the check did not see what the payload did,
    /// so it cannot say that there is nothing. Two things make it none:
    ///
    /// - the check asks for the same again and gets it: one lost packet does not
    ///   make a scan incomplete;
    /// - the check reports a finding with that request as its evidence: to get no
    ///   answer was the proof ([`admit_report`]). A finding of another request
    ///   does not speak for this one.
    ///
    /// A measurement (`ctx:timing`) that ends without its verdict for a missing
    /// answer has decided nothing, however well a slow payload would explain it.
    fn asked(&mut self, what: Asked, r: &CheckResponse, lost: Option<Why>) {
        if let Some(why) = lost {
            let before = self.unanswered.get(&what).map_or(0, |seen| seen.requests);
            let entry = Unanswered {
                why,
                requests: before + 1,
                flow: r.flow,
            };
            self.unanswered.insert(what, entry);
        } else if r.class == ResponseClass::Answered {
            self.unanswered.remove(&what);
        }
    }

    /// A send of `kind` that was refused after its admission; why it is no answer
    /// ([`Got`]).
    fn refused_send(&mut self, error: &SessionSendError, kind: Kind) -> Option<Why> {
        self.refused += 1;
        match Why::of(error) {
            Why::Blocked(by) => {
                self.blocked(Some(&by), kind);
                None
            }
            why @ Why::Backend(_) => {
                Loss::one(why, false).add_to(&mut self.lost);
                None
            }
            // The payload left the scope, which is the operator's word: the check
            // did all it was allowed to (`SKIP_OUT_OF_SCOPE`).
            Why::Refused(reason)
                if reason == OutOfScope::CODE && !matches!(kind, Kind::Baseline) =>
            {
                None
            }
            why => Some(why),
        }
    }

    /// The job skipped a request for `reason`: the target is down, or `stop`
    /// ended its work on the host.
    fn skipped(&mut self, reason: &str, stop: Option<HostStop>) {
        if reason == crate::jobs::unreachable::HOST_UNREACHABLE {
            self.target_down = true;
        } else {
            Loss::host_stopped(stop.map(|stop| stop.blocked)).add_to(&mut self.lost);
        }
    }

    /// The name of the measurement that begins.
    const fn measure(&mut self) -> Asked {
        self.measurements += 1;
        Asked::Timing(self.measurements)
    }

    /// What the run did not get in the end.
    fn losses(&mut self) -> Vec<Loss> {
        let mut losses = std::mem::take(&mut self.lost);
        for seen in std::mem::take(&mut self.unanswered).into_values() {
            let requests = seen.requests;
            let loss = Loss::one(seen.why, false);
            Loss { requests, ..loss }.add_to(&mut losses);
        }
        losses
    }

    /// bn-34b72: notes that a send of `kind` was `blocked`, when it was.
    fn blocked(&mut self, blocked: Option<&Blocked>, kind: Kind) {
        if let Some(by) = blocked {
            let plain = matches!(kind, Kind::Baseline);
            Loss::one(Why::Blocked(by.clone()), plain).add_to(&mut self.lost);
        }
    }

    /// A send of `kind` came back as `flow`, answered or `blocked`.
    fn answered(&mut self, flow: Option<FlowId>, blocked: Option<&Blocked>, kind: Kind) {
        self.own(flow);
        self.blocked(blocked, kind);
    }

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
    let letters = nonce();
    let call = ActiveCall {
        script: run.script.clone(),
        check: run.check.id.clone(),
        flow: Arc::clone(&run.target.flow),
        point: run.point.clone(),
        probe: run.probe.clone(),
        macro_target: run.target.macro_link.is_some(),
        nonce: letters.clone(),
    };
    let caller = Caller {
        script: Some(run.script.clone()),
        depth: 0,
    };
    let registered = Arc::new(Active {
        run,
        nonce: letters,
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
    // bn-3bhm: a second-order check that stored something and never read
    // it back evaluated nothing: every page it could have read is unread.
    if registered.run.check.stored && st.sent > 0 && !st.readback_done {
        st.unread = st.unread.max(known_pages(&registered.run).max(1));
    }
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
        lost: st.losses(),
        readbacks: st.readbacks,
        unread: st.unread,
        unread_reasons: std::mem::take(&mut st.unread_reasons),
        oob: st.oob.take(),
    }
}

/// bn-3bhm: the run's random letters for `ctx:marker`
/// (`check_ctx::NONCE_LETTERS` lower-case letters); empty without a random
/// source, and `ctx:marker` then raises: a marker that is not unique would
/// tie a page to the wrong submission.
fn nonce() -> String {
    let mut bytes = [0u8; NONCE_LETTERS];
    if getrandom::fill(&mut bytes).is_err() {
        tracing::warn!("no random source for a second-order check's markers");
        return String::new();
    }
    bytes.iter().map(|b| char::from(b'a' + b % 26)).collect()
}

/// bn-3bhm: how many pages of its origin the run's scan knows (the count a
/// run that never read back leaves unread).
fn known_pages(run: &ActiveRun) -> u32 {
    let origin = crate::scan::readback::origin_of(&run.target.destination);
    run.readback
        .as_ref()
        .and_then(|set| set.known(&origin))
        .map_or(0, |k| {
            u32::try_from(k.pages.len()).unwrap_or(u32::MAX) + u32::from(k.more)
        })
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
        // bn-3bhm: `CheckOp::Readback` (a second-order check's read-back).
        CheckOp::Readback(request) => Box::pin(readback(cx, engine, &call, &request)).await,
        // bn-283t: `CheckOp::Oob` (a blind check's label).
        CheckOp::Oob => Box::pin(oob(cx, engine, &call)).await,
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
    let label = format!("scan {} at {}", run.check.id, point.id.as_str());
    // bn-283t: a payload that carries the run's label is recorded as a
    // send of it (`send_message`); bn-76hd: and of its control, which it
    // carries too (`with_control`).
    let carried = {
        let mut st = state(call);
        let labels = st
            .oob
            .as_ref()
            .and_then(|o| o.labels.clone())
            .filter(|l| crate::oob_blind::carries(&edit.payload, &l.label.label));
        st.carrying = labels.as_ref().map(|l| Carried {
            labels: vec![l.label.label.clone(), l.control.label.clone()],
            control: false,
        });
        labels
    };
    // bn-76hd: the run's path-fetch control goes before its first payload
    // that carries the label; without it, none is sent.
    if let Err(refusal) = Box::pin(control_first(cx, engine, call)).await? {
        state(call).refused += 1;
        return response(*refusal);
    }
    // bn-76hd (review th-366m2l): a payload that carries the label carries
    // its control in the same carrier.
    let controlled = |message: Message, at: &Point| match &carried {
        Some(labels) => with_control(message, at, &labels.control).map_err(|why| {
            Box::new(CheckResponse::refused(
                CONTROL_UNSENT,
                format!(
                    "the path-fetch control could not be written into the payload's request: {why}"
                ),
            ))
        }),
        None => Ok(message),
    };
    let asked = Asked::Payload(edit.payload.clone(), [edit.jwt, edit.document, edit.append]);
    if let Some(link) = &run.target.macro_link {
        // bn-3w0b: the request with the current values, the payload written
        // at the point of the same id (it wins over a value there).
        state(call).attempts += 1;
        let key = format!("check:{}:{}", run.check.id, point.id.as_str());
        let make = |target: &ActiveTarget| {
            let at = fresh_point(&run.target, target, point)?;
            controlled(written(target, at, edit, &point.value)?, at)
        };
        let (r, lost) = Box::pin(via_link(
            cx,
            engine,
            call,
            link,
            &key,
            &make,
            label,
            Kind::Payload,
        ))
        .await?;
        state(call).asked(asked, &r, lost);
        return response(r);
    }
    let message = match written(&run.target, point, edit, &point.value)
        .and_then(|message| controlled(message, point))
    {
        Ok(message) => message,
        Err(refusal) => {
            state(call).refused += 1;
            return response(*refusal);
        }
    };
    state(call).attempts += 1;
    let (r, lost) = Box::pin(send_message(
        cx,
        engine,
        call,
        &run.target,
        message,
        label,
        Kind::Payload,
        None,
    ))
    .await?;
    state(call).asked(asked, &r, lost);
    response(r)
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
) -> Result<Got, OpError> {
    use crate::scan::fresh::{Next, Phase, class_of};
    let run = &call.run;
    let mut turn = link.turn(key);
    let mut first: Option<Got> = None;
    loop {
        let target = match link
            .target(cx, engine, &run.job, run.session.as_ref())
            .await
        {
            Ok(target) => target,
            // bn-wgw2: the build is not the planned endpoint: the send
            // (the payload, the control, the baseline) is refused as data,
            // nothing sent, and the check goes on.
            Err(crate::scan::fresh::LinkStop::Drifted(drift)) => {
                state(call).refused += 1;
                let why = Why::Refused(drift.reason.to_owned());
                let r = CheckResponse::refused(drift.reason, drift.message);
                return Ok((r, Some(why)));
            }
            Err(stop) => return Err(link_stopped(call, stop)),
        };
        let (message, kind) = match turn.phase() {
            Phase::Send => match make(&target) {
                Ok(message) => (message, kind),
                // A write that the point cannot take, or that the build has no
                // point for: the check's own matter, counted as refused.
                Err(refusal) => {
                    state(call).refused += 1;
                    return Ok((*refusal, None));
                }
            },
            Phase::Control => match target.original() {
                Some(message) => (message, Kind::Baseline),
                None => {
                    return Ok(first.take().unwrap_or_else(|| {
                        let r = CheckResponse::refused(
                            NO_BASELINE,
                            "the endpoint's request cannot be rebuilt for a control",
                        );
                        (r, None)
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
        let class = match r.0.class {
            ResponseClass::Answered => Some(class_of(r.0.status, false)),
            ResponseClass::Blocked => Some(class_of(r.0.status, true)),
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
        // bn-wgw2: callers that can refuse as data do so before this;
        // here it is an error with the same word.
        crate::scan::fresh::LinkStop::Drifted(drift) => OpError {
            code: 4,
            reason: drift.reason.to_owned(),
            message: drift.message,
            fix: None,
        },
    }
}

/// bn-10kc (review cr-wbzw8t round 5), bn-1899: the point of `target`
/// that is the run's point, which every edit is written at. With a macro
/// `target` is a fresh build of the step, and the point is taken only when
/// `crate::scan::fresh::same_point` proves it the field the check read
/// (the same endpoint, the same raw name, occurrence and position): never
/// the planned point at its old position, nor a point that only shares its
/// id. Any edit, plain or appended, is refused otherwise
/// (`endpoint-changed`, `point-missing`, `point-changed`), nothing sent.
/// Without a macro `target` is the run's own. `planned` is the run's
/// target, `point` one of its points.
fn fresh_point<'a>(
    planned: &ActiveTarget,
    target: &'a ActiveTarget,
    point: &Point,
) -> Result<&'a Point, Box<CheckResponse>> {
    let refused =
        |r: crate::scan::fresh::Rebind| Box::new(CheckResponse::refused(r.reason, r.message));
    let Some(link) = &planned.macro_link else {
        return target.point(point.id.as_str()).ok_or_else(|| {
            refused(crate::scan::fresh::Rebind {
                reason: POINT_MISSING,
                message: format!(
                    "the request has no point {}: nothing was written or sent",
                    point.id.as_str()
                ),
            })
        });
    };
    link.same_point(planned.side(), point, target.side())
        .map_err(refused)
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
    // Every payload is written before the lane is taken: a point that
    // cannot take one refuses with nothing held and nothing sent.
    let messages = match timing_messages(&run.target, target, point, request) {
        Ok(messages) => messages,
        Err(refusal) => {
            let word = refusal.refused.unwrap_or_default();
            return Err(timing_refused(
                call,
                &word,
                refusal.message.unwrap_or_default(),
            ));
        }
    };
    Ok(TimingReady {
        before,
        left,
        messages,
        label: format!("timing {} at {}", run.check.id, point.id.as_str()),
    })
}

/// bn-bgg0, bn-1899: the control and the two delays of a `ctx:timing`,
/// written at the point of `target` that is the run's `point` of
/// `planned` (`fresh_point`): the refusal when it is not proved the same
/// field, or cannot take a payload.
fn timing_messages(
    planned: &ActiveTarget,
    target: &ActiveTarget,
    point: &Point,
    request: &TimingRequest,
) -> Result<Vec<Message>, Box<CheckResponse>> {
    let captured = point.value.as_str();
    let at = fresh_point(planned, target, point)?;
    [&request.control, &request.delays[0].0, &request.delays[1].0]
        .into_iter()
        .map(|edit| written(target, at, edit, captured))
        .collect()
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
        .map_err(|stop| match stop {
            // bn-wgw2: not the planned endpoint: refused as data, nothing held.
            crate::scan::fresh::LinkStop::Drifted(drift) => {
                let why = Why::Refused(drift.reason.to_owned());
                Loss::one(why, false).add_to(&mut state(call).lost);
                timing_refused(call, drift.reason, drift.message)
            }
            stop => Err(link_stopped(call, stop)),
        })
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
    let what = state(call).measure();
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
        if let Some(result) =
            Box::pin(screen.send(cx, engine, call, &target, &label, what.clone())).await?
        {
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
        let (r, lost) = Box::pin(send_message(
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
        state(call).asked(what.clone(), &r, lost);
        let disturbed = lane.relayed_seen() > seen;
        match r.class {
            ResponseClass::Answered => {
                measurement.record(r.elapsed, disturbed);
                evidence.push((r, role));
            }
            ResponseClass::Blocked => measurement.interrupt(Interrupted::Blocked),
            ResponseClass::Unknown => measurement.interrupt(Interrupted::NoAnswer),
            ResponseClass::Refused => measurement.interrupt(match r.refused {
                Some(word) if word == crate::jobs::lanes::LANE_EXPIRED => Interrupted::LaneExpired,
                word => Interrupted::Refused(word.unwrap_or_default()),
            }),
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
            let stop = call.run.job.stopped_host(&at.host);
            state(call).skipped(skipped.reason, stop);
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
        what: Asked,
    ) -> Result<Option<TimingResult>, OpError> {
        state(call).attempts += 1;
        let on = OnLane {
            lane: self.lane,
            wait: timing::wait_for(self.delay, self.cap),
        };
        let (r, lost) = Box::pin(send_message(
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
        state(call).asked(what, &r, lost);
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
    /// bn-76hd: a blind run's path-fetch control (counted as sent).
    Control,
    Baseline,
    /// bn-bgg0: a `ctx:timing` probe (counted as a payload send).
    Timing,
    /// bn-3bhm: a `ctx:readback` page.
    Readback,
}

/// What a check sees of its request, and (bn-3hyqs) why it is no answer:
/// [`Why::NoAnswer`] or [`Why::Refused`]. A challenge and a refusal of the
/// backend are noted where they are met, each request once.
type Got = (CheckResponse, Option<Why>);

/// A request with no answer, and no flow of it to show.
fn no_answer(reason: &str, message: &str) -> Got {
    let mut r = CheckResponse::refused(reason, message);
    r.class = ResponseClass::Unknown;
    r.refused = None;
    (r, Some(Why::NoAnswer))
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
) -> Result<Result<crate::jobs::Admission, Got>, OpError> {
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
            let stop = job.stopped_host(&target.host);
            let mut st = state(call);
            st.refused += 1;
            st.skipped(skipped.reason, stop);
            drop(st);
            let r = CheckResponse::refused(skipped.reason, skipped.message);
            Ok(Err((r, None)))
        }
        // bn-bgg0: the lane ended: by a stop of the job (its end), or by
        // its hold's time (data: nothing was sent).
        Err(ProbeError::Lapsed(lapsed)) => {
            if let Some(ended) = ending_of(job, &lapsed.message) {
                let error = ended_error(&ended);
                state(call).ended = Some(ended);
                return Err(error);
            }
            let why = Why::Refused(lapsed.reason.to_owned());
            let r = CheckResponse::refused(lapsed.reason, lapsed.message);
            Ok(Err((r, Some(why))))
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
) -> Result<Got, OpError> {
    let run = &call.run;
    let job = &run.job;
    let destination = &target.destination;
    let request_target = RequestTarget::new(
        destination.scheme.as_str(),
        destination.host.clone(),
        destination.port,
    );
    let before = Box::pin(identity_before(cx, engine, call, kind)).await;
    let admission = match admit_one(cx, call, &label, &request_target, on_lane).await? {
        Ok(admission) => admission,
        Err(refusal) => return Ok(refusal),
    };
    {
        let mut st = state(call);
        match kind {
            Kind::Payload | Kind::Control | Kind::Timing => st.sent += 1,
            Kind::Baseline => st.baselines += 1,
            Kind::Readback => st.readbacks += 1,
        }
    }
    let mut send = Send::replay(message, destination.clone(), target.parent);
    send.origin = Origin::Scan;
    send.kind = WorkKind::Job;
    send.label = label;
    send.follow = 0;
    send.keep_answer = true;
    // bn-3bhm: a read-back is checked as a plain GET in the sender, after
    // the session and every hook (`crate::scan::readback::is_plain_get`).
    if matches!(kind, Kind::Readback) {
        send.wire_check = crate::replay::WireCheck::PlainGet;
    }
    send.tags = vec![TAG.to_owned(), format!("check:{}", run.check.id)];
    send.job = Some(job.id());
    // bn-bpe4: a payload's or control's send asks the sender when it wrote
    // the request whole: the time a blind check's label reached the target
    // (`record_carried`). Every retry of the send reports to the same clock.
    let written =
        matches!(kind, Kind::Payload | Kind::Control).then(crate::replay::WriteClock::default);
    send.written.clone_from(&written);
    let mut options = SendOptions::default().in_job(job.clone());
    if !target.set_by_caller.is_empty() {
        options = options.caller_set(target.set_by_caller.clone());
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
            let lost = state(call).refused_send(&error, kind);
            if cut_before_writing(&error) {
                // bn-tte3: a timing probe whose deadline came before its
                // request was written (a wait for the session's CSRF turn,
                // the dial): nothing was sent, so it is settled as every
                // stop before the first byte is (refused, the host's turn
                // given back). The measurement reads it as no answer.
                return Ok(no_answer(
                    e.reason(),
                    "the timing probe's deadline passed before its request was written; nothing was sent",
                ));
            }
            if let Some(blocked) = error.blocked() {
                job.record_block(&request_target.host, Some(&blocked));
                let mut r = CheckResponse::refused(blocked.reason(), blocked.describe());
                r.class = ResponseClass::Blocked;
                r.blocked = Some(blocked.reason().to_owned());
                return Ok((r, None));
            }
            let reason = match &error {
                SessionSendError::Paused { .. } => "session-paused".to_owned(),
                _ => e.reason().to_owned(),
            };
            let r = CheckResponse::refused(reason, e.message().to_owned());
            return Ok((r, lost));
        }
    };
    admission.sent();
    let logged_out = answered.logged_out.is_some();
    let blocked = answered.blocked().cloned();
    if !answered.job_block_accounted() {
        job.record_block(&request_target.host, blocked.as_ref());
    }
    // As `t.http.send`: the flow is readable (and evidence) once this
    // returns.
    engine.replay.committed().await;
    let Some(hop) = answered.replayed.hops.into_iter().next() else {
        job.error();
        return Ok(no_answer("outcome-unknown", "the send recorded no hop"));
    };
    state(call).answered(hop.flow, blocked.as_ref(), kind);
    if let Some(written) = &written {
        Box::pin(record_carried(cx, engine, call, hop.flow, written, before)).await;
    }
    let mut r = hop_response(call, job, hop, blocked.as_ref())?;
    // bn-3bhm: a read-back answered logged out is not a page read: no
    // login or retry ran for it (`Send::helpers_allowed`).
    if matches!(kind, Kind::Readback) && logged_out {
        r.refused = Some(crate::scan::readback::LOGGED_OUT.to_owned());
        r.message = Some(
            "the read-back was answered logged out; no login or retry runs for a read-back, so the page is unread"
                .to_owned(),
        );
    }
    let lost = (r.class == ResponseClass::Unknown).then_some(Why::NoAnswer);
    Ok((r, lost))
}

/// bn-3gsw1: the reading right before a send of `kind` that carries a
/// label: its identity bracket's first side (`crate::oob_identity`).
/// `None` for any other send, and for a job with no identity lane. Called
/// before the send's admission: the probe takes its own.
async fn identity_before(
    cx: &Cx,
    engine: &EngineCtx,
    call: &Active,
    kind: Kind,
) -> Option<teapot_store::oob::IdentityProbe> {
    let carries = matches!(kind, Kind::Payload | Kind::Control) && state(call).carrying.is_some();
    if !carries {
        return None;
    }
    Box::pin(crate::oob_identity::before(cx, engine, &call.run.job)).await
}

/// bn-3gsw1: the bracket of a send that had a reading `before` it: the
/// reading right after it is taken now.
async fn identity_after(
    cx: &Cx,
    engine: &EngineCtx,
    job: &JobRef,
    before: Option<teapot_store::oob::IdentityProbe>,
) -> Option<teapot_store::oob::Bracket> {
    Box::pin(crate::oob_identity::after(cx, engine, job, before?)).await
}

/// bn-283t: records that payload `flow` carried the run's label, when it
/// did. A send that carried it and is not recorded (no flow, the store
/// refused) leaves the run unevaluated.
///
/// bn-bpe4: `written` tells when the sender wrote the request whole
/// (engine clock, [`crate::replay::WriteClock`]). bn-2xo4j: both when that
/// write began (read before its first byte: the bound a callback is
/// `before-send` against) and when it finished (read after its last: where
/// the window opens). Neither known (the write failed midway, or the
/// transport does not tell) is recorded as unknown, and the label then
/// makes no finding (`oob_blind`, rule `write-unknown`).
///
/// bn-3gsw1: with a reading `before` the send, the reading right after it
/// is taken first (the probe after the send, `crate::oob_identity`), and
/// the send's identity bracket is recorded with it.
async fn record_carried(
    cx: &Cx,
    engine: &EngineCtx,
    call: &Active,
    flow: Option<FlowId>,
    written: &crate::replay::WriteClock,
    before: Option<teapot_store::oob::IdentityProbe>,
) {
    let written = written
        .whole()
        .as_ref()
        .map(crate::oob_blind::WriteSpan::of);
    let bracket = Box::pin(identity_after(cx, engine, &call.run.job, before)).await;
    let Some(carried) = state(call).carrying.clone() else {
        return;
    };
    let job = call.run.job.id().0;
    let recorded = match flow {
        Some(flow) => crate::oob_blind::record_send(
            cx,
            engine,
            job,
            &carried.labels,
            flow.0,
            written,
            carried.control,
            bracket,
        )
        .await
        .map_err(|e| e.reason().to_owned()),
        None => Err("not-captured".to_owned()),
    };
    let mut st = state(call);
    let oob = st.oob.get_or_insert_with(RunOob::default);
    match recorded {
        Ok(()) if carried.control => oob.control_sent = true,
        Ok(()) => oob.sends += 1,
        Err(reason) => {
            tracing::debug!(job, %reason, "a send that carried a blind check's label was not recorded");
            oob.unrecorded += 1;
            st.refused += 1;
        }
    }
}

/// bn-283t: `ctx:oob`: the run's label, or why there is none (module docs
/// of `teapot_lua::api::check_ctx`).
async fn oob(cx: &Cx, engine: &EngineCtx, call: &Active) -> OpResult {
    let run = &call.run;
    let answer = |r: OobResult| Ok(OpValue::Check(CheckValue::Oob(Box::new(r))));
    let refused = |reason: &str, message: String| {
        let mut st = state(call);
        let oob = st.oob.get_or_insert_with(RunOob::default);
        if oob.refused.is_none() && oob.label.is_none() {
            oob.refused = Some(reason.to_owned());
            st.refused += 1;
        }
        drop(st);
        answer(OobResult::refused(reason, message))
    };
    if !run.check.oob {
        return refused(
            crate::oob_blind::NOT_DECLARED,
            format!(
                "check {} does not declare oob = true in t.check.active, so it gets no out-of-band label",
                run.check.id
            ),
        );
    }
    let Some(point) = &run.point else {
        return refused(
            NO_POINT,
            "this run tests the endpoint as a whole: a label is minted for a point".to_owned(),
        );
    };
    let ask = crate::oob_blind::Ask {
        job: &run.job,
        check: &run.check,
        flow: run.target.flow.flow.id.0,
        endpoint: &run.target.endpoint,
        point,
    };
    let labels = match crate::oob_blind::label_for(cx, engine, &ask).await {
        Ok(labels) => labels,
        Err((reason, message)) => return refused(&reason, message),
    };
    let r = labels.label.clone();
    let mut st = state(call);
    let oob = st.oob.get_or_insert_with(RunOob::default);
    oob.label = Some(r.label.clone());
    oob.labels = Some(labels);
    drop(st);
    answer(r)
}

/// bn-76hd: whether the payload about to be sent needs the run's control
/// first.
enum ControlDue {
    /// No: it carries no label, or the control went already.
    No,
    /// It cannot go: why.
    Refused(String),
    /// Yes: the payload's carrying, the run's labels.
    Yes(Carried, Arc<crate::oob_blind::Labels>),
}

fn control_due(call: &Active) -> ControlDue {
    let (carrying, oob) = {
        let st = state(call);
        (st.carrying.clone(), st.oob.clone())
    };
    let (Some(payload), Some(oob)) = (carrying, oob) else {
        return ControlDue::No;
    };
    if oob.control_sent {
        return ControlDue::No;
    }
    if let Some(why) = oob.control_refused {
        return ControlDue::Refused(why);
    }
    oob.labels.map_or_else(
        || ControlDue::Refused("the run has no control label".to_owned()),
        |labels| ControlDue::Yes(payload, labels),
    )
}

/// bn-76hd: sends the run's path-fetch control when the payload about to
/// be sent carries the run's label and the control has not gone yet
/// (`crate::oob_blind`, "Sends"). `Ok(Err)` is the payload's refusal: the
/// control was not sent, or not recorded, so nothing carrying the label
/// may go. `Err` is the send's own error (the job's end), as for a payload.
async fn control_first(
    cx: &Cx,
    engine: &EngineCtx,
    call: &Active,
) -> Result<Result<(), Box<CheckResponse>>, OpError> {
    let unsent = |why: &str| {
        Box::new(CheckResponse::refused(
            CONTROL_UNSENT,
            format!(
                "the run's path-fetch control was not sent ({why}); no payload that carries the label is sent without it"
            ),
        ))
    };
    let (payload, labels) = match control_due(call) {
        ControlDue::No => return Ok(Ok(())),
        ControlDue::Refused(why) => return Ok(Err(unsent(&why))),
        ControlDue::Yes(payload, labels) => (payload, labels),
    };
    let run = &call.run;
    let Some(point) = run.point.as_ref() else {
        return Ok(Err(unsent("the run has no point")));
    };
    let label = format!("scan {} control at {}", run.check.id, point.id.as_str());
    state(call).carrying = Some(Carried {
        labels: vec![labels.control.label.clone()],
        control: true,
    });
    let answer = if let Some(link) = &run.target.macro_link {
        let key = format!("check:{}:control:{}", run.check.id, point.id.as_str());
        let make = |target: &ActiveTarget| target.path_control(point, &labels.control);
        Box::pin(via_link(
            cx,
            engine,
            call,
            link,
            &key,
            &make,
            label,
            Kind::Control,
        ))
        .await
    } else {
        match run.target.path_control(point, &labels.control) {
            Ok(message) => {
                Box::pin(send_message(
                    cx,
                    engine,
                    call,
                    &run.target,
                    message,
                    label,
                    Kind::Control,
                    None,
                ))
                .await
            }
            Err(refusal) => Ok((*refusal, None)),
        }
    };
    state(call).carrying = Some(payload);
    let (answer, lost) = answer?;
    state(call).asked(Asked::Control, &answer, lost);
    let unanswered = (answer.class != ResponseClass::Answered).then(|| {
        answer
            .refused
            .clone()
            .or_else(|| answer.blocked.clone())
            .unwrap_or_else(|| "no answer".to_owned())
    });
    let mut st = state(call);
    let oob = st.oob.get_or_insert_with(RunOob::default);
    let why = unanswered.or_else(|| (!oob.control_sent).then(|| "not recorded".to_owned()));
    if let Some(why) = &why {
        oob.control_refused = Some(why.clone());
    }
    drop(st);
    if why.is_some() {
        // The point is not tested: the scan says so.
        crate::oob_blind::uncontrolled(run.job.id().0);
    }
    Ok(why.map_or(Ok(()), |why| Err(unsent(&why))))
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
    let mut missed = None;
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
        if matches!(r.0.class, ResponseClass::Answered | ResponseClass::Blocked) {
            samples.push(r.0);
        } else {
            missed = Some(r);
        }
    }
    if samples.is_empty() {
        // One sample is a baseline; none is not (bn-3hyqs).
        if let Some((r, lost)) = missed {
            state(call).asked(Asked::Baseline, &r, lost);
        }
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

// ---- ctx:readback (bn-3bhm) ---------------------------------------------------------

fn readback_value(result: ReadbackResult) -> OpResult {
    Ok(OpValue::Check(CheckValue::Readback(Box::new(result))))
}

fn readback_refused(word: &str, message: String) -> OpResult {
    readback_value(ReadbackResult {
        cap: READBACK_PER_RUN,
        refused: Some(word.to_owned()),
        message: Some(message),
        ..ReadbackResult::default()
    })
}

/// One page a run may read: its origin-form target and the request sent.
struct Candidate {
    target: Vec<u8>,
    request: Request,
}

/// The pages run `call` reads back after `request`'s submissions, in
/// order (module docs), and whether more are known than listed.
fn candidates(call: &Active, request: &ReadbackRequest) -> (Vec<Candidate>, bool) {
    use crate::scan::readback::{
        avoided, carries_marker, origin_of, readback_get, redirect_target,
    };
    let run = &call.run;
    let target = &run.target;
    let dest = &target.destination;
    let from = target
        .request
        .line
        .as_ref()
        .map_or_else(Vec::new, |l| l.target.0.clone());
    let own = state(call).own.clone();
    let avoid = teapot_core::crawl::Avoid::default();
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for sub in &request.from {
        // Only the run's own submissions, and only a redirect.
        let mine = sub.flow.is_some_and(|f| own.contains(&f));
        let redirect = sub.status.is_some_and(|s| (300..400).contains(&s));
        let Some(location) = sub.location.as_deref().filter(|_| mine && redirect) else {
            continue;
        };
        let Some(to) = redirect_target(dest, &from, location) else {
            continue;
        };
        // A target that names the marker would show it because it asked.
        if carries_marker(&to, &call.nonce)
            || avoided(&avoid, dest, &to)
            || !seen.insert(to.clone())
        {
            continue;
        }
        let request = readback_get(&target.request, &target.request, &to);
        out.push(Candidate {
            target: to,
            request,
        });
    }
    let known = run
        .readback
        .as_ref()
        .and_then(|set| set.known(&origin_of(dest)));
    let Some(known) = known else {
        return (out, false);
    };
    let own_path =
        crate::scan::readback::origin_form(&from).map(|t| crate::scan::readback::path_of(&t));
    let same: Vec<_> = known
        .pages
        .iter()
        .filter(|p| Some(crate::scan::readback::path_of(&p.target)) == own_path)
        .collect();
    let rest = known
        .pages
        .iter()
        .filter(|p| Some(crate::scan::readback::path_of(&p.target)) != own_path);
    for page in same.into_iter().chain(rest) {
        if !carries_marker(&page.target, &call.nonce) && seen.insert(page.target.clone()) {
            out.push(Candidate {
                target: page.target.clone(),
                request: readback_get(&target.request, &page.request, &page.target),
            });
        }
    }
    (out, known.more)
}

/// `ctx:readback{...}`: the pages read, counted against the run's and the
/// scan's caps (module docs).
async fn readback(
    cx: &Cx,
    engine: &EngineCtx,
    call: &Active,
    request: &ReadbackRequest,
) -> OpResult {
    let run = &call.run;
    if !run.check.stored {
        return readback_refused(
            READBACK_NOT_DECLARED,
            format!(
                "check {} does not declare `stored = true` in t.check.active, so it reads nothing back",
                run.check.id
            ),
        );
    }
    {
        let mut st = state(call);
        if st.readback_done {
            drop(st);
            return readback_refused(
                READBACK_ONCE,
                "a run reads back once, after all its submissions".to_owned(),
            );
        }
        st.readback_done = true;
    }
    if run.target.macro_link.is_some() {
        let known = known_pages(run).max(1);
        state(call).unread += known;
        return readback_refused(
            READBACK_MACRO,
            "a --macro scan cannot read pages of history back: they would not carry the values the macro bound; the run is unevaluated".to_owned(),
        );
    }
    let (pages, more) = candidates(call, request);
    let mut result = ReadbackResult {
        cap: READBACK_PER_RUN,
        unread: u32::from(more),
        ..ReadbackResult::default()
    };
    let total = pages.len();
    for (i, page) in pages.into_iter().enumerate() {
        let left = u32::try_from(total - i).unwrap_or(u32::MAX);
        if result.pages.len() >= READBACK_PER_RUN as usize
            || i >= READBACK_PER_RUN as usize
            || !run.readback.as_ref().is_some_and(|set| set.take())
        {
            result.unread = result.unread.saturating_add(left);
            break;
        }
        let path = crate::scan::readback::path_of(&page.target);
        let label = format!("scan {} read-back", run.check.id);
        let message = Message::Request {
            request: Box::new(page.request),
            body: None,
        };
        let (r, lost) = Box::pin(send_message(
            cx,
            engine,
            call,
            &run.target,
            message,
            label,
            Kind::Readback,
            None,
        ))
        .await?;
        // What the sender refuses of a read-back is a rule of its own, and
        // counts as unread (`unread_reason`).
        let lost = lost.filter(|why| *why == Why::NoAnswer);
        state(call).asked(Asked::Page(page.target.clone()), &r, lost);
        // Only the whole current page is read: a 304, a 206, a redirect or
        // an error shows nothing of what was stored.
        if r.class == ResponseClass::Answered
            && r.status == Some(200)
            && !r.truncated
            && r.refused.is_none()
        {
            result.read += 1;
            result.pages.push(ReadPage { path, response: r });
        } else {
            result.unread = result.unread.saturating_add(1);
            // A page the sender refused (an override header, a CSRF token
            // to refresh, a scope refusal), or answered logged out, blocked
            // or challenged: why it is unread, in the result and the row.
            if let Some(why) = unread_reason(&r) {
                note_reason(&mut result.unread_reasons, why.clone());
                note_reason(&mut state(call).unread_reasons, why);
            }
        }
    }
    // A run that read no page whole checked nothing: unevaluated, even
    // when no page was there to read (never a clean negative).
    state(call).unread += result.unread.max(u32::from(result.read == 0));
    readback_value(result)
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
    // bn-3hyqs: a request that got no answer and proves the finding by it.
    let cited = |flow: Option<FlowId>| flow.is_some() && evidence.iter().any(|e| e.flow == flow);
    st.unanswered.retain(|_, seen| !cited(seen.flow));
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
            // bn-wgw2: a macro build always carries its authority.
            headers: {
                let mut headers = Headers::default();
                headers.push("Host", "shop.example");
                headers
            },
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
        // bn-1899: a path that lost a segment is another route first.
        let cases = [
            (
                step("/s?q=tea&n=1"),
                step("/s?x=tea&n=1"),
                "p1:query:q",
                POINT_MISSING,
            ),
            (form("q"), form("x"), "p1:form:q", POINT_MISSING),
            (step("/a/tea"), step("/tea"), "p1:path:2", ENDPOINT_CHANGED),
            (
                multipart("q"),
                multipart("x"),
                "p1:multipart:q",
                POINT_MISSING,
            ),
        ];
        for (planned, fresh, id, word) in cases {
            let point = planned
                .point(id)
                .unwrap_or_else(|| panic!("{id} in {:?}", planned.points));
            assert!(fresh.point(id).is_none(), "{id}");
            let planned = linked(planned.clone());
            let refused = fresh_point(&planned, &fresh, point).expect_err(id);
            assert_eq!(refused.refused.as_deref(), Some(word), "{id}");
            assert!(fresh_point(&planned, &planned, point).is_ok(), "{id}");
        }
    }

    // ---- bn-1899: the fresh build's point is proved the planned one -------

    /// `t` as a macro step's endpoint (no route: every path segment is
    /// compared).
    fn linked(mut t: ActiveTarget) -> ActiveTarget {
        let mac = teapot_core::macros::Macro::new("m", Vec::new());
        t.macro_link = Some(Arc::new(crate::scan::fresh::MacroLink::new(
            mac,
            2,
            crate::macros::run::Checked::default(),
            crate::macros::step::MacroEach::Once,
            points::Options::default(),
        )));
        t
    }

    /// `step(target)` with these headers and this body, its points read
    /// again.
    fn built(target: &str, headers: &[(&str, &[u8])], body: &[u8]) -> ActiveTarget {
        let mut t = step(target);
        for (name, value) in headers {
            t.request.headers.push(*name, *value);
        }
        if !body.is_empty() {
            t.request.body = Some(Body::complete_bytes(body.to_vec()));
        }
        t.body = body.to_vec();
        t.points = points::points(&t.request, &t.body, &points::Options::default()).into();
        t
    }

    /// The point `id` of `planned`, carried to `fresh` (`fresh_point`, the
    /// one check every send, retry and timing uses): `Ok` with its id, or
    /// the refusal's reason.
    fn carried(planned: &ActiveTarget, id: &str, fresh: &ActiveTarget) -> Result<String, String> {
        let planned = linked(planned.clone());
        let point = planned
            .point(id)
            .unwrap_or_else(|| panic!("{id} in {:?}", planned.points));
        fresh_point(&planned, fresh, point)
            .map(|p| p.id.as_str().to_owned())
            .map_err(|r| r.refused.unwrap_or_default())
    }

    fn ids(t: &ActiveTarget, location: Location) -> Vec<String> {
        t.points
            .iter()
            .filter(|p| p.location == location)
            .map(|p| p.id.as_str().to_owned())
            .collect()
    }

    /// Endpoint drift: `/users/tea?q=tea` built again as `/orders/tea?q=tea`
    /// keeps `query:q`, but it is another endpoint; so is another host.
    #[test]
    fn an_edit_is_refused_when_the_fresh_request_goes_to_another_endpoint() {
        let planned = step("/users/tea?q=tea");
        assert_eq!(
            carried(&planned, "p1:query:q", &step("/orders/tea?q=tea")),
            Err(ENDPOINT_CHANGED.to_owned())
        );
        let mut elsewhere = step("/users/tea?q=tea");
        elsewhere.destination.host = "other.example".to_owned();
        assert_eq!(
            carried(&planned, "p1:query:q", &elsewhere),
            Err(ENDPOINT_CHANGED.to_owned())
        );
        // The same endpoint with another value takes the edit.
        assert_eq!(
            carried(&planned, "p1:query:q", &step("/users/tea?q=coffee&n=1")),
            Ok("p1:query:q".to_owned())
        );
    }

    /// A path point is only its segment number: under another route the
    /// number names another field.
    #[test]
    fn a_path_ordinal_under_another_route_is_refused() {
        let planned = step("/users/7/edit");
        for drifted in [
            "/orders/7/edit",
            "/users/7/delete",
            "/users/7",
            "/x/users/7/edit",
        ] {
            assert_eq!(
                carried(&planned, "p1:path:2", &step(drifted)),
                Err(ENDPOINT_CHANGED.to_owned()),
                "{drifted}"
            );
        }
        // Its own segment is the one written: another value there is fine.
        assert_eq!(
            carried(&planned, "p1:path:2", &step("/users/8/edit")),
            Ok("p1:path:2".to_owned())
        );
    }

    /// A segment a macro value is bound to (it differs between two
    /// placeholder builds) may change; the others may not.
    #[test]
    fn a_bound_path_segment_may_change_and_the_rest_may_not() {
        use crate::scan::fresh::{Route, same_point};
        let (x, y) = (step("/item/x?qty=1"), step("/item/y?qty=1"));
        let route = Route::of(
            &points::Parts::of(&x.request, &x.body),
            &points::Parts::of(&y.request, &y.body),
        );
        let planned = step("/item/t-1?qty=1");
        let point = planned.point("p1:query:qty").expect("qty");
        let fresh = step("/item/t-2?qty=1");
        assert!(same_point(&route, planned.side(), point, fresh.side()).is_ok());
        let moved = step("/items/t-2?qty=1");
        let refused = same_point(&route, planned.side(), point, moved.side()).expect_err("moved");
        assert_eq!(refused.reason, ENDPOINT_CHANGED);
        let split = step("/item/t/2?qty=1");
        let refused = same_point(&route, planned.side(), point, split.side()).expect_err("split");
        assert_eq!(refused.reason, ENDPOINT_CHANGED);
        // Without the route the bound segment is compared too.
        let refused =
            same_point(&Route::default(), planned.side(), point, fresh.side()).expect_err("strict");
        assert_eq!(refused.reason, ENDPOINT_CHANGED);
    }

    /// bn-wgw2: a send with no point to carry (a baseline sample, a
    /// control) is held to the planned endpoint by the shared
    /// `same_route`: the destination, the method and every path segment no
    /// macro value is bound to. `/users/x` built again as `/orders/x` is
    /// another endpoint, with no point named; a bound segment may change
    /// (the route says which), but not into something that moves the path.
    #[test]
    fn a_send_with_no_point_is_held_to_the_planned_endpoint() {
        use crate::scan::fresh::{Route, same_route};
        let held = |route: &Route, planned: &ActiveTarget, fresh: &ActiveTarget| {
            same_route(route, planned.side(), fresh.side(), None, "the endpoint")
                .map_err(|r| r.reason)
        };
        let planned = step("/users/x?q=1");
        let strict = Route::default();
        assert_eq!(held(&strict, &planned, &step("/users/x?q=2")), Ok(()));
        for moved in ["/orders/x?q=1", "/users/x/y", "/users", "/x/users/x"] {
            assert_eq!(
                held(&strict, &planned, &step(moved)),
                Err(ENDPOINT_CHANGED),
                "{moved}"
            );
        }
        let mut elsewhere = step("/users/x?q=1");
        elsewhere.destination.host = "other.example".to_owned();
        assert_eq!(held(&strict, &planned, &elsewhere), Err(ENDPOINT_CHANGED));
        // bn-wgw2: the wire authority is part of the endpoint: another
        // virtual host, however it is spelled, is another endpoint; case
        // and the default port are not.
        let with_host = |host: &[&str]| {
            let mut t = step("/users/x?q=1");
            t.request.headers.remove_all(b"host");
            for h in host {
                t.request.headers.push("Host", *h);
            }
            t
        };
        for same in ["SHOP.example", "shop.example:80", " shop.example "] {
            assert_eq!(
                held(&strict, &planned, &with_host(&[same])),
                Ok(()),
                "{same}"
            );
        }
        for moved in [
            "tenant.example",
            "shop.example:8080",
            "shop.example.evil",
            "",
        ] {
            assert_eq!(
                held(&strict, &planned, &with_host(&[moved])),
                Err(ENDPOINT_CHANGED),
                "{moved}"
            );
        }
        // No Host, or two, is not an endpoint either.
        assert_eq!(
            held(&strict, &planned, &with_host(&[])),
            Err(ENDPOINT_CHANGED)
        );
        assert_eq!(
            held(
                &strict,
                &planned,
                &with_host(&["shop.example", "shop.example"])
            ),
            Err(ENDPOINT_CHANGED)
        );
        // An absolute-form target is read by the same function: its
        // authority is the Host when there is none, and a Host that
        // disagrees with it refuses.
        let mut absolute = with_host(&[]);
        absolute.request.line.as_mut().expect("line").target =
            "http://shop.example/users/x?q=1".into();
        // (only the authority is under test here)
        assert!(
            teapot_core::http2_translate::wire_authority(
                absolute.request.line.as_ref().expect("line"),
                &absolute.request.headers
            )
            .is_ok()
        );
        absolute.request.headers.push("Host", "tenant.example");
        assert!(
            teapot_core::http2_translate::wire_authority(
                absolute.request.line.as_ref().expect("line"),
                &absolute.request.headers
            )
            .is_err()
        );
        let mut posted = step("/users/x?q=1");
        if let Some(line) = posted.request.line.as_mut() {
            line.method = "POST".into();
        }
        assert_eq!(held(&strict, &planned, &posted), Err(ENDPOINT_CHANGED));
        // Where a macro value is bound the segment may change, but not into
        // a segment that moves the rest of the path.
        let (x, y) = (step("/users/x"), step("/users/y"));
        let route = Route::of(
            &points::Parts::of(&x.request, &x.body),
            &points::Parts::of(&y.request, &y.body),
        );
        assert_eq!(held(&route, &x, &step("/users/t-9")), Ok(()));
        assert_eq!(held(&route, &x, &step("/orders/x")), Err(ENDPOINT_CHANGED));
        assert_eq!(held(&route, &x, &step("/users/..")), Err(ENDPOINT_CHANGED));
        assert_eq!(
            held(&route, &x, &step("/users/a%2Fb")),
            Err(ENDPOINT_CHANGED)
        );
    }

    /// `route` for `template` with `x` and `y` for `{{route}}`, and
    /// whether `q` of `planned` is carried to `fresh` under it.
    fn under_route(template: &str, planned: &str, fresh: &str) -> Result<(), &'static str> {
        use crate::scan::fresh::{Route, same_point};
        let (x, y) = (
            step(&template.replace("{{route}}", "x")),
            step(&template.replace("{{route}}", "y")),
        );
        let route = Route::of(
            &points::Parts::of(&x.request, &x.body),
            &points::Parts::of(&y.request, &y.body),
        );
        let planned = step(planned);
        let point = planned.point("p1:query:q").expect("q");
        let fresh = step(fresh);
        same_point(&route, planned.side(), point, fresh.side())
            .map(|_| ())
            .map_err(|r| r.reason)
    }

    /// Review th-3p9coo: an earlier step binds `route=..`, which pops the
    /// 33rd `a`. The extraction's first 32 segments are the same; the
    /// whole path is not.
    #[test]
    fn a_dot_segment_bound_past_thirty_two_segments_is_refused() {
        let stem = "/a".repeat(33);
        let template = format!("{stem}/{{{{route}}}}/private?q=1");
        let planned = format!("{stem}/t-1/private?q=1");
        assert_eq!(
            under_route(&template, &planned, &format!("{stem}/t-2/private?q=1")),
            Ok(())
        );
        for bound in ["..", ".", "%2e%2e", "..;x", "a%2Fb", ""] {
            assert_eq!(
                under_route(&template, &planned, &format!("{stem}/{bound}/private?q=1")),
                Err(ENDPOINT_CHANGED),
                "{bound}"
            );
        }
        // Without a route every segment is compared, past the 32nd too.
        let planned = linked(step(&planned));
        assert_eq!(
            carried(
                &planned,
                "p1:query:q",
                &step(&format!("{stem}/../private?q=1"))
            ),
            Err(ENDPOINT_CHANGED.to_owned())
        );
        assert_eq!(
            carried(
                &planned,
                "p1:query:q",
                &step(&format!("{stem}/t-1/public?q=1"))
            ),
            Err(ENDPOINT_CHANGED.to_owned())
        );
    }

    /// Review th-3p9coo: the same past the 8192-byte read cap.
    #[test]
    fn a_dot_segment_bound_past_the_path_byte_cap_is_refused() {
        let stem = format!("/{}", "a".repeat(9000));
        let template = format!("{stem}/b/{{{{route}}}}/private?q=1");
        let planned = format!("{stem}/b/t-1/private?q=1");
        assert_eq!(
            under_route(&template, &planned, &format!("{stem}/b/t-2/private?q=1")),
            Ok(())
        );
        assert_eq!(
            under_route(&template, &planned, &format!("{stem}/b/../private?q=1")),
            Err(ENDPOINT_CHANGED)
        );
        let planned = linked(step(&planned));
        assert_eq!(
            carried(
                &planned,
                "p1:query:q",
                &step(&format!("{stem}/b/t-1/public?q=1"))
            ),
            Err(ENDPOINT_CHANGED.to_owned())
        );
    }

    /// A path point is placed in the whole raw path: a change past the
    /// 32nd segment is another endpoint, and a dot segment before the
    /// point that keeps its number is another place.
    #[test]
    fn a_path_point_is_compared_in_the_whole_path() {
        let tail = "/a".repeat(40);
        let planned = linked(step(&format!("/users/7{tail}/edit")));
        assert_eq!(
            carried(
                &planned,
                "p1:path:2",
                &step(&format!("/users/7{tail}/delete"))
            ),
            Err(ENDPOINT_CHANGED.to_owned())
        );
        assert_eq!(
            carried(
                &planned,
                "p1:path:2",
                &step(&format!("/users/8{tail}/edit"))
            ),
            Ok("p1:path:2".to_owned())
        );
    }

    /// `%FF` and `%FE` both read as U+FFFD: `query:%EF%BF%BD` and its `#1`
    /// name whichever comes first. Reordered, each id is another field.
    #[test]
    fn lossy_query_and_form_names_are_told_apart_by_their_raw_bytes() {
        let planned = step("/s?%FF=1&%FE=2");
        let names = ids(&planned, Location::Query);
        assert_eq!(names.len(), 2, "{names:?}");
        let swapped = step("/s?%FE=2&%FF=1");
        assert_eq!(ids(&swapped, Location::Query), names);
        for id in &names {
            assert_eq!(
                carried(&planned, id, &swapped),
                Err(POINT_CHANGED.to_owned()),
                "{id}"
            );
            assert_eq!(
                carried(&planned, id, &step("/s?a=0&%FF=9&%FE=8")),
                Ok(id.clone())
            );
        }
        let form = |body: &[u8]| {
            built(
                "/f",
                &[("Content-Type", b"application/x-www-form-urlencoded")],
                body,
            )
        };
        let planned = form(b"%FF=1&%FE=2");
        let names = ids(&planned, Location::Form);
        assert_eq!(names.len(), 2, "{names:?}");
        for id in &names {
            assert_eq!(
                carried(&planned, id, &form(b"%FE=2&%FF=1")),
                Err(POINT_CHANGED.to_owned()),
                "{id}"
            );
            assert_eq!(carried(&planned, id, &form(b"%FF=3&%FE=4")), Ok(id.clone()));
        }
        // A query name over the name limit is cut in its id.
        let long = |a: &str, b: &str| {
            let stem = "n".repeat(300);
            step(&format!("/s?{stem}{a}=1&{stem}{b}=2"))
        };
        let planned = long("x", "y");
        let names = ids(&planned, Location::Query);
        assert_eq!(names.len(), 2, "{names:?}");
        for id in &names {
            assert_eq!(
                carried(&planned, id, &long("y", "x")),
                Err(POINT_CHANGED.to_owned())
            );
        }
    }

    /// Cookie names are read lossily and cut to the name limit.
    #[test]
    fn invalid_and_overlong_cookie_names_are_told_apart() {
        let jar = |cookie: &[u8]| built("/c", &[("Cookie", cookie)], b"");
        let long_x = [vec![b'c'; 300], b"x".to_vec()].concat();
        let long_y = [vec![b'c'; 300], b"y".to_vec()].concat();
        let cases: [(Vec<u8>, Vec<u8>); 2] = [
            (b"\xFF=1; \xFE=2".to_vec(), b"\xFE=2; \xFF=1".to_vec()),
            (
                [&long_x[..], b"=1; ", &long_y[..], b"=2"].concat(),
                [&long_y[..], b"=2; ", &long_x[..], b"=1"].concat(),
            ),
        ];
        for (was, now) in cases {
            let planned = jar(&was);
            let names = ids(&planned, Location::Cookie);
            assert_eq!(names.len(), 2, "{names:?}");
            assert_eq!(ids(&jar(&now), Location::Cookie), names);
            for id in &names {
                assert_eq!(
                    carried(&planned, id, &jar(&now)),
                    Err(POINT_CHANGED.to_owned()),
                    "{id}"
                );
                assert_eq!(carried(&planned, id, &jar(&was)), Ok(id.clone()));
            }
        }
    }

    /// XML element and attribute names are read lossily and cut too.
    #[test]
    fn invalid_and_overlong_xml_names_are_told_apart() {
        let doc = |body: &[u8]| built("/x", &[("Content-Type", b"application/xml")], body);
        let long_x = [vec![b'e'; 300], b"x".to_vec()].concat();
        let long_y = [vec![b'e'; 300], b"y".to_vec()].concat();
        let element = |a: &[u8], b: &[u8]| {
            [&b"<r><"[..], a, b">1</", a, b"><", b, b">2</", b, b"></r>"].concat()
        };
        let attribute =
            |a: &[u8], b: &[u8]| [&b"<r><i "[..], a, b"=\"1\" ", b, b"=\"2\"/></r>"].concat();
        let cases = [
            (element(&long_x, &long_y), element(&long_y, &long_x)),
            (attribute(&long_x, &long_y), attribute(&long_y, &long_x)),
            (element(b"a\xFF", b"a\xFE"), element(b"a\xFE", b"a\xFF")),
        ];
        for (was, now) in cases {
            let planned = doc(&was);
            // The element `/r/i` that holds the attributes is the same in both.
            let names: Vec<String> = ids(&planned, Location::Xml)
                .into_iter()
                .filter(|id| id != "p1:xml:/r/i")
                .collect();
            assert!(!names.is_empty(), "{:?}", planned.points);
            for id in &names {
                assert_eq!(
                    carried(&planned, id, &doc(&now)),
                    Err(POINT_CHANGED.to_owned()),
                    "{id}"
                );
                assert_eq!(carried(&planned, id, &doc(&was)), Ok(id.clone()));
            }
        }
    }

    /// A nested point's id starts with its outer point's: two cookies whose
    /// names collide give nested points that collide too.
    #[test]
    fn a_nested_point_inherits_its_outer_points_proof() {
        use base64::Engine as _;
        let inner = base64::engine::general_purpose::STANDARD.encode(br#"{"role":"user"}"#);
        let jar = |cookie: Vec<u8>| built("/c", &[("Cookie", &cookie)], b"");
        let was = jar([
            &b"\xFF="[..],
            inner.as_bytes(),
            b"; \xFE=",
            inner.as_bytes(),
        ]
        .concat());
        let now = jar([
            &b"\xFE="[..],
            inner.as_bytes(),
            b"; \xFF=",
            inner.as_bytes(),
        ]
        .concat());
        let nested = ids(&was, Location::Nested);
        assert!(!nested.is_empty(), "{:?}", was.points);
        assert_eq!(ids(&now, Location::Nested), nested);
        for id in &nested {
            assert_eq!(
                carried(&was, id, &now),
                Err(POINT_CHANGED.to_owned()),
                "{id}"
            );
            assert_eq!(carried(&was, id, &was), Ok(id.clone()));
        }
    }

    /// `ctx:timing` writes its control and delays at the fresh build's point
    /// only when it is proved the run's point; else nothing is written.
    #[test]
    fn timing_refuses_a_fresh_request_whose_point_is_another_field() {
        let edit = |payload: &str| PointEdit {
            payload: payload.as_bytes().to_vec(),
            jwt: false,
            document: false,
            append: false,
        };
        let request = TimingRequest {
            control: edit("0"),
            delays: [
                (edit("1"), std::time::Duration::from_secs(1)),
                (edit("2"), std::time::Duration::from_secs(2)),
            ],
            screen: false,
        };
        let planned = linked(step("/users/tea?%FF=1&%FE=2"));
        let point = planned
            .points
            .iter()
            .find(|p| p.location == Location::Query)
            .expect("query")
            .clone();
        let same = step("/users/tea?%FF=3&%FE=4");
        assert_eq!(
            timing_messages(&planned, &same, &point, &request)
                .map(|m| m.len())
                .ok(),
            Some(3)
        );
        for (fresh, word) in [
            (step("/orders/tea?%FF=1&%FE=2"), ENDPOINT_CHANGED),
            (step("/users/tea?%FE=2&%FF=1"), POINT_CHANGED),
            (step("/users/tea?n=1"), POINT_MISSING),
        ] {
            let refused = timing_messages(&planned, &fresh, &point, &request).expect_err(word);
            assert_eq!(refused.refused.as_deref(), Some(word));
        }
    }

    /// bn-1899 re-admits append edits on a macro step: written at the proved
    /// point, after the value as captured.
    #[test]
    fn an_append_edit_on_a_macro_step_is_written_at_the_proved_point() {
        let planned = linked(step("/s?q=te%2Ba&n=1"));
        let point = planned.point("p1:query:q").expect("q").clone();
        let fresh = step("/s?n=2&q=te%2Ba");
        let at = fresh_point(&planned, &fresh, &point).expect("proved");
        let Ok(Message::Request { request, .. }) = written(&fresh, at, &append("'"), &point.value)
        else {
            panic!("written");
        };
        let target = request.line.expect("line").target;
        assert_eq!(target.as_bytes(), b"/s?n=2&q=te%2Ba'");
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
