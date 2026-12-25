//! The probe-first stage (plan 9.2, 12).
//!
//! Before any heavy payload, each planned insertion point gets
//! [`PROBES`] harmless requests, judged against the endpoint's baseline
//! (`teapot_core::baseline`), into a [`Probe`]: where the point
//! [`Probe::reflects`] (the [`Context`]s of the reflected marker), whether it
//! [`Probe::errors`], whether the answer [`Probe::changes`] beyond the
//! reflection, and whether it was [`Probe::blocked`] (a challenge: nothing
//! is concluded). In `quick` and `standard` a check that needs a reaction
//! sends its payloads only where [`Probe::reacted`] ([`payloads_go`]);
//! `thorough` sends them everywhere. [`StageCounts::skipped_silent`] is what
//! the job result reports as skipped for silence.
//!
//! # The requests
//!
//! 1. **The baseline** ([`baseline`]): the endpoint's request unchanged,
//!    `samples` times (the planner's `baseline_requests`,
//!    [`teapot_core::scan::BASELINE_REQUESTS`]), once per endpoint. A
//!    challenged sample makes every point of the endpoint `blocked` with no
//!    probe sent.
//! 2. **Per point**, written by `teapot_core::points::write` with one
//!    [`Markers`] set of the job (seeded by the caller):
//!    - [`ProbeKind::Canary`]: a marker alone (`tp` and 8 hex digits,
//!      [`Weave::Alone`]);
//!    - [`ProbeKind::Special`]: [`SPECIAL`] (`'"<>`) between two copies of a
//!      marker ([`Weave::Surround`]): which of the four came back raw is
//!      [`Probe::unescaped`];
//!    - [`ProbeKind::TypeChange`]: a value of another type. A numeric value
//!      gets a marker appended ([`Weave::Suffix`]: `42tp…`, a number that no
//!      longer parses); any other value becomes a ten-digit number derived
//!      from the point's canary marker.
//!
//!    Harmless strings only: letters, digits and the four characters of
//!    [`SPECIAL`]; no SQL, command or path syntax. A write that cannot be
//!    made ([`teapot_core::points::write::SkipReason`]) sends nothing and is
//!    listed in [`Probe::skipped`].
//!
//! Every send is one admission of the job (`JobRef::admit`, then
//! `ctx.sessions` with the job's options), origin `scan`, tag [`TAG`]. A
//! refused send costs no unit and ends the point's probes
//! ([`Interrupted::Refused`]); a job that ended ends the stage. A send whose
//! outcome is unknown is never sent again. With [`PROBES`] per point and no
//! reaction, the stage sends exactly what the planner's estimate counts:
//! `samples` per endpoint and [`PROBES`] per planned point.
//!
//! # The judgement
//!
//! Each answer is decoded (at most [`MAX_PROBE_BODY`] bytes) and read for
//! the probe's own marker (or number) in the body and in each header value.
//! A reflection in the body gets its [`Context`] (`context.rs`: an HTML
//! tokenizer, JSON, text); one in a header is [`Context::Header`]. Then the
//! reflection is put back to the point's original value ([`context::mask`])
//! and the answer is judged with `Baseline::differs`: a reflection alone is
//! not a change, so a page that echoes `q` is "reflects", not "changes".
//!
//! - **blocked**: the pipeline's challenge verdict on the answer, or a
//!   `Blocked` verdict of the baseline. Recorded with `JobRef::record_block`
//!   (three in a row stop the host for the job) and never read as content:
//!   neither `changes` nor `errors` nor a reflection is taken from it, and
//!   the point's later probes are not sent.
//! - **changes**: the answer differs from the baseline outside what varies on
//!   its own and outside the reflection ([`Probe::changed`] names the
//!   regions, never values).
//! - **errors**: a `5xx` status the baseline never had, or an error text
//!   ([`context::ERROR_SIGNS`]) the baseline samples did not carry.
//!
//! # For the bones that build on this
//!
//! - bn-8gw9 (the scan job): per planned endpoint call [`run`] with the
//!   planned points (matched by id to the representative's extracted
//!   points). bn-1b46 runs endpoints as pipelines at once, so each endpoint
//!   gets its own marker lookup table, while every set uses one scan seed and
//!   draws from one shared ordinal sequence: no token is issued twice in the
//!   scan.
//!   For each work item `payloads_go(work.gated, probes.probe(&id))`; add
//!   each endpoint to a [`StageCounts`] with [`StageCounts::add_endpoint`]
//!   and put it in the job result as `probe` (its `skipped_silent` is the
//!   count of silent points whose payloads were not sent).
//!   [`EndpointProbes::base`] is the endpoint's baseline for `ctx:baseline`.
//! - bn-2hj1 (`ctx.point`'s probe result): [`Probe`] is plain data with
//!   serde; `serde_json::to_value(&probe)` gives the table (fields below,
//!   contexts as their kebab-case codes).
//!
//! Owner: bn-2x8g (M5, notes/m5-layout.md).

mod context;

use std::collections::BTreeSet;
use std::sync::Arc;

use asupersync::Cx;
use serde::{Deserialize, Serialize};
use teapot_api::registry::CommandError;
use teapot_core::baseline::{
    Baseline, Class, MAX_SAMPLES, Options as BaselineOptions, Region, Sample, Summary,
};
use teapot_core::challenge::Matcher;
use teapot_core::decode::{Limits as DecodeLimits, decode_body};
use teapot_core::flow::{Destination, FlowId, Headers, Origin, Request};
use teapot_core::points::write::{
    MarkerTable, Markers, Options as WriteOptions, SkipReason, Source, Weave, write,
};
use teapot_core::points::{Location, Point, PointClass, PointId};
use teapot_core::session::SessionRef;

pub use context::{Context, ERROR_SIGNS};

use super::fresh::{LinkStop, MacroLink, Next, Phase, class_of};
use crate::challenge::Blocked;
use crate::engine::EngineCtx;
use crate::jobs::{AdmitError, JobRef, RequestTarget};
use crate::lua::ops::check::ActiveTarget;
use crate::replay::{Message, Outcome, Send};
use crate::sessions::{SendOptions, SessionRequest, SessionSend, SessionSendError};
use crate::stop::WorkKind;
use crate::upstream::connector::RefusedFor;
use crate::upstream::dial::Dial;
use crate::upstream::resolve::Resolve;

/// Probe requests per point: the planner's
/// [`teapot_core::scan::PROBE_REQUESTS`] (a test holds the two equal).
pub const PROBES: u32 = 3;

/// The characters of the [`ProbeKind::Special`] probe, between two markers.
pub const SPECIAL: &[u8] = b"'\"<>";

/// The tag on every probe flow (beside origin `scan`).
pub const TAG: &str = "scan-probe";

/// Most decoded answer bytes read; the rest is not judged (the baseline
/// hashes bodies over its own 2 MiB anyway).
pub const MAX_PROBE_BODY: usize = teapot_core::baseline::MAX_MODELLED_BODY;

/// Most reflections listed per probe result ([`Probe::seen`]).
pub const MAX_SEEN: usize = 16;

/// Most changed regions listed per probe result ([`Probe::changed`]).
pub const MAX_CHANGED: usize = 16;

/// Most marker hits read in one answer.
const MAX_HITS: usize = 256;

/// The longest middle between two markers of one [`ProbeKind::Special`]
/// probe that still pairs them: `'"<>` escaped as entities is under 30.
const PAIR_WINDOW: usize = 64;

/// The longest header name kept in a [`Seen`].
const MAX_HEADER_NAME: usize = 64;

/// The three probes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ProbeKind {
    /// A marker alone.
    Canary,
    /// [`SPECIAL`] between two copies of a marker.
    Special,
    /// A value of another type (module doc).
    TypeChange,
}

impl ProbeKind {
    /// Every probe, in the order sent.
    pub const ALL: [Self; 3] = [Self::Canary, Self::Special, Self::TypeChange];

    /// The code.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Canary => "canary",
            Self::Special => "special",
            Self::TypeChange => "type-change",
        }
    }
}

/// One reflection of a probe.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Seen {
    /// The probe whose marker came back.
    pub probe: ProbeKind,
    /// Where.
    pub context: Context,
    /// The header (lower case, at most 64 bytes) for [`Context::Header`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub header: Option<String>,
    /// The answer wrote the marker in other than lower case.
    #[serde(default)]
    pub case_folded: bool,
}

/// A probe that was not written (nothing sent).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SkippedWrite {
    /// Which probe.
    pub probe: ProbeKind,
    /// Why (`teapot_core::points::write::SkipReason` code).
    pub reason: SkipReason,
}

/// Why the probes of a point (or of an endpoint) stopped early. Never a
/// judgement.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum Interrupted {
    /// The send was refused before a byte was written (no unit): the
    /// reason code (`out-of-scope`, `ceiling-reached`, ...).
    Refused {
        /// The reason code.
        reason: String,
        /// bn-2dm1e: why, when the selected upstream backend refused it (not
        /// serialized).
        #[serde(skip)]
        backend: Option<Box<RefusedFor>>,
    },
    /// The job stopped work on the host after challenges in a row.
    HostBlocked,
    /// bn-3m6r: the job found the target down (connect failures in a row)
    /// and the send was skipped: this endpoint is untested.
    TargetUnreachable {
        /// The canonical host.
        host: String,
        /// The port.
        port: u16,
    },
    /// Written, and no whole answer came: never sent again.
    Unknown,
    /// The session is paused.
    Paused,
    /// The job is over (a stop, a pass stop, its budget).
    Ended {
        /// The job's end reason.
        reason: String,
    },
}

impl Interrupted {
    /// True when nothing more can be sent in this job.
    #[must_use]
    pub const fn ends_stage(&self) -> bool {
        matches!(self, Self::Ended { .. })
    }
}

/// What the probes saw at one point: `ctx.point`'s probe result and the
/// planner's gate. Plain data; values never appear (regions and contexts
/// only).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Probe {
    /// The point.
    pub point: PointId,
    /// Its location.
    pub location: Location,
    /// Its class.
    pub class: PointClass,
    /// Where a marker came back: each context once, sorted. Empty when the
    /// point does not reflect.
    pub reflects: Vec<Context>,
    /// Which of `'`, `"`, `<`, `>` came back unescaped between the two
    /// markers of the special probe, in that order.
    pub unescaped: Vec<String>,
    /// A probe got a new `5xx` or a new error text.
    pub errors: bool,
    /// A probe's answer differed from the baseline beyond its reflection.
    pub changes: bool,
    /// A probe (or the baseline) was challenged: nothing is concluded.
    pub blocked: bool,
    /// bn-34b72: by whom (not serialized).
    #[serde(skip)]
    pub by: Option<Blocked>,
    /// Requests written for this point (each one unit).
    pub sent: u32,
    /// The reflections (at most [`MAX_SEEN`]).
    pub seen: Vec<Seen>,
    /// The regions that changed (at most [`MAX_CHANGED`]).
    pub changed: Vec<Region>,
    /// What showed an error: `status 500`, or an [`ERROR_SIGNS`] text.
    pub error_signs: Vec<String>,
    /// Probes not written, and why.
    pub skipped: Vec<SkippedWrite>,
    /// The probe flows, in the order sent.
    pub flows: Vec<u64>,
    /// Why the probes stopped early.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interrupted: Option<Interrupted>,
}

impl Probe {
    fn new(point: &Point) -> Self {
        Self {
            point: point.id.clone(),
            location: point.location,
            class: point.class,
            reflects: Vec::new(),
            unescaped: Vec::new(),
            errors: false,
            changes: false,
            blocked: false,
            by: None,
            sent: 0,
            seen: Vec::new(),
            changed: Vec::new(),
            error_signs: Vec::new(),
            skipped: Vec::new(),
            flows: Vec::new(),
            interrupted: None,
        }
    }

    /// The point reflects, errors or changes the answer: heavy payloads go
    /// here in every profile.
    #[must_use]
    pub const fn reacted(&self) -> bool {
        !self.reflects.is_empty() || self.errors || self.changes
    }

    /// Every probe was judged (none interrupted, none blocked) and nothing
    /// reacted: the point is silent.
    #[must_use]
    pub const fn silent(&self) -> bool {
        !self.reacted() && !self.blocked && self.interrupted.is_none()
    }
}

/// Whether a check's payloads go to a point.
///
/// Always when its work item is not gated (`teapot_core::scan::Work::gated`
/// is false in `thorough` and for a check that does not need a reaction),
/// else only where the probe saw a reaction. No probe (the stage did not
/// reach the point): not when gated.
#[must_use]
pub fn payloads_go(gated: bool, probe: Option<&Probe>) -> bool {
    !gated || probe.is_some_and(Probe::reacted)
}

/// The baseline of one endpoint: its request unchanged, `samples` times.
#[derive(Debug, Clone)]
pub struct EndpointBaseline {
    baseline: Baseline,
    /// What it saw (no values).
    pub summary: Summary,
    /// The sample flows.
    pub flows: Vec<u64>,
    /// A sample was challenged (by the pipeline's verdict or a signature):
    /// nothing is judged against it.
    pub blocked: Option<Blocked>,
    signs: u32,
}

impl EndpointBaseline {
    /// The baseline (for `ctx:baseline`, bn-2hj1).
    #[must_use]
    pub const fn baseline(&self) -> &Baseline {
        &self.baseline
    }
}

/// The probe stage at one endpoint.
#[derive(Debug, Clone, Serialize)]
pub struct EndpointProbes {
    /// The representative flow.
    pub flow: u64,
    /// The baseline's summary, when one was built.
    pub baseline: Option<Summary>,
    /// One result per point given, in that order (a point the stage could
    /// not reach has `interrupted` set and `sent` 0).
    pub probes: Vec<Probe>,
    /// Requests written at this endpoint, baseline included.
    pub sent: u64,
    /// Why the stage stopped early here.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub interrupted: Option<Interrupted>,
    /// The baseline itself (not serialized).
    #[serde(skip)]
    pub base: Option<EndpointBaseline>,
}

impl EndpointProbes {
    /// The result of point `id`.
    #[must_use]
    pub fn probe(&self, id: &PointId) -> Option<&Probe> {
        self.probes.iter().find(|p| &p.point == id)
    }
}

/// The stage's counts for a job result.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StageCounts {
    /// Points given to the stage.
    pub points: u64,
    /// Points that reflected, errored or changed.
    pub reacted: u64,
    /// Points judged silent.
    pub silent: u64,
    /// Points blocked (a challenge at the point or at its baseline).
    pub blocked: u64,
    /// Points whose probes stopped early without a reaction.
    pub incomplete: u64,
    /// Silent points where a gated check's payloads were not sent: "points
    /// skipped as silent" (plan 12).
    pub skipped_silent: u64,
    /// Requests the stage wrote, baselines included.
    pub requests: u64,
}

impl StageCounts {
    /// Adds another stage's counts (bn-1b46: the scan applies its endpoint
    /// pipelines' slots in plan order, and every field is a sum).
    pub const fn add_counts(&mut self, other: &Self) {
        self.points += other.points;
        self.reacted += other.reacted;
        self.silent += other.silent;
        self.blocked += other.blocked;
        self.incomplete += other.incomplete;
        self.skipped_silent += other.skipped_silent;
        self.requests += other.requests;
    }

    /// Counts one point's result; `gated` is true when any check planned at
    /// the point is gated (`Work::gated`).
    pub const fn record(&mut self, probe: &Probe, gated: bool) {
        self.points += 1;
        // bn-34b72: blocked first. A point that reacted before a challenge is
        // not tested either.
        if probe.blocked {
            self.blocked += 1;
        } else if probe.reacted() {
            self.reacted += 1;
        } else if probe.interrupted.is_some() {
            self.incomplete += 1;
        } else {
            self.silent += 1;
            if gated {
                self.skipped_silent += 1;
            }
        }
    }

    /// Counts an endpoint: its requests and each point's result, `gated`
    /// telling whether a point has a gated check.
    pub fn add_endpoint(&mut self, endpoint: &EndpointProbes, gated: impl Fn(&PointId) -> bool) {
        self.requests += endpoint.sent;
        for probe in &endpoint.probes {
            self.record(probe, gated(&probe.point));
        }
    }
}

/// What the stage needs besides the job.
#[derive(Debug)]
pub struct Env<'a, R, D: Dial> {
    /// The session sender (`ctx.sessions`).
    pub sender: &'a SessionSend<R, D>,
    /// The challenge signatures in force (`ctx.challenges.matcher()`).
    pub matcher: Arc<Matcher>,
    /// The session every send goes as; `None` sends the request as stored.
    pub session: Option<SessionRef>,
}

/// bn-3w0b: the endpoint is a macro step (`scan start --macro`): every send
/// is built from the current values (`super::fresh`).
#[derive(Debug, Clone, Copy)]
pub struct Fresh<'a> {
    /// The macro link.
    pub link: &'a MacroLink,
    /// The engine (the earlier steps run through its runner).
    pub engine: &'a EngineCtx,
}

/// The endpoint probed: its representative request and that request's
/// points.
#[derive(Debug, Clone, Copy)]
pub struct Endpoint<'a> {
    /// The representative flow (each send's parent).
    pub flow: FlowId,
    /// Its request as stored.
    pub request: &'a Request,
    /// Its body as stored (content coding kept); `None` for no body.
    pub stored_body: Option<&'a [u8]>,
    /// Its body content-decoded: what the points were extracted from.
    pub body: &'a [u8],
    /// Its points (`teapot_core::points::extract`), nested points' outers
    /// included.
    pub points: &'a [Point],
    /// Where it goes.
    pub destination: &'a Destination,
    /// `GET /path` for labels and refusal rows (never a value).
    pub listed: &'a str,
    /// bn-3w0b: a macro step's link; `None` for a flow of history.
    pub fresh: Option<Fresh<'a>>,
}

impl Endpoint<'_> {
    fn source(&self) -> Source<'_> {
        let src = Source::new(self.request, self.body, self.points);
        match self.stored_body {
            Some(raw) if self.request.headers.contains(b"content-encoding") => {
                src.with_raw_body(raw)
            }
            _ => src,
        }
    }

    fn target(&self) -> RequestTarget {
        RequestTarget::new(
            self.destination.scheme.as_str(),
            self.destination.host.clone(),
            self.destination.port,
        )
    }
}

/// One answer, as far as a judgement needs it.
struct Answer {
    flow: Option<FlowId>,
    status: Option<u16>,
    headers: Headers,
    body: Vec<u8>,
    blocked: Option<Blocked>,
}

fn decoded(headers: &Headers, wire: &[u8]) -> Vec<u8> {
    let limits = DecodeLimits {
        max_output: MAX_PROBE_BODY,
        ..DecodeLimits::default()
    };
    match decode_body(headers, wire, &limits) {
        Ok(d) if !d.codings.is_empty() => d.data,
        _ => wire.get(..MAX_PROBE_BODY).unwrap_or(wire).to_vec(),
    }
}

/// Why the job skipped a send: the target is down (kept as seen here,
/// bn-3m6r), or the host is blocked.
fn skipped_as(skipped: &crate::jobs::Skipped, port: u16) -> Interrupted {
    if skipped.reason == crate::jobs::unreachable::HOST_UNREACHABLE {
        Interrupted::TargetUnreachable {
            host: skipped.host.clone(),
            port,
        }
    } else {
        Interrupted::HostBlocked
    }
}

/// One admission and one send (`Err`: why nothing more goes to this point).
/// `to` (bn-3w0b) is a macro step's current build: its destination, parent
/// and the names it sets go with the send.
#[allow(
    clippy::too_many_arguments,
    reason = "the stage's context, the send, and bn-3w0b's current build"
)]
async fn send_one<R: Resolve + 'static, D: Dial>(
    cx: &Cx,
    env: &Env<'_, R, D>,
    job: &JobRef,
    endpoint: &Endpoint<'_>,
    to: Option<&ActiveTarget>,
    message: Message,
    label: String,
    written: &mut u32,
) -> Result<Answer, Interrupted> {
    let target = to.map_or_else(
        || endpoint.target(),
        |t| {
            RequestTarget::new(
                t.destination.scheme.as_str(),
                t.destination.host.clone(),
                t.destination.port,
            )
        },
    );
    let admission = match job.admit(cx, label.clone(), &target).await {
        Ok(a) => a,
        Err(AdmitError::Ended(ended)) => {
            return Err(Interrupted::Ended {
                reason: ended.reason,
            });
        }
        Err(AdmitError::Skipped(skipped)) => return Err(skipped_as(&skipped, target.port)),
    };
    let (destination, parent) = to.map_or_else(
        || (endpoint.destination.clone(), Some(endpoint.flow)),
        |t| (t.destination.clone(), t.parent),
    );
    let mut send = Send::replay(message, destination, parent);
    send.origin = Origin::Scan;
    send.kind = WorkKind::Job;
    send.label = label;
    send.follow = 0;
    send.keep_answer = true;
    send.tags = vec![TAG.to_owned()];
    send.job = Some(job.id());
    let mut options = SendOptions::default().in_job(job.clone());
    if let Some(t) = to
        && !t.set_by_caller.is_empty()
    {
        options = options.caller_set(t.set_by_caller.clone());
    }
    let request = SessionRequest::new(send, env.session.clone()).with_options(options);
    // Boxed: a send's future is large (clippy large_futures).
    let answered = match Box::pin(env.sender.send(cx, request)).await {
        Ok(answered) => answered,
        Err(error) => {
            let e = CommandError::from(&error);
            admission.refused(e.reason(), endpoint.listed);
            if let Some(blocked) = error.blocked() {
                job.record_block(&target.host, Some(&blocked));
            }
            return Err(match error {
                SessionSendError::Paused { .. } => Interrupted::Paused,
                _ => Interrupted::Refused {
                    reason: e.reason().to_owned(),
                    backend: error.backend_refusal().cloned().map(Box::new),
                },
            });
        }
    };
    admission.sent();
    *written += 1;
    let blocked = answered.blocked().cloned();
    if !answered.job_block_accounted() {
        job.record_block(&target.host, blocked.as_ref());
    }
    if answered.relogin.as_ref().is_some_and(|used| used.paused) {
        return Err(Interrupted::Paused);
    }
    let Some(hop) = answered.replayed.hops.into_iter().next() else {
        job.error();
        return Err(Interrupted::Unknown);
    };
    match &hop.outcome {
        Outcome::Complete => {}
        Outcome::Unknown { .. } => {
            job.error();
            return Err(Interrupted::Unknown);
        }
        Outcome::Stopped { .. } => {
            return Err(job
                .ending()
                .map_or(Interrupted::Unknown, |_| Interrupted::Ended {
                    reason: "stopped".to_owned(),
                }));
        }
    }
    let answer = hop.answer.map(|a| *a);
    let headers = answer
        .as_ref()
        .and_then(|a| a.response.as_ref())
        .map_or_else(Headers::default, |r| r.headers.clone());
    let body = answer
        .and_then(|a| a.response_body)
        .map_or_else(Vec::new, |w| decoded(&headers, &w));
    Ok(Answer {
        flow: hop.flow,
        status: hop.status,
        headers,
        body,
        blocked,
    })
}

/// bn-3w0b: one request to a macro step through its link: `make` writes it
/// into the current build (`None`: it cannot be written, nothing sent), and
/// the expiry protocol runs (`super::fresh`: a control, one retry after the
/// earlier steps ran again). The answer taken, with what `make` gave beside
/// the message.
#[allow(
    clippy::too_many_arguments,
    reason = "send_one's arguments, the link and the request's key"
)]
async fn send_fresh<R: Resolve + 'static, D: Dial, X>(
    cx: &Cx,
    env: &Env<'_, R, D>,
    job: &JobRef,
    endpoint: &Endpoint<'_>,
    fresh: Fresh<'_>,
    key: &str,
    label: &str,
    written: &mut u32,
    mut make: impl FnMut(&ActiveTarget) -> Option<(Message, X)>,
) -> Result<Option<(Answer, X)>, Interrupted> {
    let mut turn = fresh.link.turn(key);
    let mut first: Option<(Answer, X)> = None;
    loop {
        let target = fresh
            .link
            .target(cx, fresh.engine, job, env.session.as_ref())
            .await
            .map_err(|stop| match stop {
                // bn-wgw2: the build is not the planned endpoint (a
                // baseline sample, a probe or a control alike): nothing is
                // sent, and it is refused as any send is.
                LinkStop::Drifted(drift) => Interrupted::Refused {
                    reason: drift.reason.to_owned(),
                    backend: None,
                },
                stop => Interrupted::Ended {
                    reason: stop.reason(),
                },
            })?;
        match turn.phase() {
            Phase::Send => {
                let Some((message, extra)) = make(&target) else {
                    return Ok(None);
                };
                let answer = send_one(
                    cx,
                    env,
                    job,
                    endpoint,
                    Some(&target),
                    message,
                    label.to_owned(),
                    written,
                )
                .await?;
                let class = class_of(answer.status, answer.blocked.is_some());
                if turn.answered(Some(class)) == Next::Control {
                    first = Some((answer, extra));
                } else {
                    return Ok(Some((answer, extra)));
                }
            }
            Phase::Control => {
                let Some(message) = target.original() else {
                    return Ok(first);
                };
                let answer = send_one(
                    cx,
                    env,
                    job,
                    endpoint,
                    Some(&target),
                    message,
                    format!("{label} (control)"),
                    written,
                )
                .await?;
                if turn.answered(Some(class_of(answer.status, answer.blocked.is_some())))
                    != Next::Retry
                {
                    return Ok(first);
                }
            }
        }
    }
}

/// Sends the baseline of `endpoint`: its request unchanged, `samples` times
/// (1 to [`MAX_SAMPLES`]; the planner's `baseline_requests`).
///
/// # Errors
///
/// Why a sample could not be had ([`Interrupted`]); with the requests
/// written so far.
pub async fn baseline<R: Resolve + 'static, D: Dial>(
    cx: &Cx,
    env: &Env<'_, R, D>,
    job: &JobRef,
    endpoint: &Endpoint<'_>,
    samples: u32,
) -> Result<(EndpointBaseline, u32), (Interrupted, u32)> {
    let samples = samples.clamp(1, u32::try_from(MAX_SAMPLES).unwrap_or(u32::MAX));
    let mut written = 0;
    let mut answers = Vec::new();
    for n in 1..=samples {
        let message = Message::Request {
            request: Box::new(endpoint.request.clone()),
            body: endpoint.stored_body.map(<[u8]>::to_vec),
        };
        let label = format!(
            "scan probe flow {}: baseline {n} of {samples}",
            endpoint.flow.0
        );
        let sent = match endpoint.fresh {
            None => send_one(cx, env, job, endpoint, None, message, label, &mut written).await,
            Some(fresh) => {
                let make = |t: &ActiveTarget| t.original().map(|m| (m, ()));
                let got = send_fresh(
                    cx,
                    env,
                    job,
                    endpoint,
                    fresh,
                    "baseline",
                    &label,
                    &mut written,
                    make,
                )
                .await;
                match got {
                    Ok(Some((answer, ()))) => {
                        // The first sample is the checks' `ctx.flow` and
                        // every later send's parent.
                        if let Some(flow) = answer.flow {
                            fresh.link.set_base(fresh.engine, flow).await;
                        }
                        Ok(answer)
                    }
                    Ok(None) => Err(Interrupted::Unknown),
                    Err(e) => Err(e),
                }
            }
        };
        match sent {
            Ok(answer) => {
                let challenged = answer.blocked.is_some();
                answers.push(answer);
                // A challenge is not a sample: stop asking.
                if challenged {
                    break;
                }
            }
            Err(stop) => return Err((stop, written)),
        }
    }
    let list: Vec<Sample<'_>> = answers
        .iter()
        .map(|a| Sample::new(a.status, &a.headers, &a.body))
        .collect();
    let options = BaselineOptions {
        challenge: Some(&env.matcher),
    };
    // At least one answer and at most MAX_SAMPLES: `of_with` cannot refuse.
    let Ok(baseline) = Baseline::of_with(&list, &options) else {
        return Err((Interrupted::Unknown, written));
    };
    let blocked = answers
        .iter()
        .find_map(|a| a.blocked.clone())
        .or_else(|| baseline.blocked().cloned().map(Blocked::from));
    let signs = answers
        .iter()
        .fold(0, |acc, a| acc | context::error_signs(&a.body));
    let summary = baseline.summary();
    Ok((
        EndpointBaseline {
            baseline,
            summary,
            flows: answers.iter().filter_map(|a| a.flow.map(|f| f.0)).collect(),
            blocked,
            signs,
        },
        written,
    ))
}

/// Is `value` a number (`-12`, `3.5`)?
fn numeric(value: &str) -> bool {
    let digits = value.strip_prefix('-').unwrap_or(value);
    let mut parts = digits.splitn(2, '.');
    let whole = parts.next().unwrap_or_default();
    let frac = parts.next();
    (1..=18).contains(&whole.len())
        && whole.bytes().all(|b| b.is_ascii_digit())
        && frac
            .is_none_or(|f| !f.is_empty() && f.len() <= 18 && f.bytes().all(|b| b.is_ascii_digit()))
}

/// The ten-digit number of the type-change probe, from the canary's marker
/// (or a fixed number when the canary was not written).
fn number_of(canary: Option<&str>) -> String {
    let n = canary
        .and_then(|t| t.get(2..))
        .and_then(|hex| u32::from_str_radix(hex, 16).ok())
        .map_or(4_000_000_007, |n| {
            4_000_000_000 + u64::from(n % 1_000_000_000)
        });
    n.to_string()
}

/// What one probe wrote: the bytes to find again and how to put the
/// original back.
struct Written {
    kind: ProbeKind,
    /// The marker token, for marker probes.
    token: Option<String>,
    /// The bytes searched for when there is no marker (the number).
    plain: Option<Vec<u8>>,
    /// What a found reflection is replaced with before judging.
    restore: Vec<u8>,
}

/// One probe's reflections in an answer.
struct Found {
    /// Body offsets of the marker (or number), ascending.
    body: Vec<(usize, bool)>,
    /// Header indexes whose value holds it.
    headers: Vec<(usize, bool)>,
}

fn find(table: &MarkerTable, written: &Written, answer: &Answer) -> Found {
    let hits = |bytes: &[u8]| -> Vec<(usize, bool)> {
        match (&written.token, &written.plain) {
            (Some(token), _) => table
                .scan(bytes)
                .into_iter()
                .filter(|r| &r.record.token == token)
                .map(|r| (r.offset, r.case_folded))
                .collect(),
            (None, Some(plain)) => context::find_all(bytes, plain, MAX_HITS)
                .into_iter()
                .map(|at| (at, false))
                .collect(),
            (None, None) => Vec::new(),
        }
    };
    let headers = answer
        .headers
        .iter()
        .enumerate()
        .filter_map(|(i, h)| hits(h.value()).first().map(|&(_, folded)| (i, folded)))
        .collect();
    Found {
        body: hits(&answer.body),
        headers,
    }
}

/// What is searched for: the marker or the number.
fn needle(written: &Written) -> &[u8] {
    written.token.as_ref().map_or_else(
        || written.plain.as_deref().unwrap_or_default(),
        String::as_bytes,
    )
}

/// For the special probe: the spans from an opening marker to its closing
/// one (`PAIR_WINDOW` apart at most), and the markers left alone.
fn pairs(offsets: &[usize], len: usize) -> (Vec<(usize, usize)>, Vec<usize>) {
    let mut spans = Vec::new();
    let mut alone = Vec::new();
    let mut i = 0;
    while let Some(&a) = offsets.get(i) {
        match offsets.get(i + 1) {
            Some(&b) if b >= a + len && b - (a + len) <= PAIR_WINDOW => {
                spans.push((a, b + len));
                i += 2;
            }
            _ => {
                alone.push(a);
                i += 1;
            }
        }
    }
    (spans, alone)
}

/// Judges one answer into `probe`. False when the point's probes stop here
/// (blocked).
fn judge(
    probe: &mut Probe,
    base: &EndpointBaseline,
    matcher: &Matcher,
    table: &MarkerTable,
    written: &Written,
    answer: &Answer,
) -> bool {
    if answer.blocked.is_some() {
        probe.blocked = true;
        probe.by.clone_from(&answer.blocked);
        return false;
    }
    let found = find(table, written, answer);
    let spans = body_reflections(probe, written, answer, &found);
    let headers = header_reflections(probe, written, answer, &found);
    let body = context::mask(&answer.body, &spans, &written.restore);
    let verdict = base.baseline.differs_with(
        &Sample::new(answer.status, &headers, &body),
        &BaselineOptions {
            challenge: Some(matcher),
        },
    );
    if let Class::Blocked {
        vendor, signature, ..
    } = &verdict.class
    {
        probe.blocked = true;
        probe.by = Some(Blocked::Challenge {
            vendor: vendor.clone(),
            signature: signature.clone(),
        });
        return false;
    }
    if verdict.is_different() {
        probe.changes = true;
        for change in verdict.changes() {
            if probe.changed.len() < MAX_CHANGED && !probe.changed.contains(&change.region) {
                probe.changed.push(change.region.clone());
            }
        }
    }
    note_errors(probe, base, answer.status, &body);
    true
}

/// Notes the body reflections of `found` in `probe` (contexts, and for the
/// special probe which characters came back raw); the spans to put back.
fn body_reflections(
    probe: &mut Probe,
    written: &Written,
    answer: &Answer,
    found: &Found,
) -> Vec<(usize, usize)> {
    let len = needle(written).len();
    let offsets: Vec<usize> = found.body.iter().map(|&(at, _)| at).collect();
    let (spans, openers) = if written.kind == ProbeKind::Special {
        let (pairs, alone) = pairs(&offsets, len);
        for &(a, b) in &pairs {
            let middle = answer.body.get(a + len..b - len).unwrap_or_default();
            for &c in SPECIAL {
                let text = char::from(c).to_string();
                if middle.contains(&c) && !probe.unescaped.contains(&text) {
                    probe.unescaped.push(text);
                }
            }
        }
        probe
            .unescaped
            .sort_by_key(|c| SPECIAL.iter().position(|s| c.as_bytes().first() == Some(s)));
        // The context of a pair is where its opening marker is: the
        // characters after it may have moved the tokenizer.
        let mut openers: Vec<usize> = pairs
            .iter()
            .map(|&(a, _)| a)
            .chain(alone.iter().copied())
            .collect();
        openers.sort_unstable();
        let mut spans: Vec<(usize, usize)> = pairs
            .into_iter()
            .chain(alone.into_iter().map(|a| (a, a + len)))
            .collect();
        spans.sort_unstable();
        (spans, openers)
    } else {
        (offsets.iter().map(|&a| (a, a + len)).collect(), offsets)
    };
    let content_types: Vec<&[u8]> = answer.headers.get_all(b"content-type").collect();
    let kind = context::body_kind(&content_types, &answer.body);
    let contexts = context::classify(kind, &answer.body, &openers);
    for (&at, context) in openers.iter().zip(contexts) {
        let folded = found.body.iter().any(|&(o, f)| o == at && f);
        note_seen(probe, written.kind, context, None, folded);
    }
    spans
}

/// Notes the header reflections of `found` in `probe`; the headers with
/// each reflection put back.
fn header_reflections(
    probe: &mut Probe,
    written: &Written,
    answer: &Answer,
    found: &Found,
) -> Headers {
    let len = needle(written).len();
    let mut headers = answer.headers.clone();
    for &(i, folded) in &found.headers {
        let Some(header) = headers.get_mut(i) else {
            continue;
        };
        let name = String::from_utf8_lossy(header.name()).to_ascii_lowercase();
        let name: String = name.chars().take(MAX_HEADER_NAME).collect();
        note_seen(probe, written.kind, Context::Header, Some(name), folded);
        let value = header.value().to_vec();
        // Tokens are lower-case hex: a folded copy finds them in any case.
        let at: Vec<(usize, usize)> =
            context::find_all(&value.to_ascii_lowercase(), needle(written), MAX_HITS)
                .into_iter()
                .map(|a| (a, a + len))
                .collect();
        header.set_value(context::mask(&value, &at, &written.restore));
    }
    headers
}

/// A new `5xx`, or an error text the baseline did not carry.
fn note_errors(probe: &mut Probe, base: &EndpointBaseline, status: Option<u16>, body: &[u8]) {
    if let Some(status) = status
        && status >= 500
        && !base.baseline.statuses().contains(&Some(status))
    {
        probe.errors = true;
        let sign = format!("status {status}");
        if !probe.error_signs.contains(&sign) {
            probe.error_signs.push(sign);
        }
    }
    let new = context::error_signs(body) & !base.signs;
    for (i, sign) in ERROR_SIGNS.iter().enumerate() {
        if new & (1 << i) != 0 {
            probe.errors = true;
            if !probe.error_signs.iter().any(|s| s == sign) {
                probe.error_signs.push((*sign).to_owned());
            }
        }
    }
}

fn note_seen(
    probe: &mut Probe,
    kind: ProbeKind,
    context: Context,
    header: Option<String>,
    case_folded: bool,
) {
    if !probe.reflects.contains(&context) {
        probe.reflects.push(context);
        probe.reflects.sort_unstable();
    }
    let seen = Seen {
        probe: kind,
        context,
        header,
        case_folded,
    };
    if probe.seen.len() < MAX_SEEN && !probe.seen.contains(&seen) {
        probe.seen.push(seen);
    }
}

/// What the probe `kind` writes at `point`: the weave and payload.
fn plan(kind: ProbeKind, point: &Point, canary: Option<&str>) -> (Option<Weave>, Vec<u8>, Vec<u8>) {
    let value = point.value.as_bytes().to_vec();
    match kind {
        ProbeKind::Canary => (Some(Weave::Alone), Vec::new(), value),
        ProbeKind::Special => (Some(Weave::Surround), SPECIAL.to_vec(), value),
        ProbeKind::TypeChange if numeric(&point.value) => {
            // `42tp…`: the reflection is the value then the marker, so the
            // marker alone is taken out.
            (Some(Weave::Suffix), value, Vec::new())
        }
        ProbeKind::TypeChange => (None, number_of(canary).into_bytes(), value),
    }
}

/// Probes one point (module doc) against `base`. Never fails: a stop is in
/// [`Probe::interrupted`].
pub async fn probe_point<R: Resolve + 'static, D: Dial>(
    cx: &Cx,
    env: &Env<'_, R, D>,
    job: &JobRef,
    endpoint: &Endpoint<'_>,
    base: &EndpointBaseline,
    point: &Point,
    markers: &mut Markers,
) -> Probe {
    let mut probe = Probe::new(point);
    if base.blocked.is_some() {
        probe.blocked = true;
        probe.by.clone_from(&base.blocked);
        return probe;
    }
    if let Some(fresh) = endpoint.fresh {
        return Box::pin(probe_fresh(
            cx, env, job, endpoint, fresh, base, point, markers, probe,
        ))
        .await;
    }
    let src = endpoint.source();
    let mut canary: Option<String> = None;
    let weave = markers.weave;
    for kind in ProbeKind::ALL {
        let (with, payload, restore) = plan(kind, point, canary.as_deref());
        let outcome = match with {
            Some(w) => {
                markers.weave = w;
                let out = write(
                    &src,
                    point,
                    &payload,
                    &WriteOptions::default(),
                    Some(markers),
                );
                markers.weave = weave;
                out
            }
            None => write(&src, point, &payload, &WriteOptions::default(), None),
        };
        let Some(edited) = outcome.edited else {
            if let Some(reason) = outcome.report.skip {
                probe.skipped.push(SkippedWrite {
                    probe: kind,
                    reason,
                });
            }
            continue;
        };
        let token = outcome.report.marker;
        if kind == ProbeKind::Canary {
            canary.clone_from(&token);
        }
        let written = Written {
            kind,
            plain: token.is_none().then(|| payload.clone()),
            token,
            restore,
        };
        let message = Message::Request {
            body: edited.body().map(<[u8]>::to_vec),
            request: Box::new(edited.request),
        };
        let label = format!(
            "scan probe flow {}: {} {}",
            endpoint.flow.0,
            point.id,
            kind.as_str()
        );
        let answer = match send_one(
            cx,
            env,
            job,
            endpoint,
            None,
            message,
            label,
            &mut probe.sent,
        )
        .await
        {
            Ok(answer) => answer,
            Err(stop) => {
                probe.interrupted = Some(stop);
                break;
            }
        };
        if let Some(flow) = answer.flow {
            probe.flows.push(flow.0);
        }
        if !judge(
            &mut probe,
            base,
            &env.matcher,
            markers.table(),
            &written,
            &answer,
        ) {
            break;
        }
    }
    probe
}

/// What one probe writes into a build of `point`: the message and how its
/// answer is read; `Err` the skip reason (nothing sent).
fn write_probe(
    src: &Source<'_>,
    point: &Point,
    kind: ProbeKind,
    canary: Option<&str>,
    markers: &mut Markers,
) -> Result<(Message, Written), Option<SkipReason>> {
    let (with, payload, restore) = plan(kind, point, canary);
    let weave = markers.weave;
    let outcome = match with {
        Some(w) => {
            markers.weave = w;
            let out = write(
                src,
                point,
                &payload,
                &WriteOptions::default(),
                Some(markers),
            );
            markers.weave = weave;
            out
        }
        None => write(src, point, &payload, &WriteOptions::default(), None),
    };
    let Some(edited) = outcome.edited else {
        return Err(outcome.report.skip);
    };
    let token = outcome.report.marker;
    let written = Written {
        kind,
        plain: token.is_none().then(|| payload.clone()),
        token,
        restore,
    };
    let message = Message::Request {
        body: edited.body().map(<[u8]>::to_vec),
        request: Box::new(edited.request),
    };
    Ok((message, written))
}

/// bn-3w0b: [`probe_point`] at a macro step: each probe is written into the
/// build with the current values (the point found by id) and sent through
/// the link, key `probe:<point>`.
#[allow(
    clippy::too_many_arguments,
    reason = "probe_point's arguments and the link"
)]
async fn probe_fresh<R: Resolve + 'static, D: Dial>(
    cx: &Cx,
    env: &Env<'_, R, D>,
    job: &JobRef,
    endpoint: &Endpoint<'_>,
    fresh: Fresh<'_>,
    base: &EndpointBaseline,
    point: &Point,
    markers: &mut Markers,
    mut probe: Probe,
) -> Probe {
    let key = format!("probe:{}", point.id.as_str());
    let mut canary: Option<String> = None;
    for kind in ProbeKind::ALL {
        let label = format!("scan probe macro step: {} {}", point.id, kind.as_str());
        let mut skipped: Option<SkipReason> = None;
        let make = |t: &ActiveTarget| {
            // bn-1899: the planned point, proved in the fresh build; never
            // the planned point at its old position.
            let planned = super::fresh::Side {
                destination: endpoint.destination,
                request: endpoint.request,
                body: endpoint.body,
                points: endpoint.points,
            };
            let Ok(at) = fresh.link.same_point(planned, point, t.side()) else {
                skipped = Some(SkipReason::PointChanged);
                return None;
            };
            let src = Source::new(&t.request, &t.body, &t.points);
            match write_probe(&src, at, kind, canary.as_deref(), markers) {
                Ok(v) => Some(v),
                Err(reason) => {
                    skipped = reason;
                    None
                }
            }
        };
        let got = send_fresh(
            cx,
            env,
            job,
            endpoint,
            fresh,
            &key,
            &label,
            &mut probe.sent,
            make,
        )
        .await;
        let (answer, written) = match got {
            Ok(Some(v)) => v,
            Ok(None) => {
                if let Some(reason) = skipped {
                    probe.skipped.push(SkippedWrite {
                        probe: kind,
                        reason,
                    });
                }
                continue;
            }
            Err(stop) => {
                probe.interrupted = Some(stop);
                break;
            }
        };
        if kind == ProbeKind::Canary {
            canary.clone_from(&written.token);
        }
        if let Some(flow) = answer.flow {
            probe.flows.push(flow.0);
        }
        if !judge(
            &mut probe,
            base,
            &env.matcher,
            markers.table(),
            &written,
            &answer,
        ) {
            break;
        }
    }
    probe
}

/// The whole stage at one endpoint.
///
/// The baseline (`samples` requests), then [`probe_point`] for each of
/// `points` in order. Never fails: a stop is in
/// [`EndpointProbes::interrupted`] and in each point it left unprobed.
pub async fn run<R: Resolve + 'static, D: Dial>(
    cx: &Cx,
    env: &Env<'_, R, D>,
    job: &JobRef,
    endpoint: &Endpoint<'_>,
    points: &[&Point],
    samples: u32,
    markers: &mut Markers,
) -> EndpointProbes {
    let mut out = EndpointProbes {
        flow: endpoint.flow.0,
        baseline: None,
        probes: Vec::with_capacity(points.len()),
        sent: 0,
        interrupted: None,
        base: None,
    };
    let unreached = |point: &Point, why: &Interrupted| {
        let mut probe = Probe::new(point);
        probe.interrupted = Some(why.clone());
        probe
    };
    let base = match baseline(cx, env, job, endpoint, samples).await {
        Ok((base, written)) => {
            out.sent += u64::from(written);
            base
        }
        Err((why, written)) => {
            out.sent += u64::from(written);
            out.probes = points.iter().map(|p| unreached(p, &why)).collect();
            out.interrupted = Some(why);
            return out;
        }
    };
    out.baseline = Some(base.summary.clone());
    let mut points = points.iter();
    for point in points.by_ref() {
        let probe = probe_point(cx, env, job, endpoint, &base, point, markers).await;
        out.sent += u64::from(probe.sent);
        let ended = probe.interrupted.clone().filter(Interrupted::ends_stage);
        out.probes.push(probe);
        if let Some(why) = ended {
            out.interrupted = Some(why);
            break;
        }
    }
    if let Some(why) = out.interrupted.clone() {
        out.probes.extend(points.map(|p| unreached(p, &why)));
    }
    out.base = Some(base);
    out
}

/// The distinct contexts of `probes`, for a summary line.
#[must_use]
pub fn contexts_of<'a>(probes: impl IntoIterator<Item = &'a Probe>) -> Vec<Context> {
    let set: BTreeSet<Context> = probes
        .into_iter()
        .flat_map(|p| p.reflects.iter().copied())
        .collect();
    set.into_iter().collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn three_probes_as_the_planner_counts() {
        assert_eq!(PROBES, teapot_core::scan::PROBE_REQUESTS);
        assert_eq!(ProbeKind::ALL.len(), PROBES as usize);
    }

    #[test]
    fn probes_are_harmless_strings() {
        // Letters, digits and the four special characters: nothing that
        // reads as SQL, a command or a path.
        let mut point = Point::new(
            Location::Query,
            "q".into(),
            teapot_core::points::Address::Name {
                name: "q".into(),
                occurrence: 0,
            },
            PointClass::Query,
            "tea".into(),
        );
        for value in ["tea", "42", "", "-1.5"] {
            point.value = value.to_owned();
            for kind in ProbeKind::ALL {
                let (_, payload, _) = plan(kind, &point, Some("tp0badf00d"));
                assert!(
                    payload.iter().all(|b| b.is_ascii_alphanumeric()
                        || SPECIAL.contains(b)
                        || *b == b'.'
                        || *b == b'-'),
                    "{kind:?} at {value:?}: {payload:?}"
                );
            }
        }
    }

    #[test]
    fn numbers_and_the_type_change() {
        for yes in ["0", "42", "-7", "3.25"] {
            assert!(numeric(yes), "{yes}");
        }
        for no in [
            "",
            "-",
            "4.",
            ".5",
            "1e5",
            "tea",
            "0x10",
            "1234567890123456789",
        ] {
            assert!(!numeric(no), "{no}");
        }
        assert_eq!(number_of(Some("tp00000001")), "4000000001");
        assert_eq!(number_of(Some("tpffffffff")), "4294967295");
        assert_eq!(number_of(None), "4000000007");
        assert_eq!(number_of(Some("tpzz")), "4000000007");
    }

    #[test]
    fn special_markers_pair_within_the_window() {
        let (spans, alone) = pairs(&[0, 14, 200, 400, 410], 10);
        assert_eq!(spans, [(0, 24), (400, 420)]);
        assert_eq!(alone, [200]);
        assert_eq!(pairs(&[], 10), (Vec::new(), Vec::new()));
    }

    #[test]
    fn silent_and_gating() {
        let mut probe = Probe::new(&Point::new(
            Location::Query,
            "page".into(),
            teapot_core::points::Address::Name {
                name: "page".into(),
                occurrence: 0,
            },
            PointClass::Query,
            "1".into(),
        ));
        assert!(probe.silent());
        assert!(!payloads_go(true, Some(&probe)));
        assert!(payloads_go(false, Some(&probe)));
        assert!(!payloads_go(true, None));
        let mut counts = StageCounts::default();
        counts.record(&probe, true);
        counts.record(&probe, false);
        assert_eq!((counts.silent, counts.skipped_silent), (2, 1));
        probe.blocked = true;
        assert!(!probe.silent() && !probe.reacted());
        counts.record(&probe, true);
        assert_eq!((counts.blocked, counts.skipped_silent), (1, 1));
        // bn-34b72: also one that had reacted before the challenge.
        probe.reflects.push(Context::HtmlText);
        counts.record(&probe, true);
        assert_eq!((counts.blocked, counts.reacted), (2, 0));
        probe.blocked = false;
        assert!(probe.reacted() && payloads_go(true, Some(&probe)));
        let json = serde_json::to_value(&probe).expect("json");
        assert_eq!(json["reflects"][0], "html-text");
        assert_eq!(json["point"], "p1:query:page");
    }
}
