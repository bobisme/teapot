//! The fuzzer (plan 9.8).
//!
//! A job of kind `fuzz` (`JOB_KIND = "fuzz"`, flows
//! of origin `fuzz`) over one or more positions with `--mode
//! sniper|pitchfork|cluster`, payloads from `teapot_core::fuzz::payloads`,
//! each request through `JobRef::admit` and `ctx.sessions`, judged against a
//! baseline (`teapot_core::baseline`), match and extract rules
//! (`teapot_core::fuzz::rules`), rows to `teapot_store::fuzz`.
//!
//! | Module | What | Bone |
//! |---|---|---|
//! | `mod.rs` | the job | bn-1hcj |
//! | `build.rs` | positions, and the request a payload makes | bn-1hcj |
//! | `content.rs` | `--preset content`: a path segment after a directory, `common-paths`, a soft-404 baseline | bn-2b2e |
//!
//! # The run ([`run`])
//!
//! 1. **The baseline**: the original request [`Plan::baseline`] times, each
//!    one admission and one send. A challenge answer ends the run before any
//!    payload ([`Refusal`]); answers that disagree do not (the verdict then
//!    says so through the notes and the similarity still ranks).
//! 2. **The payloads**: [`Shape::combos`] in order. A payload the writer
//!    refuses is a `skipped` row and costs nothing. Every other request is one
//!    admission (scope, the pass, the window, the per-host rate, the job's
//!    budget) and one send through the session sender with origin `fuzz`,
//!    the tag `fuzz` and the job's id on the flow. Nothing here sends any
//!    other way, and an answer that did not come whole is a row (`unknown`),
//!    never sent again.
//! 3. **A stop** ([`Stop`]): a refused send (scope, the pass, the ceiling), a
//!    host stopped after challenges, a paused session, or the job ending (a
//!    stop, its budget, the pass). The run ends there and keeps its rows.
//!
//! Rows go to `fuzz_results` in batches of [`FLUSH_ROWS`] after the flows
//! they name are readable, so a reader following the run sees them within a
//! batch, and the last batch is written before the run returns. At most
//! [`MAX_ROWS`] rows are made, whatever the lists hold.
//!
//! Hostile input: every answer is bounded by the capture cap; a body is
//! decoded to at most [`MAX_COMPARE_BODY`] bytes; the match and extract rules
//! read bounded prefixes; extracted values are redacted before they are kept.
//!
//! Owner: bn-1hcj. M5, notes/m5-layout.md (bn-2qw2 wrote this list).

pub mod build;
pub mod content;

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use asupersync::Cx;
use teapot_api::commands::fuzz::{TAG, reasons};
use teapot_api::registry::CommandError;
use teapot_core::authz::MAX_COMPARE_BODY;
use teapot_core::baseline::{
    Baseline, Class, Note, Options as BaselineOptions, Region, Sample, Summary, Verdict,
};
use teapot_core::challenge::Matcher;
use teapot_core::decode::{Limits as DecodeLimits, decode_body};
use teapot_core::flow::{Destination, FlowId, Headers, Origin, RAW_PAYLOAD_TAG, Request, Response};
use teapot_core::fuzz::payloads::Payload;
use teapot_core::fuzz::rules::{ExtractRule, MatchRule, Shape};
use teapot_core::session::SessionRef;
use teapot_store::budget::CaptureHandle;
use teapot_store::export::redact::{MASK, Redactor};
use teapot_store::fuzz::{InsertError, NewRow};

use teapot_core::macros::Macro;
use teapot_core::points::Options as PointOptions;
use teapot_core::points::spec::Spec;

use crate::clock::SharedClock;
use crate::jobs::{AdmitError, JobEnded, JobRef, RequestTarget};
use crate::macros::run::{Built, Checked, MacroEnv, SecretSource, Variables};
use crate::macros::step::class_word;
use crate::replay::{Message, Outcome, Send};
use crate::sessions::{SendOptions, SessionRequest, SessionSend, SessionSendError};
use crate::stop::WorkKind;
use crate::upstream::dial::Dial;
use crate::upstream::resolve::Resolve;
use build::{PointSet, Positions};

/// Rows one run makes at most, skipped payloads included.
pub const MAX_ROWS: u64 = 200_000;

/// Rows written to the store at once.
pub const FLUSH_ROWS: usize = 32;

/// Payload bytes all lists of one run may hold in memory.
pub const MAX_LIST_BYTES: usize = 64 * 1024 * 1024;

/// How long a write waits for the job's own row.
const ROW_GUARD_WAIT: Duration = Duration::from_millis(500);

/// The request a run varies.
#[derive(Debug, Clone)]
pub struct Target {
    /// The flow it comes from (each send's parent); `None` for a raw
    /// template given a URL.
    pub flow: Option<FlowId>,
    /// Its request as stored.
    pub request: Request,
    /// Its stored body bytes (content coding kept); `None` for no body.
    pub body: Option<Vec<u8>>,
    /// Where it goes.
    pub destination: Destination,
    /// `GET /path`, for labels (never a value).
    pub listed: String,
}

/// Everything a run is decided by.
#[derive(Debug)]
pub struct Plan {
    /// The request.
    pub target: Target,
    /// Where payloads go.
    pub positions: Positions,
    /// Modes and counts.
    pub shape: Shape,
    /// The payload lists.
    pub lists: Vec<Vec<Payload>>,
    /// Answers to the original sent first.
    pub baseline: u64,
    /// The match rule, if any.
    pub matching: Option<MatchRule>,
    /// The extract rules.
    pub extract: Vec<ExtractRule>,
    /// `--preset content` (bn-2b2e): the baseline's own requests and the
    /// found rule ([`content::is_found`]); `None` for every other run.
    pub content: Option<content::Content>,
    /// `--macro NAME --step N` (bn-2ouu): the macro whose step N is fuzzed;
    /// `None` for every other run.
    pub macro_plan: Option<MacroPlan>,
    /// `--raw-payloads` (bn-1iab): the payloads are written in raw payload
    /// mode (the point set's `write.raw`), and every payload flow is tagged
    /// [`RAW_PAYLOAD_TAG`] besides `fuzz`. The baseline's flows are the
    /// original request and are not tagged.
    pub raw_payloads: bool,
}

pub use crate::macros::step::MacroEach;

/// `--macro NAME --step N` (bn-2ouu): the steps before step N bind the values
/// step N needs, inside the fuzz job; step N is the varied request.
#[derive(Debug, Clone)]
pub struct MacroPlan {
    /// The macro.
    pub mac: Macro,
    /// The fuzzed step, from 1.
    pub step: usize,
    /// The secrets the macro named, read once by [`crate::macros::run::check`].
    pub checked: Checked,
    /// How often the earlier steps run again.
    pub each: MacroEach,
    /// The `--at` specs, re-chosen on each freshly built step N.
    pub specs: Vec<Spec>,
    /// The point options the specs need (the header points they name).
    pub point_opts: PointOptions,
    /// Steps before the fuzzed one (`step - 1`).
    pub earlier: u64,
    /// bn-1899: step N as planned (placeholders), its chosen points and its
    /// route: each fresh build's positions must be these same fields
    /// (`crate::scan::fresh::same_point`).
    pub planned: Option<PlannedStep>,
}

/// bn-1899: step N built with placeholders, as [`MacroPlan::rebind`]
/// compares fresh builds with it.
#[derive(Debug, Clone)]
pub struct PlannedStep {
    /// The request.
    pub request: Request,
    /// Where it goes.
    pub destination: Destination,
    /// Its points and the chosen positions.
    pub set: PointSet,
    /// Its route (the segments a value is bound to).
    pub route: crate::scan::fresh::Route,
}

impl MacroPlan {
    /// bn-1899: why the positions chosen in a fresh build of step N are not
    /// the planned ones (another endpoint, a point missing or another
    /// field), or `None` when every position is the planned field.
    fn rebind(&self, built: &Built, set: &PointSet) -> Option<crate::scan::fresh::Rebind> {
        use crate::scan::fresh::{POINT_CHANGED, Rebind, Side, same_point};
        let planned = self.planned.as_ref()?;
        let was = Side {
            destination: &planned.destination,
            request: &planned.request,
            body: &planned.set.body,
            points: &planned.set.points,
        };
        let now = Side {
            destination: &built.url.destination,
            request: &built.request,
            body: &set.body,
            points: &set.points,
        };
        if planned.set.selected.len() != set.selected.len() {
            return Some(Rebind {
                reason: POINT_CHANGED,
                message: "the request the macro built has other positions than the planned ones: nothing was written or sent".to_owned(),
            });
        }
        for (&p, &f) in planned.set.selected.iter().zip(&set.selected) {
            let (point, chosen) = (&planned.set.points[p], &set.points[f]);
            match same_point(&planned.route, was, point, now) {
                Ok(at) if std::ptr::eq(at, chosen) => {}
                Ok(_) => {
                    return Some(Rebind {
                        reason: POINT_CHANGED,
                        message: format!(
                            "position {} of the request the macro built is not the planned point {}: nothing was written or sent",
                            chosen.id.as_str(),
                            point.id.as_str()
                        ),
                    });
                }
                Err(rebind) => return Some(rebind),
            }
        }
        None
    }
}

/// What [`run`] needs besides the job.
pub struct Env<'a, R, D: Dial> {
    /// The session sender (`ctx.sessions`).
    pub sender: &'a SessionSend<R, D>,
    /// The challenge signatures in force.
    pub matcher: Arc<Matcher>,
    /// The session every send goes as; `None` sends the request as stored.
    pub session: Option<SessionRef>,
    /// Where rows go; `None` keeps none (tests of the loop alone).
    pub sink: Option<&'a StoreSink>,
    /// The engine's clock, for each row's time.
    pub clock: &'a SharedClock,
    /// Wait for the flows a batch of rows names to be committed before the
    /// rows are written (the engine: true, so every row's `flow` is set). A
    /// virtual-time lab scenario sets false: the store's writer commits on a
    /// real thread and waiting for it would deadlock the lab.
    pub settle: bool,
}

/// Why the original could not be judged: no payload was sent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal {
    /// [`reasons::ORIGINAL_BLOCKED`].
    pub reason: &'static str,
    /// In words (names and codes only).
    pub message: String,
}

/// What ended a run before its payloads did. Never a judgement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Stop {
    /// The send was refused before a byte was written (no unit): the send
    /// error's reason (`out-of-scope`, `ceiling-reached`, ...).
    Refused(CommandError),
    /// The job stopped work on the host after challenges
    /// (`host-blocked`).
    HostBlocked,
    /// The original got no whole answer.
    Unknown {
        /// Its flow.
        flow: Option<FlowId>,
    },
    /// The session is paused.
    Paused,
    /// The job is over (a stop, a pass stop, its budget).
    Ended(JobEnded),
    /// [`MAX_ROWS`] rows were made.
    RowLimit,
}

/// What [`run`] did.
#[derive(Debug, Clone, Default)]
pub struct RunOutcome {
    /// Requests written (each one unit), baseline included.
    pub sent: u64,
    /// Rows made.
    pub rows: u64,
    /// Rows written to the store.
    pub stored: u64,
    /// Rows that could not be written (the log says why).
    pub unstored: u64,
    /// What the baseline saw.
    pub baseline: Option<Summary>,
    /// The baseline's notes, as codes.
    pub notes: Vec<&'static str>,
    /// The original could not be judged.
    pub refusal: Option<Refusal>,
    /// The run stopped early.
    pub stop: Option<Stop>,
}

/// Writes rows to `fuzz_results` through the store writer.
#[derive(Debug, Clone)]
pub struct StoreSink {
    writer: crate::capture::EvidenceWriter,
}

impl StoreSink {
    /// A sink over the engine's capture (`ctx.capture`).
    #[must_use]
    pub const fn new(capture: CaptureHandle) -> Self {
        Self {
            writer: crate::capture::EvidenceWriter::new(capture),
        }
    }

    /// Completes real store I/O at the virtual lab's calling thread, preserving
    /// the lab's timing for the retry policy.
    #[doc(hidden)]
    #[must_use]
    pub const fn with_simulated_scheduler(mut self) -> Self {
        self.writer.use_simulated_scheduler();
        self
    }

    /// Writes `rows`. The job's own row is written already (`Jobs::start`);
    /// should it be missing, the write is tried once more.
    ///
    /// # Errors
    ///
    /// The writer's error, as text.
    pub async fn write(&self, cx: &Cx, rows: Vec<NewRow>) -> Result<usize, String> {
        if rows.is_empty() {
            return Ok(0);
        }
        let rows = Arc::new(rows);
        for last in [false, true] {
            let batch = Arc::clone(&rows);
            let done = self
                .writer
                .write(cx, move |conn| {
                    teapot_store::writer::WriterJobOutcome::no_flow_change(
                        teapot_store::fuzz::insert(conn, &batch),
                    )
                })
                .await
                .map_err(|e| e.to_string())?;
            match done {
                Ok(n) => return Ok(n),
                Err(InsertError::JobNotRecorded(_)) if !last => {
                    tracing::warn!("fuzz: the job's row is missing; trying once more");
                    asupersync::time::sleep(cx.now(), ROW_GUARD_WAIT).await;
                }
                Err(e) => return Err(e.to_string()),
            }
        }
        Err("the job's row was not written".to_owned())
    }
}

/// One answer, as far as a row needs it.
struct Answer {
    flow: Option<FlowId>,
    status: Option<u16>,
    length: Option<u64>,
    elapsed: Duration,
    headers: Headers,
    response: Option<Response>,
    /// The decoded body, at most [`MAX_COMPARE_BODY`] bytes.
    body: Vec<u8>,
    has_body: bool,
    blocked: bool,
}

/// The outcome of one admitted send.
enum Got {
    Answer(Box<Answer>),
    /// Written, and no whole answer.
    Unknown(Option<FlowId>),
}

fn decoded(headers: &Headers, wire: &[u8]) -> Vec<u8> {
    let limits = DecodeLimits {
        max_output: MAX_COMPARE_BODY,
        ..DecodeLimits::default()
    };
    match decode_body(headers, wire, &limits) {
        Ok(d) if !d.codings.is_empty() => d.data,
        _ => wire.get(..MAX_COMPARE_BODY).unwrap_or(wire).to_vec(),
    }
}

/// The tags of a fuzz flow: `fuzz`, and [`RAW_PAYLOAD_TAG`] for a payload
/// written in raw payload mode (bn-1iab).
fn tags(raw_payload: bool) -> Vec<String> {
    let mut tags = vec![TAG.to_owned()];
    if raw_payload {
        tags.push(RAW_PAYLOAD_TAG.to_owned());
    }
    tags
}

/// One admission and one send. `Err` is a [`Stop`]. `caller_set` are the
/// names the caller set itself (a macro's substitutions), which the session's
/// CSRF tracking leaves alone; it is empty for an ordinary fuzz request.
/// `raw_payload`: the message was written in raw payload mode (bn-1iab), so
/// its flow is tagged [`RAW_PAYLOAD_TAG`] too. Nothing else about the send
/// changes: the same admission, the same session sender and its checks.
#[allow(
    clippy::too_many_arguments,
    reason = "the send's context, its message and label, and the run's counters"
)]
async fn send_one<R: Resolve + 'static, D: Dial>(
    cx: &Cx,
    env: &Env<'_, R, D>,
    job: &JobRef,
    target: &Target,
    message: Message,
    label: String,
    caller_set: &teapot_core::session::csrf::CallerSet,
    raw_payload: bool,
    written: &mut u64,
) -> Result<Got, Stop> {
    let destination = &target.destination;
    let request_target = RequestTarget::new(
        destination.scheme.as_str(),
        destination.host.clone(),
        destination.port,
    );
    let admission = match job.admit(cx, label.clone(), &request_target).await {
        Ok(a) => a,
        Err(AdmitError::Ended(ended)) => return Err(Stop::Ended(ended)),
        Err(AdmitError::Skipped(s)) if s.reason == crate::jobs::unreachable::HOST_UNREACHABLE => {
            return Err(Stop::Refused(CommandError::refused(
                s.reason,
                s.message.clone(),
            )));
        }
        Err(AdmitError::Skipped(_)) => return Err(Stop::HostBlocked),
    };
    let mut send = Send::replay(message, destination.clone(), target.flow);
    send.origin = Origin::Fuzz;
    send.kind = WorkKind::Job;
    send.label = label;
    send.follow = 0;
    send.keep_answer = true;
    send.tags = tags(raw_payload);
    send.job = Some(job.id());
    let mut options = SendOptions::default().in_job(job.clone());
    if !caller_set.is_empty() {
        options = options.caller_set(caller_set.clone());
    }
    let request = SessionRequest::new(send, env.session.clone()).with_options(options);
    // Boxed: a send's future is large (clippy large_futures).
    let answered = match Box::pin(env.sender.send(cx, request)).await {
        Ok(answered) => answered,
        Err(error) => {
            let e = CommandError::from(&error);
            admission.refused(e.reason(), &target.listed);
            if let Some(blocked) = error.blocked() {
                job.record_block(&request_target.host, Some(&blocked));
            }
            return Err(match error {
                SessionSendError::Paused { .. } => Stop::Paused,
                _ => Stop::Refused(e),
            });
        }
    };
    admission.sent();
    *written += 1;
    let blocked = answered.blocked().cloned();
    // A host that answers with challenges three times in a row is stopped:
    // the next admission says so.
    if !answered.job_block_accounted() {
        let _ = job.record_block(&request_target.host, blocked.as_ref());
    }
    if answered.relogin.as_ref().is_some_and(|used| used.paused) {
        return Err(Stop::Paused);
    }
    let Some(hop) = answered.replayed.hops.into_iter().next() else {
        job.error();
        return Ok(Got::Unknown(None));
    };
    match &hop.outcome {
        Outcome::Complete => {}
        Outcome::Unknown { .. } => {
            job.error();
            return Ok(Got::Unknown(hop.flow));
        }
        Outcome::Stopped { .. } => {
            return Err(job
                .ending()
                .map_or(Stop::Unknown { flow: hop.flow }, |state| {
                    Stop::Ended(JobEnded {
                        id: job.id().0,
                        state,
                        reason: "stopped".to_owned(),
                        message: "a stop cut the send in flight".to_owned(),
                    })
                }));
        }
    }
    let (status, length, elapsed, flow) = (hop.status, hop.length, hop.elapsed, hop.flow);
    let answer = hop.answer.map(|a| *a);
    let response = answer.as_ref().and_then(|a| a.response.clone());
    let headers = response
        .as_ref()
        .map_or_else(Headers::default, |r| r.headers.clone());
    let wire = answer.and_then(|a| a.response_body);
    let has_body = wire.is_some();
    let body = wire.map_or_else(Vec::new, |w| decoded(&headers, &w));
    Ok(Got::Answer(Box::new(Answer {
        flow,
        status,
        length,
        elapsed,
        headers,
        response,
        body,
        has_body,
        blocked: blocked.is_some(),
    })))
}

fn sample(a: &Answer) -> Sample<'_> {
    Sample::new(a.status, &a.headers, &a.body).with_elapsed(a.elapsed)
}

/// `bytes` as text for a row (invalid UTF-8 replaced).
fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

/// An extracted value fit to store: the redactor's mask over secret formats,
/// and the whole value masked when its rule's name says it is one.
fn redacted(redactor: &Redactor, name: &str, value: &str) -> String {
    if redactor.is_sensitive_name(name.as_bytes()) {
        return String::from_utf8_lossy(MASK).into_owned();
    }
    redactor.text(value)
}

/// The row of one request, before its judgement is added.
fn blank(job: &JobRef, seq: u64, payloads: Vec<String>, at: time::OffsetDateTime) -> NewRow {
    NewRow {
        job: job.id().0,
        seq,
        flow: None,
        payloads,
        status: None,
        length: None,
        time_ns: None,
        similarity: None,
        diff_class: None,
        matched: false,
        extracted: BTreeMap::new(),
        outcome: "sent".to_owned(),
        reason: None,
        at,
    }
}

fn reported_similarity(verdict: &Verdict) -> Option<f64> {
    // A body kind change can leave both token sets empty. The generic
    // comparator caps its score just below 1, but there is no measured
    // similarity to publish for that result.
    let incomparable = verdict
        .similarity
        .total_cmp(&teapot_core::diff::similarity::MAX_WHEN_DIFFERENT)
        .is_eq()
        && verdict
            .changes()
            .iter()
            .any(|change| change.region == Region::Body);
    (!verdict.is_blocked() && !incomparable).then_some(verdict.similarity.clamp(0.0, 1.0))
}

/// The judged row of an answer.
fn judged(
    mut row: NewRow,
    answer: &Answer,
    baseline: Option<&Baseline>,
    plan: &Plan,
    matcher: &Matcher,
    redactor: &Redactor,
) -> NewRow {
    row.flow = answer.flow.map(|f| f.0);
    row.status = answer.status;
    row.length = answer.length;
    row.time_ns = u64::try_from(answer.elapsed.as_nanos()).ok();
    if answer.blocked {
        row.diff_class = Some("blocked".to_owned());
    } else if let Some(baseline) = baseline {
        let verdict = baseline.differs_with(
            &sample(answer),
            &BaselineOptions {
                challenge: Some(matcher),
            },
        );
        row.diff_class = Some(
            match verdict.class {
                Class::Same => "same",
                Class::Different { .. } => "different",
                Class::Blocked { .. } => "blocked",
            }
            .to_owned(),
        );
        row.similarity = reported_similarity(&verdict);
    }
    if !answer.blocked {
        let held = match (&plan.matching, &answer.response) {
            (Some(rule), Some(response)) => {
                Some(rule.matches(response, &answer.body, answer.has_body))
            }
            (Some(_), None) => Some(false),
            (None, _) => None,
        };
        row.matched = if plan.content.is_some() {
            // bn-2b2e: found = not like a missing name, and the user's rule
            // too when one was given.
            content::is_found(row.diff_class.as_deref(), answer.status) && held.unwrap_or(true)
        } else {
            held.unwrap_or(false)
        };
    }
    for rule in &plan.extract {
        if let Some(value) = rule.apply(&answer.body) {
            row.extracted.insert(
                rule.name().to_owned(),
                redacted(redactor, rule.name(), &value),
            );
        }
    }
    row
}

/// The baseline of `answers`, or why the original cannot be judged.
fn ready(answers: &[Answer], matcher: &Matcher) -> Result<(Baseline, Vec<&'static str>), Refusal> {
    let options = BaselineOptions {
        challenge: Some(matcher),
    };
    let refuse = || {
        Refusal {
        reason: reasons::ORIGINAL_BLOCKED,
        message: "an answer to the original request was a challenge, so no payload can be judged against it".to_owned(),
    }
    };
    if answers.iter().any(|a| a.blocked) {
        return Err(refuse());
    }
    let samples: Vec<Sample<'_>> = answers.iter().map(sample).collect();
    let baseline = Baseline::of_with(&samples, &options).map_err(|_| refuse())?;
    if baseline.blocked().is_some() {
        return Err(refuse());
    }
    let notes = baseline
        .notes()
        .iter()
        .filter(|n| matches!(n, Note::StatusVaries | Note::Unstable))
        .map(|n| n.as_str())
        .collect();
    Ok((baseline, notes))
}

/// Flushes `pending` to the sink once the flows the rows name are readable.
async fn flush<R: Resolve + 'static, D: Dial>(
    cx: &Cx,
    env: &Env<'_, R, D>,
    pending: &mut Vec<NewRow>,
    out: &mut RunOutcome,
) {
    if pending.is_empty() {
        return;
    }
    let rows = std::mem::take(pending);
    let n = rows.len() as u64;
    let Some(sink) = env.sink else {
        out.stored += n;
        return;
    };
    if env.settle {
        env.sender.committed().await;
    }
    match sink.write(cx, rows).await {
        Ok(written) => out.stored += written as u64,
        Err(why) => {
            out.unstored += n;
            tracing::warn!("fuzz: {n} result rows were not stored: {why}");
        }
    }
}

/// Runs `plan` (module docs). Never fails: a refusal or a stop is in the
/// outcome.
#[allow(
    clippy::too_many_lines,
    reason = "one loop: the baseline, then every combination, then the last batch"
)]
pub async fn run<R: Resolve + 'static, D: Dial>(
    cx: &Cx,
    env: &Env<'_, R, D>,
    job: &JobRef,
    plan: &Plan,
) -> RunOutcome {
    let mut out = RunOutcome::default();
    let target = &plan.target;
    let flow_label = target
        .flow
        .map_or_else(|| "template".to_owned(), |f| format!("flow {}", f.0));
    let mut baseline = None;
    if plan.baseline > 0 {
        let original = plan
            .positions
            .original(&target.request, target.body.as_deref());
        let mut answers = Vec::new();
        for n in 1..=plan.baseline {
            let label = format!("fuzz {flow_label}: original {n}");
            // bn-2b2e: the content preset's baseline is a made-up name each.
            let message = plan
                .content
                .as_ref()
                .and_then(|c| {
                    c.originals
                        .get(usize::try_from(n - 1).unwrap_or(usize::MAX))
                })
                .unwrap_or(&original)
                .clone();
            match send_one(
                cx,
                env,
                job,
                target,
                message,
                label,
                &teapot_core::session::csrf::CallerSet::default(),
                false,
                &mut out.sent,
            )
            .await
            {
                Ok(Got::Answer(a)) => answers.push(*a),
                Ok(Got::Unknown(flow)) => {
                    out.stop = Some(Stop::Unknown { flow });
                    return out;
                }
                Err(stop) => {
                    out.stop = Some(stop);
                    return out;
                }
            }
        }
        match ready(&answers, &env.matcher) {
            Ok((b, notes)) => {
                out.baseline = Some(b.summary());
                out.notes = notes;
                baseline = Some(b);
            }
            Err(refusal) => {
                out.refusal = Some(refusal);
                return out;
            }
        }
    }
    let redactor = Redactor::standard();
    let mut pending: Vec<NewRow> = Vec::new();
    for (seq, combo) in plan.shape.combos().enumerate() {
        let seq = seq as u64;
        if seq >= MAX_ROWS {
            out.stop = Some(Stop::RowLimit);
            break;
        }
        if let Some(state) = job.ending() {
            out.stop = Some(Stop::Ended(JobEnded {
                id: job.id().0,
                state,
                reason: "stopped".to_owned(),
                message: "the job ended".to_owned(),
            }));
            break;
        }
        let mut shown = vec![String::new(); plan.positions.len()];
        let mut assigns: Vec<(usize, &[u8])> = Vec::with_capacity(combo.len());
        for a in &combo {
            let Some(payload) = plan.lists.get(a.list).and_then(|l| l.get(a.item)) else {
                continue;
            };
            if let Some(slot) = shown.get_mut(a.position) {
                *slot = text(payload);
            }
            assigns.push((a.position, payload));
        }
        let now = env.clock.now_utc();
        let mut row = blank(job, seq, shown, now);
        let built = plan
            .positions
            .build(&target.request, target.body.as_deref(), &assigns);
        let message = match built {
            Ok(m) => m,
            Err(skip) => {
                "skipped".clone_into(&mut row.outcome);
                row.reason = Some(skip.reason.to_owned());
                out.rows += 1;
                pending.push(row);
                if pending.len() >= FLUSH_ROWS {
                    flush(cx, env, &mut pending, &mut out).await;
                }
                continue;
            }
        };
        let label = format!("fuzz {flow_label}: payload {}", seq + 1);
        match send_one(
            cx,
            env,
            job,
            target,
            message,
            label,
            &teapot_core::session::csrf::CallerSet::default(),
            plan.raw_payloads,
            &mut out.sent,
        )
        .await
        {
            Ok(Got::Answer(answer)) => {
                row = judged(
                    row,
                    &answer,
                    baseline.as_ref(),
                    plan,
                    &env.matcher,
                    &redactor,
                );
            }
            Ok(Got::Unknown(flow)) => {
                "unknown".clone_into(&mut row.outcome);
                row.reason = Some(reasons::OUTCOME_UNKNOWN.to_owned());
                row.flow = flow.map(|f| f.0);
            }
            Err(Stop::Refused(e)) => {
                "refused".clone_into(&mut row.outcome);
                row.reason = Some(e.reason().to_owned());
                out.rows += 1;
                pending.push(row);
                out.stop = Some(Stop::Refused(e));
                break;
            }
            Err(stop) => {
                out.stop = Some(stop);
                break;
            }
        }
        out.rows += 1;
        pending.push(row);
        if pending.len() >= FLUSH_ROWS {
            flush(cx, env, &mut pending, &mut out).await;
        }
    }
    flush(cx, env, &mut pending, &mut out).await;
    out
}

// ---- macro runs (bn-2ouu) --------------------------------------------------------------

/// Most times one tested request is built again with fresh values after an
/// expiry before it is recorded as it last answered.
const MAX_MACRO_ATTEMPTS: u32 = 2;

/// [`crate::macros::step::fresh_step`] for `mp`: an earlier step that does
/// not complete is a [`Stop`] that ends the run (never retried).
async fn fresh_step<R: Resolve + 'static, D: Dial>(
    cx: &Cx,
    macro_env: &MacroEnv<'_, R, D>,
    job: &JobRef,
    mp: &MacroPlan,
    session: Option<&SessionRef>,
    vars: &mut Option<Variables>,
    sent: &mut u64,
) -> Result<Built, Stop> {
    Box::pin(crate::macros::step::fresh_step(
        cx,
        macro_env,
        job,
        &mp.mac,
        mp.step,
        &mp.checked,
        session,
        vars,
        sent,
    ))
    .await
    .map_err(Stop::Refused)
}

/// Runs `plan`'s macro (bn-2ouu).
///
/// The steps before step N bind its values in the job, step N is the varied
/// request, those values are substituted into each sent request and refreshed
/// on an expiry. `secrets` and `lua` are the engine's, for the runner.
#[allow(
    clippy::too_many_lines,
    reason = "one loop: the baseline, then every combination, with the earlier steps between"
)]
pub async fn run_macro<R: Resolve + 'static, D: Dial>(
    cx: &Cx,
    env: &Env<'_, R, D>,
    job: &JobRef,
    plan: &Plan,
    secrets: &dyn SecretSource,
    lua: Option<&crate::lua::Lua>,
) -> RunOutcome {
    let mut out = RunOutcome::default();
    let Some(mp) = &plan.macro_plan else {
        return out;
    };
    let macro_env = MacroEnv {
        sender: env.sender,
        clock: env.clock,
        secrets,
        lua,
    };
    let session = env.session.as_ref();
    let target = &plan.target;
    let redactor = Redactor::standard();
    let flow_label = format!("macro {} step {}", mp.mac.name, mp.step);
    // `None`: the earlier steps must run before the next build.
    let mut vars: Option<Variables> = (mp.step == 1).then(Variables::new);
    let mut recorded: Option<&'static str> = None;
    let mut baseline = None;

    if plan.baseline > 0 {
        let mut answers = Vec::new();
        for n in 1..=plan.baseline {
            if mp.each == MacroEach::Request {
                vars = None;
            }
            let built = match fresh_step(cx, &macro_env, job, mp, session, &mut vars, &mut out.sent)
                .await
            {
                Ok(b) => b,
                Err(stop) => {
                    out.stop = Some(stop);
                    return out;
                }
            };
            let caller = built.caller_set.clone();
            let message = Message::Request {
                request: Box::new(built.request),
                body: built.body,
            };
            let label = format!("fuzz {flow_label}: original {n}");
            match send_one(
                cx,
                env,
                job,
                target,
                message,
                label,
                &caller,
                false,
                &mut out.sent,
            )
            .await
            {
                Ok(Got::Answer(a)) => {
                    recorded.get_or_insert_with(|| class_word(a.status, a.blocked));
                    answers.push(*a);
                }
                Ok(Got::Unknown(flow)) => {
                    out.stop = Some(Stop::Unknown { flow });
                    return out;
                }
                Err(stop) => {
                    out.stop = Some(stop);
                    return out;
                }
            }
        }
        match ready(&answers, &env.matcher) {
            Ok((b, notes)) => {
                out.baseline = Some(b.summary());
                out.notes = notes;
                baseline = Some(b);
            }
            Err(refusal) => {
                out.refusal = Some(refusal);
                return out;
            }
        }
    }

    let mut pending: Vec<NewRow> = Vec::new();
    'combos: for (seq, combo) in plan.shape.combos().enumerate() {
        let seq = seq as u64;
        if seq >= MAX_ROWS {
            out.stop = Some(Stop::RowLimit);
            break;
        }
        if let Some(state) = job.ending() {
            out.stop = Some(Stop::Ended(JobEnded {
                id: job.id().0,
                state,
                reason: "stopped".to_owned(),
                message: "the job ended".to_owned(),
            }));
            break;
        }
        let mut shown = vec![String::new(); plan.positions.len()];
        let mut assigns: Vec<(usize, &[u8])> = Vec::with_capacity(combo.len());
        for a in &combo {
            let Some(payload) = plan.lists.get(a.list).and_then(|l| l.get(a.item)) else {
                continue;
            };
            if let Some(slot) = shown.get_mut(a.position) {
                *slot = text(payload);
            }
            assigns.push((a.position, payload));
        }
        let now = env.clock.now_utc();
        let mut row = blank(job, seq, shown, now);
        if mp.each == MacroEach::Request {
            vars = None;
        }
        let mut attempt = 0;
        let answer = loop {
            let built = match fresh_step(cx, &macro_env, job, mp, session, &mut vars, &mut out.sent)
                .await
            {
                Ok(b) => b,
                Err(stop) => {
                    out.stop = Some(stop);
                    flush(cx, env, &mut pending, &mut out).await;
                    return out;
                }
            };
            // The payload is placed into the freshly built step N, so the
            // macro's substitutions (already applied) are in the request and
            // the payload goes where its id names.
            let mut set =
                PointSet::of(&built.request, built.body.as_deref(), mp.point_opts.clone());
            let rebound = if set.choose(&mp.specs).is_err() {
                Some("stale-point")
            } else {
                mp.rebind(&built, &set).map(|r| r.reason)
            };
            if let Some(reason) = rebound {
                "skipped".clone_into(&mut row.outcome);
                row.reason = Some(reason.to_owned());
                out.rows += 1;
                pending.push(row);
                if pending.len() >= FLUSH_ROWS {
                    flush(cx, env, &mut pending, &mut out).await;
                }
                continue 'combos;
            }
            let positions = Positions::Points(set);
            let caller = built.caller_set.clone();
            let message = match positions.build(&built.request, built.body.as_deref(), &assigns) {
                Ok(m) => m,
                Err(skip) => {
                    "skipped".clone_into(&mut row.outcome);
                    row.reason = Some(skip.reason.to_owned());
                    out.rows += 1;
                    pending.push(row);
                    if pending.len() >= FLUSH_ROWS {
                        flush(cx, env, &mut pending, &mut out).await;
                    }
                    continue 'combos;
                }
            };
            let label = format!("fuzz {flow_label}: payload {}", seq + 1);
            match send_one(
                cx,
                env,
                job,
                target,
                message,
                label,
                &caller,
                false,
                &mut out.sent,
            )
            .await
            {
                Ok(Got::Answer(a)) => {
                    let class = class_word(a.status, a.blocked);
                    let rec = *recorded.get_or_insert(class);
                    // An expiry (step N's class differs from the recorded one):
                    // the steps before it run again and the request is built
                    // once more with the fresh values.
                    if class != rec && attempt + 1 < MAX_MACRO_ATTEMPTS {
                        vars = None;
                        attempt += 1;
                        continue;
                    }
                    break Some(*a);
                }
                Ok(Got::Unknown(flow)) => {
                    "unknown".clone_into(&mut row.outcome);
                    row.reason = Some(reasons::OUTCOME_UNKNOWN.to_owned());
                    row.flow = flow.map(|f| f.0);
                    break None;
                }
                Err(Stop::Refused(e)) => {
                    "refused".clone_into(&mut row.outcome);
                    row.reason = Some(e.reason().to_owned());
                    out.rows += 1;
                    pending.push(row);
                    out.stop = Some(Stop::Refused(e));
                    flush(cx, env, &mut pending, &mut out).await;
                    return out;
                }
                Err(stop) => {
                    out.stop = Some(stop);
                    flush(cx, env, &mut pending, &mut out).await;
                    return out;
                }
            }
        };
        if let Some(answer) = answer {
            row = judged(
                row,
                &answer,
                baseline.as_ref(),
                plan,
                &env.matcher,
                &redactor,
            );
        }
        out.rows += 1;
        pending.push(row);
        if pending.len() >= FLUSH_ROWS {
            flush(cx, env, &mut pending, &mut out).await;
        }
    }
    flush(cx, env, &mut pending, &mut out).await;
    out
}

#[cfg(test)]
mod tests;
