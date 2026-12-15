//! The minimiser (plan 9.7): a job of kind `minimise`.
//!
//! [`run`] drives `teapot_core::minimise::Driver` with a judge that sends.
//! Every send is one admission of the job (`JobRef::admit`: scope, the pass,
//! the window, the per-host limiter, the job's budget) and one send through
//! the session sender (`ctx.sessions`), with origin `minimise`, the tag
//! `minimise` and the job's id on the flow. Nothing here sends any other way.
//!
//! 1. **The original**, [`Judge::samples`] times: 3 for a baseline
//!    (`teapot_core::baseline`, so a timestamp or a request id is masked),
//!    1 for `--keep`. A challenge, a status or body kind that varies, or a
//!    `--keep` filter the answer does not match ends the run before anything
//!    is removed ([`Refusal`]).
//! 2. **The candidates** the driver proposes, each the original with some
//!    items removed (`teapot_core::minimise::Items::candidate`). "Same" is
//!    `Baseline::differs(..).is_same()`, or the `--keep` filter matching. A
//!    candidate the edit language cannot build is "not same" and sends
//!    nothing (it still counts against the candidate ceiling).
//! 3. **A stop** ([`Stop`]): a refused send (scope, the pass, the ceiling),
//!    a challenge, an answer that did not come whole, a paused session, a
//!    stop or a pass stop of the job. None of them is a judgement: the run
//!    ends there and keeps what it had found.
//!
//! The minimised request is the flow of the last candidate judged "same"
//! (it is that request, sent and stored), or the first sample when nothing
//! could go.
//!
//! bn-zjj3 (the scan's reproductions) calls [`run`] inside the scan job
//! with its own [`Target`] and ceiling.
//!
//! Owner: bn-ouj1 (M5, notes/m5-layout.md).

use std::sync::Arc;

use asupersync::Cx;
use teapot_api::commands::flows_minimise::{TAG, reasons};
use teapot_api::registry::{CommandError, ErrorClass};
use teapot_core::authz::MAX_COMPARE_BODY;
use teapot_core::baseline::{Baseline, Note, Options as BaselineOptions, Sample, Summary};
use teapot_core::challenge::Matcher;
use teapot_core::decode::{Limits as DecodeLimits, decode_body};
use teapot_core::flow::{Destination, FlowId, Headers, Origin, Request, Response};
use teapot_core::minimise::{Driver, End, Items, Step};
use teapot_core::session::SessionRef;
use teapot_core::session::logged_out::CompiledRule;

use crate::engine::EngineCtx;
use crate::jobs::{AdmitError, JobEnded, JobRef, RequestTarget};
use crate::lua::ops::check::ActiveTarget;
use crate::replay::{Message, Outcome, Send};
use crate::scan::fresh::{MacroLink, Next, Phase, class_of};
use crate::sessions::{SendOptions, SessionRequest, SessionSend, SessionSendError};
use crate::stop::WorkKind;
use crate::upstream::dial::Dial;
use crate::upstream::resolve::Resolve;

/// How a candidate is judged.
#[derive(Debug, Clone)]
pub enum Judge {
    /// The same as a baseline of the original's answers.
    Baseline,
    /// Its answer matches this filter of response terms (`--keep`).
    Keep(CompiledRule),
}

impl Judge {
    /// Answers to the original sent first.
    #[must_use]
    pub const fn samples(&self) -> u64 {
        match self {
            Self::Baseline => teapot_core::baseline::RECOMMENDED_SAMPLES as u64,
            Self::Keep(_) => 1,
        }
    }

    /// `baseline` or `keep`.
    #[must_use]
    pub const fn word(&self) -> &'static str {
        match self {
            Self::Baseline => "baseline",
            Self::Keep(_) => "keep",
        }
    }
}

/// The request minimised.
#[derive(Debug, Clone)]
pub struct Target {
    /// The flow it comes from (each send's parent).
    pub flow: FlowId,
    /// Its request as stored.
    pub request: Request,
    /// Its stored body bytes (content coding kept); `None` for no body.
    pub body: Option<Vec<u8>>,
    /// Where it goes.
    pub destination: Destination,
    /// `GET /path`, for refusal rows and labels (never a value).
    pub listed: String,
}

/// What [`run`] needs besides the job.
#[derive(Debug)]
pub struct Env<'a, R, D: Dial> {
    /// The session sender (`ctx.sessions`).
    pub sender: &'a SessionSend<R, D>,
    /// The challenge signatures in force (`ctx.challenges.matcher()`).
    pub matcher: Arc<Matcher>,
    /// The session every send goes as; `None` sends the request as stored.
    pub session: Option<SessionRef>,
}

/// Macro context for a scan reproduction. The first target has already been
/// built and its preceding steps counted by the reproduction stage.
pub struct Fresh<'a> {
    /// Engine used to run the preceding macro steps.
    pub engine: &'a EngineCtx,
    /// The macro step being minimised.
    pub link: &'a MacroLink,
    /// Already-built first step, whose cost was charged by the caller.
    pub initial: Option<Arc<ActiveTarget>>,
    /// The evidence whose response established the finding.
    pub evidence: Arc<ActiveTarget>,
    /// Finding's point and value, applied before the removal edits.
    pub point: Option<(String, Vec<u8>)>,
    /// Remaining total budget, including preceding steps and controls.
    pub budget: u64,
}

/// Why the original could not be judged: nothing was removed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal {
    /// [`reasons::ORIGINAL_BLOCKED`], [`reasons::ORIGINAL_UNSTABLE`] or
    /// [`reasons::KEEP_NOT_MATCHED`].
    pub reason: &'static str,
    /// In words (names and codes only).
    pub message: String,
    /// The status the samples agreed on, for a `--keep 'status:N'` fix.
    pub status: Option<u16>,
}

/// What ended a run before the driver did. Never a judgement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Stop {
    /// The send was refused before a byte was written (no unit): the send
    /// error's reason (`out-of-scope`, `ceiling-reached`, ...).
    Refused(CommandError),
    /// A challenge answered (`blocked`), or the job stopped work on the
    /// host (`host-blocked`).
    Blocked {
        /// `blocked` or `host-blocked`.
        reason: &'static str,
        /// The challenged flow.
        flow: Option<FlowId>,
    },
    /// Written, and no whole answer: never sent again.
    Unknown {
        /// Its flow.
        flow: Option<FlowId>,
    },
    /// The session is paused (before the send, or by it).
    Paused,
    /// The job is over (a stop, a pass stop, its time budget).
    Ended(JobEnded),
}

/// What [`run`] did.
#[derive(Debug, Clone, Default)]
pub struct RunOutcome {
    /// Requests written (each one unit).
    pub sent: u64,
    /// Answers to the original received.
    pub samples: u64,
    /// Candidates judged (sent or not buildable).
    pub judgements: u64,
    /// Items the smallest "same" request keeps.
    pub kept: Vec<usize>,
    /// Items it leaves out.
    pub removed: Vec<usize>,
    /// How the driver ended; `None` when it did not ([`Self::refusal`] or
    /// [`Self::stop`]).
    pub end: Option<End>,
    /// The original could not be judged.
    pub refusal: Option<Refusal>,
    /// The run stopped early.
    pub stop: Option<Stop>,
    /// The flow of the smallest "same" request.
    pub minimised: Option<FlowId>,
    /// What the baseline saw (with [`Judge::Baseline`]).
    pub baseline: Option<Summary>,
}

/// One answer, as far as a judgement needs it.
struct Answer {
    flow: Option<FlowId>,
    status: Option<u16>,
    headers: Headers,
    response: Option<Response>,
    /// The decoded body, at most [`MAX_COMPARE_BODY`] bytes.
    body: Vec<u8>,
    has_body: bool,
    blocked: bool,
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

/// One admission and one send. `Err` is a [`Stop`]; `Ok` is a whole,
/// unchallenged answer or a challenged one (`blocked`).
#[allow(
    clippy::too_many_arguments,
    reason = "the send context and caller metadata"
)]
async fn send_one<R: Resolve + 'static, D: Dial>(
    cx: &Cx,
    env: &Env<'_, R, D>,
    job: &JobRef,
    target: &Target,
    message: Message,
    label: String,
    written: &mut u64,
    caller_set: Option<&std::collections::BTreeSet<String>>,
) -> Result<Answer, Stop> {
    let destination = &target.destination;
    let request_target = RequestTarget::new(
        destination.scheme.as_str(),
        destination.host.clone(),
        destination.port,
    );
    let admission = match job.admit(cx, label.clone(), &request_target).await {
        Ok(a) => a,
        Err(AdmitError::Ended(ended)) => return Err(Stop::Ended(ended)),
        Err(AdmitError::Skipped(_)) => {
            return Err(Stop::Blocked {
                reason: "host-blocked",
                flow: None,
            });
        }
    };
    let mut send = Send::replay(message, destination.clone(), Some(target.flow));
    send.origin = Origin::Minimise;
    send.kind = WorkKind::Job;
    send.label = label;
    send.follow = 0;
    send.keep_answer = true;
    send.tags = vec![TAG.to_owned()];
    send.job = Some(job.id());
    let mut options = SendOptions::default().in_job(job.clone());
    if let Some(names) = caller_set {
        options = options.set_by_caller(names.iter().cloned());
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
    if job.scope_denied() {
        return Err(Stop::Refused(CommandError::refused(
            "stage-budget",
            "the finding's request budget is spent",
        )));
    }
    let blocked = answered.blocked().cloned();
    if !answered.job_block_accounted() {
        job.record_block(&request_target.host, blocked.as_ref());
    }
    if answered.relogin.as_ref().is_some_and(|used| used.paused) {
        return Err(Stop::Paused);
    }
    let Some(hop) = answered.replayed.hops.into_iter().next() else {
        job.error();
        return Err(Stop::Unknown { flow: None });
    };
    match &hop.outcome {
        Outcome::Complete => {}
        Outcome::Unknown { .. } => {
            job.error();
            return Err(Stop::Unknown { flow: hop.flow });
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
    let answer = hop.answer.map(|a| *a);
    let response = answer.as_ref().and_then(|a| a.response.clone());
    let headers = response
        .as_ref()
        .map_or_else(Headers::default, |r| r.headers.clone());
    let wire = answer.and_then(|a| a.response_body);
    let has_body = wire.is_some();
    let body = wire.map_or_else(Vec::new, |w| decoded(&headers, &w));
    Ok(Answer {
        flow: hop.flow,
        status: hop.status,
        headers,
        response,
        body,
        has_body,
        blocked: blocked.is_some(),
    })
}

fn sample(a: &Answer) -> Sample<'_> {
    Sample::new(a.status, &a.headers, &a.body)
}

/// The judge after the samples.
enum Ready {
    Baseline(Box<Baseline>),
    Keep(CompiledRule),
}

impl Ready {
    /// `Some(same)`, or `None` for a challenge (a stop).
    fn same(&self, a: &Answer, matcher: &Matcher) -> Option<bool> {
        if a.blocked {
            return None;
        }
        match self {
            Self::Baseline(b) => {
                let verdict = b.differs_with(
                    &sample(a),
                    &BaselineOptions {
                        challenge: Some(matcher),
                    },
                );
                if verdict.is_blocked() {
                    None
                } else {
                    Some(verdict.is_same())
                }
            }
            Self::Keep(rule) => Some(
                a.response
                    .as_ref()
                    .is_some_and(|r| rule.matches(r, &a.body, a.has_body)),
            ),
        }
    }
}

/// The samples, judged: the ready judge, or why the original cannot be.
fn ready(
    judge: &Judge,
    answers: &[Answer],
    matcher: &Matcher,
) -> Result<(Ready, Option<Summary>), Refusal> {
    let status = answers.first().and_then(|a| a.status);
    if answers.iter().any(|a| a.blocked) {
        return Err(Refusal {
            reason: reasons::ORIGINAL_BLOCKED,
            message: "an answer to the original request was a challenge, so no candidate can be judged against it".to_owned(),
            status,
        });
    }
    match judge {
        Judge::Keep(rule) => {
            let every = answers.iter().all(|a| {
                a.response
                    .as_ref()
                    .is_some_and(|r| rule.matches(r, &a.body, a.has_body))
            });
            if every {
                Ok((Ready::Keep(rule.clone()), None))
            } else {
                Err(Refusal {
                    reason: reasons::KEEP_NOT_MATCHED,
                    message: format!(
                        "the answer to the original request (status {}) does not match --keep, so nothing would ever be judged the same",
                        status.map_or_else(|| "none".to_owned(), |s| s.to_string())
                    ),
                    status,
                })
            }
        }
        Judge::Baseline => {
            let samples: Vec<Sample<'_>> = answers.iter().map(sample).collect();
            let baseline = Baseline::of_with(
                &samples,
                &BaselineOptions {
                    challenge: Some(matcher),
                },
            )
            .map_err(|e| Refusal {
                reason: reasons::ORIGINAL_UNSTABLE,
                message: e.to_string(),
                status,
            })?;
            if baseline.blocked().is_some() {
                return Err(Refusal {
                    reason: reasons::ORIGINAL_BLOCKED,
                    message: "an answer to the original request matched a challenge signature, so no candidate can be judged against it".to_owned(),
                    status,
                });
            }
            let notes = baseline.notes();
            if let Some(note) = notes
                .iter()
                .find(|n| matches!(n, Note::StatusVaries | Note::Unstable))
            {
                return Err(Refusal {
                    reason: reasons::ORIGINAL_UNSTABLE,
                    message: format!(
                        "the original request's answers did not agree ({}: {}), so the same answer cannot be told from a different one",
                        note.as_str(),
                        note.message()
                    ),
                    status,
                });
            }
            let summary = baseline.summary();
            Ok((Ready::Baseline(Box::new(baseline)), Some(summary)))
        }
    }
}

/// The request with the items at `removed` taken out, or `None` when the
/// edit language cannot build it.
fn message(target: &Target, items: &Items, removed: &[usize]) -> Option<Message> {
    let edited = items
        .candidate(&target.request, target.body.as_deref(), removed)
        .ok()?;
    let body = edited.body().map(<[u8]>::to_vec);
    Some(Message::Request {
        request: Box::new(edited.request),
        body,
    })
}

/// Compare an unmodified control with the scan's original baseline answer.
/// An unavailable reference is conservatively treated as different.
fn same_as_reference(active: &ActiveTarget, answer: &Answer, matcher: &Matcher) -> bool {
    let snapshot = &active.flow;
    let Some(response) = snapshot.flow.response.as_ref() else {
        return false;
    };
    let body = match &snapshot.response_body {
        teapot_lua::handoff::BodyState::None => &[][..],
        teapot_lua::handoff::BodyState::Buffered { decoded, .. } => decoded.as_slice(),
        _ => return false,
    };
    let reference = Sample::new(response.status(), &response.headers, body);
    let options = BaselineOptions {
        challenge: Some(matcher),
    };
    Baseline::of_with(&[reference], &options)
        .is_ok_and(|base| base.differs_with(&sample(answer), &options).is_same())
}

/// Strict response equivalence for a status-only condition. The condition
/// cannot tell a same-status expiry page from the finding, so after a refresh
/// the body must still be the one the finding established. Headers are not
/// included: dates and request ids legitimately change between sends.
fn same_status_and_body(active: &ActiveTarget, answer: &Answer) -> bool {
    let snapshot = &active.flow;
    if snapshot.flow.response.as_ref().and_then(Response::status) != answer.status {
        return false;
    }
    match &snapshot.response_body {
        teapot_lua::handoff::BodyState::None => !answer.has_body,
        teapot_lua::handoff::BodyState::Buffered { decoded, .. } => {
            answer.has_body
                && decoded
                    .get(..MAX_COMPARE_BODY)
                    .unwrap_or(decoded.as_slice())
                    == answer.body
        }
        _ => false,
    }
}

fn control_class(
    active: &ActiveTarget,
    answer: &Answer,
    matcher: &Matcher,
    strict_body: bool,
) -> &'static str {
    let same = if strict_body {
        same_status_and_body(active, answer)
    } else {
        same_as_reference(active, answer, matcher)
    };
    if same {
        class_of(
            active
                .flow
                .flow
                .response
                .as_ref()
                .and_then(Response::status),
            false,
        )
    } else {
        "repro-mismatch"
    }
}

/// Whether a keep rule judges only the response status.
fn status_only(rule: &CompiledRule) -> bool {
    use teapot_core::filter::ast::{Expr, ExprKind, Term};
    fn status(expr: &Expr) -> bool {
        match &expr.kind {
            ExprKind::And(children) | ExprKind::Or(children) => children.iter().all(status),
            ExprKind::Not(child) => status(child),
            ExprKind::Term(term) => matches!(term, Term::Status(_)),
        }
    }
    teapot_core::filter::parse(rule.text())
        .ok()
        .and_then(|filter| filter.root)
        .is_some_and(|root| status(&root))
}

/// Send one judgement through the macro's usual expiry protocol, charging
/// every preceding step, control and retry to the same finding budget.
#[allow(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "the send context and the complete expiry protocol"
)]
async fn send_fresh<R: Resolve + 'static, D: Dial>(
    cx: &Cx,
    env: &Env<'_, R, D>,
    job: &JobRef,
    target: &Target,
    items: &Items,
    removed: &[usize],
    judge: &Judge,
    label: &str,
    written: &mut u64,
    fresh: &mut Fresh<'_>,
) -> Result<Option<Answer>, Stop> {
    let mut turn = fresh.link.turn(format!("repro:{label}"));
    let mut first = None;
    let mut retried = false;
    let strict_body = matches!(judge, Judge::Keep(rule) if status_only(rule));
    loop {
        let active = if let Some(initial) = fresh.initial.take() {
            initial
        } else {
            let needed = if fresh.link.needs_refresh() {
                fresh.link.earlier_steps()
            } else {
                0
            };
            if fresh.budget.saturating_sub(*written) < needed + 1 {
                return Err(Stop::Refused(CommandError::refused(
                    "stage-budget",
                    "the reproduction budget cannot cover the next macro send",
                )));
            }
            let before = fresh.link.counts().earlier_sent;
            let got = fresh
                .link
                .target(cx, fresh.engine, job, env.session.as_ref())
                .await;
            *written += fresh.link.counts().earlier_sent.saturating_sub(before);
            got.map_err(|e| {
                // bn-wgw2: a build that is not the planned endpoint says so.
                let message = match &e {
                    crate::scan::fresh::LinkStop::Drifted(drift) => drift.message.clone(),
                    _ => "the macro could not build the next request".to_owned(),
                };
                Stop::Refused(CommandError::with_reason(
                    ErrorClass::Refused,
                    e.reason(),
                    "earlier-step-failed",
                    message,
                ))
            })?
        };
        if *written >= fresh.budget {
            return Err(Stop::Refused(CommandError::refused(
                "stage-budget",
                "the reproduction budget cannot cover the next macro send",
            )));
        }
        let (request, body) = if turn.phase() == Phase::Control {
            (
                active.request.clone(),
                active
                    .raw_body
                    .clone()
                    .or_else(|| (!active.body.is_empty()).then(|| active.body.clone())),
            )
        } else if let Some((point, value)) = &fresh.point {
            // bn-1899: the finding's point, proved in this fresh build.
            let at = fresh.evidence.point(point).ok_or_else(|| {
                Stop::Refused(CommandError::refused(
                    "macro-point",
                    "the finding's point is not in its evidence",
                ))
            })?;
            let at = fresh
                .link
                .same_point(fresh.evidence.side(), at, active.side())
                .map_err(|r| Stop::Refused(CommandError::refused(r.reason, r.message)))?;
            active.with_value(at, value).ok_or_else(|| {
                Stop::Refused(CommandError::refused(
                    "macro-point",
                    "the finding's point cannot be written",
                ))
            })?
        } else {
            (
                active.request.clone(),
                active
                    .raw_body
                    .clone()
                    .or_else(|| (!active.body.is_empty()).then(|| active.body.clone())),
            )
        };
        if turn.phase() != Phase::Control {
            let decoded_body = decoded(&request.headers, body.as_deref().unwrap_or_default());
            let current_items = teapot_core::minimise::items(
                &request,
                &decoded_body,
                &crate::commands::flows_minimise::item_options(fresh.engine, env.session.as_ref()),
            );
            if &current_items != items {
                return Err(Stop::Refused(CommandError::refused(
                    "macro-shape",
                    "the refreshed request's removable items changed",
                )));
            }
        }
        let edited = if turn.phase() == Phase::Control {
            Some(Message::Request {
                request: Box::new(request),
                body,
            })
        } else {
            items
                .candidate(&request, body.as_deref(), removed)
                .ok()
                .map(|e| {
                    let body = e.body().map(<[u8]>::to_vec);
                    Message::Request {
                        request: Box::new(e.request),
                        body,
                    }
                })
        };
        let Some(edited) = edited else {
            return Ok(None);
        };
        let mut current = target.clone();
        current.destination = active.destination.clone();
        let answer = send_one(
            cx,
            env,
            job,
            &current,
            edited,
            label.to_owned(),
            written,
            Some(&active.set_by_caller),
        )
        .await?;
        let class = if turn.phase() == Phase::Control {
            control_class(&active, &answer, &env.matcher, strict_body)
        } else if let Judge::Keep(rule) = judge {
            if answer
                .response
                .as_ref()
                .is_some_and(|r| rule.matches(r, &answer.body, answer.has_body))
            {
                control_class(&active, &answer, &env.matcher, strict_body)
            } else {
                "repro-mismatch"
            }
        } else {
            class_of(answer.status, answer.blocked)
        };
        match turn.answered(Some(class)) {
            Next::Control => first = Some(answer),
            Next::Retry => retried = true,
            Next::KeepFirst => return Ok(first),
            Next::Done => {
                if retried
                    && strict_body
                    && matches!(judge, Judge::Keep(rule) if answer.response.as_ref().is_some_and(|r| rule.matches(r, &answer.body, answer.has_body)))
                    && !same_status_and_body(&fresh.evidence, &answer)
                {
                    return Err(Stop::Refused(CommandError::refused(
                        "macro-unconfirmed",
                        "the retried response differs from the finding's evidence",
                    )));
                }
                return Ok(Some(answer));
            }
        }
    }
}

/// Minimises `target` (module docs): at most `ceiling` candidates after the
/// samples. Never fails: a refusal or a stop is in the outcome.
pub async fn run<R: Resolve + 'static, D: Dial>(
    cx: &Cx,
    env: &Env<'_, R, D>,
    job: &JobRef,
    target: &Target,
    items: &Items,
    judge: &Judge,
    ceiling: u64,
) -> RunOutcome {
    run_with_fresh(cx, env, job, target, items, judge, ceiling, None).await
}

/// As [`run`], with optional macro freshness and its total send budget.
#[allow(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "the minimiser context and complete driver loop"
)]
pub async fn run_with_fresh<R: Resolve + 'static, D: Dial>(
    cx: &Cx,
    env: &Env<'_, R, D>,
    job: &JobRef,
    target: &Target,
    items: &Items,
    judge: &Judge,
    ceiling: u64,
    mut fresh: Option<Fresh<'_>>,
) -> RunOutcome {
    let mut out = RunOutcome {
        kept: (0..items.len()).collect(),
        ..RunOutcome::default()
    };
    let Some(original) = message(target, items, &[]) else {
        out.stop = Some(Stop::Refused(CommandError::usage(
            "unsendable",
            "the stored request cannot be rebuilt from its parts",
        )));
        return out;
    };
    let mut answers = Vec::new();
    for n in 1..=judge.samples() {
        let label = format!("minimise flow {}: original {n}", target.flow.0);
        let sent = if let Some(f) = &mut fresh {
            send_fresh(
                cx,
                env,
                job,
                target,
                items,
                &[],
                judge,
                &label,
                &mut out.sent,
                f,
            )
            .await
        } else {
            send_one(
                cx,
                env,
                job,
                target,
                original.clone(),
                label,
                &mut out.sent,
                None,
            )
            .await
            .map(Some)
        };
        match sent {
            Ok(Some(a)) => answers.push(a),
            Ok(None) => {
                out.stop = Some(Stop::Refused(CommandError::refused(
                    "macro-point",
                    "the finding's request cannot be built",
                )));
                return out;
            }
            Err(stop) => {
                out.stop = Some(stop);
                return out;
            }
        }
    }
    out.samples = answers.len() as u64;
    out.minimised = answers.first().and_then(|a| a.flow);
    let (ready, summary) = match ready(judge, &answers, &env.matcher) {
        Ok(r) => r,
        Err(refusal) => {
            out.refusal = Some(refusal);
            return out;
        }
    };
    out.baseline = summary;
    drop(answers);
    let mut driver = Driver::new(items.len(), ceiling);
    loop {
        let candidate = match driver.step() {
            Step::Judge(c) => c,
            Step::Done(done) => {
                out.end = Some(done.end);
                break;
            }
        };
        let Some(message) = message(target, items, &candidate.removed) else {
            driver.answer(false);
            continue;
        };
        let label = format!(
            "minimise flow {}: candidate {} ({} items)",
            target.flow.0,
            driver.judgements() + 1,
            candidate.keep.len()
        );
        let sent = if let Some(f) = &mut fresh {
            send_fresh(
                cx,
                env,
                job,
                target,
                items,
                &candidate.removed,
                judge,
                &label,
                &mut out.sent,
                f,
            )
            .await
        } else {
            send_one(cx, env, job, target, message, label, &mut out.sent, None)
                .await
                .map(Some)
        };
        let answer = match sent {
            Ok(Some(a)) => a,
            Ok(None) => {
                driver.answer(false);
                continue;
            }
            Err(stop) => {
                out.stop = Some(stop);
                break;
            }
        };
        let Some(same) = ready.same(&answer, &env.matcher) else {
            out.stop = Some(Stop::Blocked {
                reason: reasons::BLOCKED,
                flow: answer.flow,
            });
            break;
        };
        if same {
            out.minimised = answer.flow.or(out.minimised);
        }
        driver.answer(same);
    }
    out.judgements = driver.judgements();
    driver.kept().clone_into(&mut out.kept);
    out.removed = (0..items.len()).filter(|i| !out.kept.contains(i)).collect();
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn answer(status: u16, body: &str) -> Answer {
        let mut headers = Headers::default();
        headers.push("Content-Type", "application/json");
        Answer {
            flow: None,
            status: Some(status),
            headers,
            response: None,
            body: body.as_bytes().to_vec(),
            has_body: true,
            blocked: false,
        }
    }

    fn refused(answers: &[Answer]) -> Option<&'static str> {
        ready(&Judge::Baseline, answers, &Matcher::default())
            .err()
            .map(|r| r.reason)
    }

    #[test]
    fn answers_that_disagree_or_a_challenge_refuse_before_anything_is_removed() {
        let same = |id: u32| {
            answer(
                200,
                &format!("{{\"tenant\":\"acme\",\"request_id\":\"req-{id}\"}}"),
            )
        };
        // A request id that varies is masked: ready.
        assert_eq!(refused(&[same(1), same(2), same(3)]), None);
        // A status that varies.
        assert_eq!(
            refused(&[same(1), answer(503, "{}"), same(3)]),
            Some(reasons::ORIGINAL_UNSTABLE)
        );
        // Body kinds that differ.
        assert_eq!(
            refused(&[same(1), answer(200, "<html><p>x</p></html>"), same(3)]),
            Some(reasons::ORIGINAL_UNSTABLE)
        );
        // A challenge (the pipeline's verdict).
        let mut challenged = same(2);
        challenged.blocked = true;
        assert_eq!(
            refused(&[same(1), challenged, same(3)]),
            Some(reasons::ORIGINAL_BLOCKED)
        );
    }

    #[test]
    fn a_candidate_is_the_same_only_outside_what_varies() {
        let base = |id: u32| {
            answer(
                200,
                &format!("{{\"tenant\":\"acme\",\"request_id\":\"req-{id}\"}}"),
            )
        };
        let (judge, summary) = ready(
            &Judge::Baseline,
            &[base(1), base(2), base(3)],
            &Matcher::default(),
        )
        .expect("ready");
        assert!(summary.is_some());
        let m = Matcher::default();
        assert_eq!(judge.same(&base(9), &m), Some(true));
        assert_eq!(
            judge.same(&answer(400, "{\"error\":\"tenant-required\"}"), &m),
            Some(false)
        );
        let other = answer(200, "{\"tenant\":\"other\",\"request_id\":\"req-9\"}");
        assert_eq!(judge.same(&other, &m), Some(false));
        let mut challenged = base(9);
        challenged.blocked = true;
        assert_eq!(
            judge.same(&challenged, &m),
            None,
            "a challenge is no judgement"
        );
    }

    #[test]
    fn only_status_rules_need_strict_macro_response_bodies() {
        assert!(status_only(
            &CompiledRule::parse("status:200").expect("status rule")
        ));
        assert!(status_only(
            &CompiledRule::parse("status:200 or status:201").expect("status rules")
        ));
        assert!(!status_only(
            &CompiledRule::parse("status:200 res.body:ok").expect("body rule")
        ));
    }
}
