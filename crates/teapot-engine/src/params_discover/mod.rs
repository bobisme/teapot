//! `params discover` (plan 9.13): a job of kind `params-discover`.
//!
//! [`run`] drives [`plan::Driver`] with a judge that sends. Every send is
//! one admission of the job (`JobRef::admit`: scope, the pass, the window,
//! the per-host limiter, the job's budget, stop) and one send through the
//! session sender (`ctx.sessions`, which draws the unit in the job and
//! writes the audit and the flow), with origin `params-discover`, the tag
//! `params-discover`, the job's id and the reference flow as parent. It goes
//! to the reference flow's own destination ([`Target::destination`]) and
//! follows nothing an answer names (`follow = 0`). Nothing here sends any
//! other way.
//!
//! Each send is exactly one request ([`send_options`]). `single_request`:
//! the session sender fetches no CSRF source page, runs no login and
//! retries nothing (no backend switch, no clearance solve, no relogin, no
//! unknown-outcome retry), so the answer judged is the one the request got,
//! and a challenge in it ends the run. A stale session (a spent CSRF token,
//! an expired login) is not refreshed during a run: its answers are judged
//! as they come, and controls that do not agree make every class
//! `unstable-baseline`. `set_by_caller`: every candidate name of the probe,
//! so CSRF tracking never puts a session token where the marker goes.
//!
//! The reference request is the flow's as a new send starts from it
//! ([`Target::of`], [`crate::replay::replay_source`]): a flow of clearance
//! provenance goes without its captured cookie and browser identity.
//!
//! 1. **Controls**: the unmodified request [`plan::CONTROLS`] times. A
//!    challenge ends the run (`challenged`). [`stable`] judges them: the
//!    baseline of all of them must have one status and one body kind, and
//!    each control must be the same as the baseline of the others (so a
//!    region that changed in one control only, noise the baseline cannot
//!    mask, is caught). Otherwise every class is `unstable-baseline` and no
//!    batch is sent.
//! 2. **Probes**: what the driver proposes, each the request with the
//!    probe's names added ([`probe::edits`]), judged by
//!    `Baseline::differs_with` against all the controls. A challenge ends
//!    the run (`challenged`).
//! 3. **An end** ([`Stop`]): a refused send, a challenge, an answer that did
//!    not come whole, a paused session, a probe the edit language cannot
//!    build, a stop or a pass stop of the job. None is a judgement: every
//!    name not judged is inconclusive with that reason.
//!
//! Owner: bn-2bvs (M6.5, notes/m6-5-layout.md).

pub mod plan;
pub mod probe;

use std::collections::HashMap;
use std::sync::Arc;

use asupersync::Cx;
use teapot_api::commands::params_discover::TAG;
use teapot_api::registry::CommandError;
use teapot_core::authz::MAX_COMPARE_BODY;
use teapot_core::baseline::{
    Baseline, Change, Class, Note, Options as BaselineOptions, Sample, Summary,
};
use teapot_core::challenge::Matcher;
use teapot_core::decode::{Limits as DecodeLimits, decode_body};
use teapot_core::edit::{ApplyError, ApplyOptions, EditList};
use teapot_core::flow::{Destination, Flow, FlowId, Headers, Origin, Request};
use teapot_core::points::PointClass;
use teapot_core::session::SessionRef;

use crate::jobs::{AdmitError, JobEnded, JobRef, RequestTarget};
use crate::replay::{Message, Outcome as HopOutcome, Send, replay_source};
use crate::sessions::{SendOptions, SessionRequest, SessionSend, SessionSendError};
use crate::stop::WorkKind;
use crate::upstream::dial::Dial;
use crate::upstream::resolve::Resolve;

use plan::{Driver, Kind, Outcome, Reason};
use probe::Slot;

/// The reference request.
#[derive(Debug, Clone)]
pub struct Target {
    /// The flow it comes from (each send's parent).
    pub flow: FlowId,
    /// Its request as stored.
    pub request: Request,
    /// Its stored body bytes (content coding kept); `None` for no body.
    pub body: Option<Vec<u8>>,
    /// Where it goes: the flow's own destination, and only there.
    pub destination: Destination,
    /// `GET /path`, for refusal rows and labels (never a value).
    pub listed: String,
}

impl Target {
    /// The reference request of `flow`, as a new send starts from it
    /// ([`replay_source`]: for a flow of clearance provenance, without its
    /// captured `Cookie` field and browser identity), `body` its stored body
    /// bytes, `destination` the flow's own.
    #[must_use]
    pub fn of(
        flow: &Flow,
        body: Option<Vec<u8>>,
        destination: Destination,
        listed: String,
    ) -> Self {
        Self {
            flow: flow.id,
            request: replay_source(flow),
            body,
            destination,
            listed,
        }
    }
}

/// One class, planned.
#[derive(Debug, Clone)]
pub struct ClassPlan {
    /// The class.
    pub class: PointClass,
    /// Where its names go.
    pub slot: Slot,
    /// Its names, in candidate order.
    pub names: Vec<String>,
    /// Its batches.
    pub batches: Vec<plan::Batch>,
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

/// What ended a run before the driver did. Never a judgement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Stop {
    /// The send was refused before a byte was written (no unit).
    Refused(CommandError),
    /// A challenge answered, or the job stopped work on the host.
    Blocked {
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
    /// The edit language could not build a probe (why, never a value).
    /// Planning builds one probe of each class first, so this is a bug
    /// caught, not a way a run ends.
    Unbuildable(String),
    /// The job is over (a stop, a pass stop, its time or request budget).
    Ended(JobEnded),
}

impl Stop {
    /// The reason the names not judged get.
    #[must_use]
    pub const fn reason(&self) -> Reason {
        match self {
            Self::Refused(_) => Reason::Ended("send-refused"),
            Self::Blocked { .. } => Reason::Challenged,
            Self::Unknown { .. } => Reason::Ended("outcome-unknown"),
            Self::Paused => Reason::Ended("session-paused"),
            Self::Unbuildable(_) => Reason::Ended("unbuildable"),
            Self::Ended(ended) => Reason::Ended(ended.state.as_str()),
        }
    }
}

/// One send of the run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Step {
    /// `control`, `batch`, `half` or `confirm`.
    pub kind: &'static str,
    /// The class's index; `None` for a control.
    pub class: Option<usize>,
    /// Halvings below the top batch.
    pub depth: u32,
    /// The first candidate.
    pub first: usize,
    /// How many candidates.
    pub count: usize,
    /// `sample`, `same`, `different`, `blocked` or `not-answered`.
    pub verdict: &'static str,
}

/// A name found, with its evidence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FoundName {
    /// The class's index.
    pub class: usize,
    /// The candidate.
    pub index: usize,
    /// The send alone, then the confirmation.
    pub flows: Vec<FlowId>,
    /// The confirmation's status.
    pub status: Option<u16>,
    /// The regions the confirmation changed.
    pub changes: Vec<Change>,
    /// More changed than listed.
    pub more: bool,
}

/// What [`run`] did.
#[derive(Debug, Clone, Default)]
pub struct RunOutcome {
    /// Requests written (each one unit).
    pub sent: u64,
    /// Every send, in order.
    pub trace: Vec<Step>,
    /// The conclusions, in the order reached ([`plan::Outcome::Found`]
    /// ones have their evidence in [`Self::found`]).
    pub outcomes: Vec<Outcome>,
    /// The names found, in the order found.
    pub found: Vec<FoundName>,
    /// What the controls' baseline saw.
    pub baseline: Option<Summary>,
    /// The flows of the controls that were answered, in order (bn-1m2s: the
    /// evidence of a name found, beside the reference and the probes).
    pub control_flows: Vec<FlowId>,
    /// Why the run ended early; `None` when every class was judged.
    pub stop: Option<Stop>,
}

/// One answer, as far as a judgement needs it.
struct Answer {
    flow: Option<FlowId>,
    status: Option<u16>,
    headers: Headers,
    /// The decoded body, at most [`MAX_COMPARE_BODY`] bytes.
    body: Vec<u8>,
    blocked: bool,
}

impl Answer {
    fn sample(&self) -> Sample<'_> {
        Sample::new(self.status, &self.headers, &self.body)
    }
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

/// The session options of every send of a run (module doc): one request
/// and nothing around it, and `caller_set` (the probe's candidate names;
/// none for a control) never given a session value.
#[must_use]
pub fn send_options(caller_set: &[String]) -> SendOptions {
    SendOptions::default()
        .single_request()
        .set_by_caller(caller_set.iter().cloned())
}

/// One send of a run.
struct Outgoing<'a> {
    message: Message,
    label: String,
    /// The candidate names it adds.
    names: &'a [String],
}

/// One admission and one send. `Err` is a [`Stop`]; `Ok` is a whole answer,
/// challenged or not.
async fn send_one<R: Resolve + 'static, D: Dial>(
    cx: &Cx,
    env: &Env<'_, R, D>,
    job: &JobRef,
    target: &Target,
    outgoing: Outgoing<'_>,
    written: &mut u64,
) -> Result<Answer, Stop> {
    let Outgoing {
        message,
        label,
        names,
    } = outgoing;
    let destination = &target.destination;
    let request_target = RequestTarget::new(
        destination.scheme.as_str(),
        destination.host.clone(),
        destination.port,
    );
    let admission = match job.admit(cx, label.clone(), &request_target).await {
        Ok(a) => a,
        Err(AdmitError::Ended(ended)) => return Err(Stop::Ended(ended)),
        Err(AdmitError::Skipped(_)) => return Err(Stop::Blocked { flow: None }),
    };
    let mut send = Send::replay(message, destination.clone(), Some(target.flow));
    send.origin = Origin::ParamsDiscover;
    send.kind = WorkKind::Job;
    send.label = label;
    // Never a target an answer names: no redirect is followed.
    send.follow = 0;
    send.keep_answer = true;
    send.tags = vec![TAG.to_owned()];
    send.job = Some(job.id());
    let options = send_options(names).in_job(job.clone());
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
        HopOutcome::Complete => {}
        HopOutcome::Unknown { .. } => {
            job.error();
            return Err(Stop::Unknown { flow: hop.flow });
        }
        HopOutcome::Stopped { .. } => {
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
        blocked: blocked.is_some(),
    })
}

/// The controls' verdict.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Stability {
    /// They agree: judge against this baseline.
    Stable,
    /// They do not (module doc, step 1), and why.
    Unstable(&'static str),
    /// One was a challenge.
    Challenged,
}

/// Whether `samples` (the controls) agree (module doc, step 1), and the
/// baseline of all of them.
#[must_use]
pub fn stable(samples: &[Sample<'_>], matcher: &Matcher) -> (Stability, Option<Baseline>) {
    let options = BaselineOptions {
        challenge: Some(matcher),
    };
    let Ok(baseline) = Baseline::of_with(samples, &options) else {
        return (Stability::Unstable("no-samples"), None);
    };
    if baseline.blocked().is_some() {
        return (Stability::Challenged, Some(baseline));
    }
    if let Some(note) = baseline
        .notes()
        .into_iter()
        .find(|n| matches!(n, Note::StatusVaries | Note::Unstable))
    {
        return (Stability::Unstable(note.as_str()), Some(baseline));
    }
    if samples.len() > 1 {
        for i in 0..samples.len() {
            let others: Vec<Sample<'_>> = samples
                .iter()
                .enumerate()
                .filter(|(j, _)| *j != i)
                .map(|(_, s)| *s)
                .collect();
            let Ok(rest) = Baseline::of_with(&others, &options) else {
                return (Stability::Unstable("no-samples"), Some(baseline));
            };
            match rest.differs_with(&samples[i], &options).class {
                Class::Same => {}
                Class::Blocked { .. } => return (Stability::Challenged, Some(baseline)),
                Class::Different { .. } => {
                    return (Stability::Unstable("control-differs"), Some(baseline));
                }
            }
        }
    }
    (Stability::Stable, Some(baseline))
}

/// The reference request with `edits` applied, as a message: the one way
/// a control or a probe is built, and planning's check that each class can
/// be built at all.
///
/// # Errors
///
/// [`ApplyError`] when the edit language cannot build it (a coded body that
/// does not decode, or not whole, among others).
pub fn build(target: &Target, edits: &EditList) -> Result<Message, ApplyError> {
    let edited = edits.apply(
        &target.request,
        target.body.as_deref(),
        &ApplyOptions::default(),
    )?;
    let body = edited.body().map(<[u8]>::to_vec);
    Ok(Message::Request {
        request: Box::new(edited.request),
        body,
    })
}

/// Runs the discovery of `classes` on `target` (module doc), `marker` the
/// value of every candidate. Never fails: an end is in the outcome.
pub async fn run<R: Resolve + 'static, D: Dial>(
    cx: &Cx,
    env: &Env<'_, R, D>,
    job: &JobRef,
    target: &Target,
    classes: &[ClassPlan],
    max_depth: u32,
    marker: &str,
) -> RunOutcome {
    let mut out = RunOutcome::default();
    let batches: Vec<Vec<plan::Batch>> = classes.iter().map(|c| c.batches.clone()).collect();
    let mut driver = Driver::new(&batches, max_depth);
    if let Some(baseline) = controls(cx, env, job, target, &mut driver, &mut out).await {
        probes(
            cx,
            env,
            job,
            target,
            classes,
            marker,
            &baseline,
            &mut driver,
            &mut out,
        )
        .await;
    }
    out.outcomes = driver.outcomes().to_vec();
    out
}

/// Step 1: the unmodified request [`plan::CONTROLS`] times, and the
/// baseline when their answers agree. `None` ends the run: `driver` is
/// ended with the reason, and `out.stop` says why when it was not judged.
async fn controls<R: Resolve + 'static, D: Dial>(
    cx: &Cx,
    env: &Env<'_, R, D>,
    job: &JobRef,
    target: &Target,
    driver: &mut Driver,
    out: &mut RunOutcome,
) -> Option<Baseline> {
    let original = match build(target, &EditList::new()) {
        Ok(m) => m,
        Err(e) => {
            driver.end(Reason::Ended("unbuildable"));
            out.stop = Some(Stop::Unbuildable(e.kind.to_string()));
            return None;
        }
    };
    let mut answers = Vec::new();
    for n in 1..=plan::CONTROLS {
        let label = format!("params discover flow {}: control {n}", target.flow.0);
        let step = Step {
            kind: "control",
            class: None,
            depth: 0,
            first: 0,
            count: 0,
            verdict: "sample",
        };
        let outgoing = Outgoing {
            message: original.clone(),
            label,
            names: &[],
        };
        match send_one(cx, env, job, target, outgoing, &mut out.sent).await {
            Ok(a) if a.blocked => {
                out.trace.push(Step {
                    verdict: "blocked",
                    ..step
                });
                out.stop = Some(Stop::Blocked { flow: a.flow });
                driver.end(Reason::Challenged);
                return None;
            }
            Ok(a) => {
                out.trace.push(step);
                answers.push(a);
            }
            Err(ended) => {
                out.trace.push(Step {
                    verdict: "not-answered",
                    ..step
                });
                driver.end(ended.reason());
                out.stop = Some(ended);
                return None;
            }
        }
    }
    out.control_flows = answers.iter().filter_map(|a| a.flow).collect();
    let samples: Vec<Sample<'_>> = answers.iter().map(Answer::sample).collect();
    let (stability, baseline) = stable(&samples, &env.matcher);
    out.baseline = baseline.as_ref().map(Baseline::summary);
    match (stability, baseline) {
        (Stability::Stable, Some(b)) => Some(b),
        (Stability::Challenged, _) => {
            out.stop = Some(Stop::Blocked {
                flow: answers.first().and_then(|a| a.flow),
            });
            driver.end(Reason::Challenged);
            None
        }
        _ => {
            driver.end(Reason::UnstableBaseline);
            None
        }
    }
}

/// Step 2: every probe `driver` proposes, judged against `baseline`.
#[allow(clippy::too_many_arguments, reason = "the parts of one run")]
async fn probes<R: Resolve + 'static, D: Dial>(
    cx: &Cx,
    env: &Env<'_, R, D>,
    job: &JobRef,
    target: &Target,
    classes: &[ClassPlan],
    marker: &str,
    baseline: &Baseline,
    driver: &mut Driver,
    out: &mut RunOutcome,
) {
    let options = BaselineOptions {
        challenge: Some(&env.matcher),
    };
    // The flow of each single name's first change, until its confirmation.
    let mut singles: HashMap<(usize, usize), Option<FlowId>> = HashMap::new();
    while let Some(probe) = driver.propose() {
        let class = &classes[probe.class];
        let names = class
            .names
            .get(probe.start..probe.start + probe.len)
            .unwrap_or_default();
        let step = Step {
            kind: probe.kind.as_str(),
            class: Some(probe.class),
            depth: probe.depth,
            first: probe.start,
            count: probe.len,
            verdict: "not-answered",
        };
        let built = probe::edits(class.slot, names.iter().map(String::as_str), marker)
            .ok_or_else(|| "a candidate name the edit language does not take".to_owned())
            .and_then(|edits| build(target, &edits).map_err(|e| e.kind.to_string()));
        let message = match built {
            Ok(m) => m,
            Err(why) => {
                driver.end(Reason::Ended("unbuildable"));
                out.stop = Some(Stop::Unbuildable(why));
                return;
            }
        };
        let label = format!(
            "params discover flow {}: {} {} ({} names)",
            target.flow.0,
            class.class.as_str(),
            probe.kind.as_str(),
            probe.len
        );
        let outgoing = Outgoing {
            message,
            label,
            names,
        };
        let reply = match send_one(cx, env, job, target, outgoing, &mut out.sent).await {
            Ok(a) => a,
            Err(ended) => {
                out.trace.push(step);
                driver.end(ended.reason());
                out.stop = Some(ended);
                return;
            }
        };
        let verdict = if reply.blocked {
            None
        } else {
            let v = baseline.differs_with(&reply.sample(), &options);
            (!v.is_blocked()).then_some(v)
        };
        let Some(verdict) = verdict else {
            out.trace.push(Step {
                verdict: "blocked",
                ..step
            });
            out.stop = Some(Stop::Blocked { flow: reply.flow });
            driver.end(Reason::Challenged);
            return;
        };
        let different = verdict.is_different();
        out.trace.push(Step {
            verdict: if different { "different" } else { "same" },
            ..step
        });
        if probe.len == 1 && different {
            if probe.kind == Kind::Confirm {
                let first = singles.remove(&(probe.class, probe.start)).flatten();
                let (changes, more) = match verdict.class {
                    Class::Different { changes, more } => (changes, more),
                    _ => (Vec::new(), false),
                };
                out.found.push(FoundName {
                    class: probe.class,
                    index: probe.start,
                    flows: first.into_iter().chain(reply.flow).collect(),
                    status: reply.status,
                    changes,
                    more,
                });
            } else {
                singles.insert((probe.class, probe.start), reply.flow);
            }
        }
        driver.answer(different);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_of(status: u16, body: &str) -> (Headers, Vec<u8>, u16) {
        let mut headers = Headers::default();
        headers.push("Content-Type", "application/json");
        (headers, body.as_bytes().to_vec(), status)
    }

    fn judge(answers: &[(u16, &str)]) -> Stability {
        let held: Vec<_> = answers.iter().map(|(s, b)| sample_of(*s, b)).collect();
        let samples: Vec<Sample<'_>> = held
            .iter()
            .map(|(h, b, s)| Sample::new(Some(*s), h, b))
            .collect();
        stable(&samples, &Matcher::default()).0
    }

    /// One request per send (no CSRF source fetch, login, retry or solve),
    /// and every candidate name kept from session values.
    #[test]
    fn every_send_is_one_request_and_its_names_are_the_callers() {
        let names = vec!["csrf".to_owned(), "X-CSRF-Token".to_owned()];
        let options = send_options(&names);
        assert!(options.single_request);
        assert_eq!(
            options.set_by_caller.into_iter().collect::<Vec<_>>(),
            ["X-CSRF-Token", "csrf"]
        );
        assert!(!options.retry_unknown_once && !options.probe);
        let control = send_options(&[]);
        assert!(control.single_request && control.set_by_caller.is_empty());
    }

    #[test]
    fn controls_that_agree_beyond_what_varies_are_stable() {
        // Ids and times that the baseline masks by name.
        assert_eq!(
            judge(&[
                (
                    200,
                    r#"{"page":"noisy","request_id":"req-0001","served_at":1}"#
                ),
                (
                    200,
                    r#"{"page":"noisy","request_id":"req-0002","served_at":2}"#
                ),
                (
                    200,
                    r#"{"page":"noisy","request_id":"req-0003","served_at":3}"#
                ),
            ]),
            Stability::Stable
        );
        // A value that changed every time is learned as varying.
        assert_eq!(
            judge(&[
                (200, r#"{"n":"a1"}"#),
                (200, r#"{"n":"b2"}"#),
                (200, r#"{"n":"c3"}"#),
            ]),
            Stability::Stable
        );
    }

    #[test]
    fn controls_that_disagree_are_unstable() {
        assert_eq!(
            judge(&[
                (200, r#"{"a":1}"#),
                (503, r#"{"a":1}"#),
                (200, r#"{"a":1}"#)
            ]),
            Stability::Unstable("status-varies")
        );
        // A notice in one control only: each pair of the others agrees, so
        // only the leave-one-out check sees it.
        for at in 0..3 {
            let mut answers = vec![(200, r#"{"page":"x"}"#); 3];
            answers[at] = (200, r#"{"page":"x","notice":"warming"}"#);
            assert_eq!(
                judge(&answers),
                Stability::Unstable("control-differs"),
                "{at}"
            );
        }
    }
}
