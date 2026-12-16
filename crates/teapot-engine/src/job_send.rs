//! One send of a job from a stored flow (bn-1hvi): the path `params
//! discover` and `token attack` share, and the only one either sends by.
//!
//! The message is built by the job from the flow's request as a new send
//! starts from it ([`crate::replay::replay_source`]: a flow of clearance
//! provenance goes without its captured cookie and browser identity), with
//! the job's edit applied. [`send`] then:
//!
//! 1. admits it in the job (`JobRef::admit`: scope, the pass, the window,
//!    the per-host limiter, the job's budget, stop);
//! 2. sends it once through the session sender (`ctx.sessions`, which
//!    draws the unit from the allocator in the job and writes the audit and
//!    the flow), to the flow's own destination, with the job's origin, tag
//!    and id and the stored flow as parent, following nothing an answer
//!    names (`follow = 0`);
//! 3. charges it to the job (`admission.sent` or `refused`), counts a
//!    block against the host, and reads the one hop's answer: its flow,
//!    status, headers and body (decoded, at most [`MAX_COMPARE_BODY`]
//!    bytes).
//!
//! An answer that did not come whole, a refused send, a paused session or
//! the job's end is an [`Ended`], never an answer.

use asupersync::Cx;
use teapot_api::registry::CommandError;
use teapot_core::authz::MAX_COMPARE_BODY;
use teapot_core::decode::{Limits as DecodeLimits, decode_body};
use teapot_core::flow::{Destination, FlowId, Headers, Origin};
use teapot_core::session::SessionRef;

use crate::jobs::{AdmitError, JobEnded, JobRef, RequestTarget};
use crate::replay::{Message, Outcome as HopOutcome, Send};
use crate::sessions::{SendOptions, SessionRequest, SessionSend, SessionSendError};
use crate::stop::WorkKind;
use crate::upstream::dial::Dial;
use crate::upstream::resolve::Resolve;

/// One send of a job.
#[derive(Debug)]
pub struct JobSend<'a> {
    /// The message, built from the stored flow's [`replay_source`](crate::replay::replay_source).
    pub message: Message,
    /// The stored flow: the send's parent. bn-3gsw1: `None` for a request
    /// no stored flow gave (a scan's identity probe).
    pub parent: Option<FlowId>,
    /// The flow's own destination, and only there.
    pub destination: &'a Destination,
    /// `GET /path`, for a refusal row (never a value).
    pub listed: &'a str,
    /// The job's label of this send.
    pub label: String,
    /// The origin of the flow written.
    pub origin: Origin,
    /// The tag of the flow written.
    pub tag: &'static str,
    /// The session it goes as; `None` sends the request as built.
    pub session: Option<SessionRef>,
    /// The job's send options (`in_job` is added here).
    pub options: SendOptions,
}

/// A whole answer.
#[derive(Debug, Clone)]
pub struct Answer {
    /// The flow written.
    pub flow: Option<FlowId>,
    /// Its status.
    pub status: Option<u16>,
    /// Its headers.
    pub headers: Headers,
    /// Its body, decoded, at most [`MAX_COMPARE_BODY`] bytes.
    pub body: Vec<u8>,
    /// The session sender or the job saw a challenge in it.
    pub blocked: bool,
    /// bn-3gsw1: the answer matched the session's logged-out rule.
    pub logged_out: bool,
}

/// Why a send gave no answer. Never a judgement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Ended {
    /// Refused before a byte was written (no unit).
    Refused(CommandError),
    /// The job stopped work on the host before the send.
    Blocked,
    /// Written, and no whole answer: never sent again.
    Unknown {
        /// Its flow.
        flow: Option<FlowId>,
    },
    /// The session is paused (before the send, or by it).
    Paused,
    /// The job is over (a stop, a pass stop, its time or request budget).
    Ended(JobEnded),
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

/// One admission and one send (module doc). `written` counts the sends
/// that reached the wire (each one unit).
///
/// # Errors
///
/// [`Ended`]: why no answer is judged.
pub async fn send<R: Resolve + 'static, D: Dial>(
    cx: &Cx,
    sender: &SessionSend<R, D>,
    job: &JobRef,
    one: JobSend<'_>,
    written: &mut u64,
) -> Result<Answer, Ended> {
    let JobSend {
        message,
        parent,
        destination,
        listed,
        label,
        origin,
        tag,
        session,
        options,
    } = one;
    let request_target = RequestTarget::new(
        destination.scheme.as_str(),
        destination.host.clone(),
        destination.port,
    );
    let admission = match job.admit(cx, label.clone(), &request_target).await {
        Ok(a) => a,
        Err(AdmitError::Ended(ended)) => return Err(Ended::Ended(ended)),
        Err(AdmitError::Skipped(_)) => return Err(Ended::Blocked),
    };
    let mut send = Send::replay(message, destination.clone(), parent);
    send.origin = origin;
    send.kind = WorkKind::Job;
    send.label = label;
    // Never a target an answer names: no redirect is followed.
    send.follow = 0;
    send.keep_answer = true;
    send.tags = vec![tag.to_owned()];
    send.job = Some(job.id());
    let request = SessionRequest::new(send, session).with_options(options.in_job(job.clone()));
    // Boxed: a send's future is large (clippy large_futures).
    let answered = match Box::pin(sender.send(cx, request)).await {
        Ok(answered) => answered,
        Err(error) => {
            let e = CommandError::from(&error);
            admission.refused(e.reason(), listed);
            if let Some(blocked) = error.blocked() {
                job.record_block(&request_target.host, Some(&blocked));
            }
            return Err(match error {
                SessionSendError::Paused { .. } => Ended::Paused,
                _ => Ended::Refused(e),
            });
        }
    };
    admission.sent();
    *written += 1;
    let blocked = answered.blocked().cloned();
    let logged_out = answered.is_logged_out();
    if !answered.job_block_accounted() {
        job.record_block(&request_target.host, blocked.as_ref());
    }
    if answered.relogin.as_ref().is_some_and(|used| used.paused) {
        return Err(Ended::Paused);
    }
    let Some(hop) = answered.replayed.hops.into_iter().next() else {
        job.error();
        return Err(Ended::Unknown { flow: None });
    };
    match &hop.outcome {
        HopOutcome::Complete => {}
        HopOutcome::Unknown { .. } => {
            job.error();
            return Err(Ended::Unknown { flow: hop.flow });
        }
        HopOutcome::Stopped { .. } => {
            return Err(job
                .ending()
                .map_or(Ended::Unknown { flow: hop.flow }, |state| {
                    Ended::Ended(JobEnded {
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
        logged_out,
    })
}
