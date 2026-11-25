//! The retry rules (plan 9.3, 16.1 change 5; bn-k64x).
//!
//! They run inside `SessionSend::send_prepared` (so in `send` too, and in
//! `send_times` after the batch): every send that names a session gets
//! them, whoever sends it (replay, `requests send`, macro steps,
//! `t.http.send`, a crawl, `authz compare`).
//!
//! # A logged-out answer
//!
//! When the answer matched the session's logged-out rule
//! (`SessionSent::logged_out`, bn-2pcb), `login.rs` decides: share a login
//! another send made, run the session's login macro once, or pause the
//! session (logged out again straight after a login; or in a job with no
//! login that can run). Then, only when the jar is new:
//!
//! - a `GET` or `HEAD` is sent ONCE more, as a new flow tagged
//!   [`RELOGIN_RETRY_TAG`] with the same parent as the first; in a job it
//!   is admitted there first (`JobRef::nested`: one unit, the budgets) and
//!   settled like any request. If its answer is logged-out again, the
//!   session is paused with both flows as evidence and nothing more is
//!   sent.
//! - any other method (`POST`, `PUT`, `PATCH`, `DELETE`, ...) is **not**
//!   sent again, by a command, a job or a macro step: a logged-out answer
//!   does not prove the action did not happen. The session is logged in
//!   again, so the next send works, and the result says
//!   `not_retried: state-changing` (the commands print a `Next:` to send it
//!   again). Lead decision: the bone text gives macro steps no rule of their
//!   own, so a macro step follows this rule too (a `GET` step is sent once
//!   more, a state-changing step is not, and the run stops at it).
//! - `--times N` (`send_times`) is never sent again (`not_retried: times`).
//!
//! What a send can cost when the target answers logged-out forever: the
//! request, the login's steps, one retry, then the session is paused and
//! every later send is refused (`session-paused`) before anything is
//! written. [`SessionSent::relogin`](super::SessionSent::relogin) says what
//! happened, names and flow IDs only.
//!
//! # An unknown outcome
//!
//! Never sent again by `flows replay`, `requests send` or a macro step. A
//! job may ask for ONE retry of a `GET` or `HEAD` per send
//! ([`SendOptions::retry_unknown_once`](super::SendOptions::retry_unknown_once),
//! off by default, with `in_job`): the retry is admitted in the job, is a
//! new flow whose parent is the first and tagged [`RETRY_UNKNOWN_TAG`], and
//! its outcome is final ([`UnknownRetry`]). Any other method is never sent
//! twice, by anything: the option on one is a bug (debug assertion) and is
//! ignored. A send retried this way is not sent a third time after a
//! logged-out answer (`not_retried: retried-once`).
//! An alternate upstream's unknown outcome whose physical byte count is also
//! unknown is never retried or used to enter relogin/CSRF retry work: its
//! dispatch winner means the target may already have acted. A complete
//! response remains valid evidence for the ordinary logged-out rule.
//!
//! Owner: bn-k64x (M4, notes/m4-layout.md).

use asupersync::Cx;
use serde::Serialize;
use teapot_api::commands::sessions::ReloginUsed;
use teapot_api::registry::{CommandError, ErrorClass};
use teapot_core::flow::FlowId;
use teapot_core::session::{SessionName, SessionRef};

use super::logged_out::LoggedOut;
use super::login::{Handled, Seen};
use super::{SessionBatch, SessionRequest, SessionSend, SessionSent, registry};
use crate::jobs::{AdmitError, JobRef, RequestTarget};
use crate::replay::{Message, Outcome, Send};
use crate::stop::{Work, WorkKind};
use crate::upstream::dial::Dial;
use crate::upstream::resolve::Resolve;

/// The tag on the second flow of a job's retry of an unknown outcome.
pub const RETRY_UNKNOWN_TAG: &str = "retry:outcome-unknown";

/// The tag on the flow of the one retry after a login.
pub const RELOGIN_RETRY_TAG: &str = "retry:relogin";

/// The tag on the one job retry after a native challenge switched its host
/// to the impersonate backend.
pub const CHALLENGE_BACKEND_RETRY_TAG: &str = "retry:challenge-backend";

/// A job's one retry of an unknown-outcome `GET` or `HEAD` (module docs).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct UnknownRetry {
    /// The flow whose outcome was unknown.
    pub first: Option<FlowId>,
    /// The second flow, when it was sent (its parent is `first`).
    pub second: Option<FlowId>,
    /// How the second ended: `complete`, `unknown`, `stopped`, or the
    /// reason word it was not sent (a refusal, the job's end).
    pub outcome: String,
}

/// What the retry rules need after a send: the request as given, the
/// session, and the login generation it went with.
#[derive(Debug, Clone)]
pub(super) struct Again {
    request: SessionRequest,
    name: Option<SessionName>,
    generation: u64,
    /// The job's unknown-outcome retry applies.
    unknown: bool,
    /// An eligible job challenge may make one audited backend decision.
    challenge: bool,
    /// A direct challenge to an original GET or HEAD may be retried once.
    challenge_retry: bool,
}

impl Again {
    /// The job's unknown-outcome retry applies (bn-jo96: the first flow's
    /// stored error leaves the resend to the retry's link).
    pub(super) const fn resends_unknown(&self) -> bool {
        self.unknown
    }
}

/// `GET` and `HEAD`: the methods sent again.
fn is_safe(message: &Message) -> bool {
    match message {
        Message::Request { request, .. } => {
            matches!(request.method(), Some(b"GET" | b"HEAD"))
        }
        Message::Raw(_) => false,
    }
}

/// The job's unknown-outcome retry may apply to `request`: asked for, in a
/// job, and a `GET` or `HEAD` (anything else is a bug of the caller).
fn unknown_retry_applies(request: &SessionRequest) -> bool {
    if !request.options.retry_unknown_once {
        return false;
    }
    let safe = is_safe(&request.send.message);
    debug_assert!(
        safe,
        "SendOptions::retry_unknown_once on a request that is not a GET or HEAD: a state-changing request is never sent twice"
    );
    safe && request.options.job.is_some()
}

/// The automatic challenge action is allowed only for a request whose send
/// and admission independently name the same job. Merely carrying a
/// `JobRef` for an internal fetch is not authority to mutate backend state.
fn challenge_action_applies(request: &SessionRequest) -> bool {
    let Some(job) = request.options.job.as_ref() else {
        return false;
    };
    request.send.kind == WorkKind::Job && request.send.job == Some(job.0.id())
}

/// Only a direct challenged response can authorize a resend. A challenge on
/// any redirect hop is still switched and reported, but replaying the
/// original chain could repeat an already completed request.
fn direct_challenge(sent: &SessionSent) -> bool {
    sent.replayed.hops.len() == 1
        && sent.replayed.hops.first().is_some_and(|hop| {
            matches!(
                hop.blocked.as_ref(),
                Some(crate::challenge::Blocked::Challenge { .. })
            )
        })
}

fn ended_unknown(sent: &SessionSent) -> bool {
    sent.replayed
        .hops
        .last()
        .is_some_and(|hop| matches!(hop.outcome, Outcome::Unknown { .. }))
}

/// Whether any automatic work may follow a completed send operation.
///
/// Alternate-transport dispatch without an exact physical-byte witness is
/// terminal even when a response head was judged first: the peer may already
/// have acted, so no resend, login, CSRF fetch, or secondary retry rule may
/// create more traffic. A complete alternate response remains valid evidence
/// for the ordinary logged-out rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AutomaticFollowup {
    Allowed,
    WireUnknown,
}

impl AutomaticFollowup {
    const fn allowed(self) -> bool {
        matches!(self, Self::Allowed)
    }
}

fn automatic_followup(replayed: &crate::replay::Replayed) -> AutomaticFollowup {
    if replayed
        .hops
        .iter()
        .any(|hop| matches!(hop.outcome, Outcome::Unknown { .. }) && !hop.sent_bytes_known)
    {
        AutomaticFollowup::WireUnknown
    } else {
        AutomaticFollowup::Allowed
    }
}

fn batch_followup(batch: &crate::replay::Batch) -> AutomaticFollowup {
    if batch
        .sent
        .iter()
        .any(|replayed| !automatic_followup(replayed).allowed())
    {
        AutomaticFollowup::WireUnknown
    } else {
        AutomaticFollowup::Allowed
    }
}

fn retryable_unknown(sent: &SessionSent) -> bool {
    ended_unknown(sent) && automatic_followup(&sent.replayed).allowed()
}

/// Complete, not blocked: an answer that says the jar works (when it is not
/// logged-out).
fn answered(sent: &SessionSent) -> bool {
    sent.replayed
        .hops
        .last()
        .is_some_and(|h| h.outcome.is_complete())
        && sent.blocked().is_none()
}

fn outcome_word(sent: &SessionSent) -> &'static str {
    match sent.replayed.hops.last().map(|h| &h.outcome) {
        Some(Outcome::Complete) => "complete",
        Some(Outcome::Unknown { .. }) => "unknown",
        Some(Outcome::Stopped { .. }) => "stopped",
        None => "not-sent",
    }
}

fn first_flow(sent: &SessionSent) -> Option<FlowId> {
    sent.replayed.hops.first().and_then(|h| h.flow)
}

/// The wait for the session's turn, as work on the stop path.
fn work_of(send: &Send, name: &SessionName) -> Work {
    let work = Work::new(send.kind, format!("login of session {name}"));
    match send.job {
        Some(job) => work.in_job(job),
        None => work,
    }
}

fn relogin_used(logged_out: &LoggedOut, handled: &Handled, login: Option<String>) -> ReloginUsed {
    ReloginUsed {
        logged_out_flow: logged_out.flow.map(|f| f.0),
        rule: logged_out.rule.clone(),
        action: handled.action.to_owned(),
        login,
        ran: handled.ran,
        generation: handled.generation,
        login_flows: handled.flows.iter().map(|f| f.0).collect(),
        login_job: handled.job.map(|j| j.0),
        retried: false,
        retry_flow: None,
        not_retried: None,
        reason: handled.reason.clone(),
        paused: handled.paused,
    }
}

impl<R: Resolve + 'static, D: Dial> SessionSend<R, D> {
    /// What the rules need after `request` is sent; `None` when they have
    /// nothing to do with it (no named session and no unknown retry, a
    /// probe, a login's own step).
    pub(super) fn again_for(&self, request: &SessionRequest) -> Option<Again> {
        if !allows_again(self.in_login, request) {
            return None;
        }
        let unknown = unknown_retry_applies(request);
        let challenge = self.challenge_switch.is_some() && challenge_action_applies(request);
        let challenge_retry = challenge && is_safe(&request.send.message);
        let name = match &request.session {
            Some(SessionRef::Named(name)) => Some(name.clone()),
            _ => None,
        };
        if name.is_none() && !unknown && !challenge {
            return None;
        }
        if matches!(request.send.message, Message::Raw(_)) {
            return None;
        }
        let generation = name
            .as_ref()
            .map_or(0, |n| self.logins.generation(&self.sessions, n));
        let mut request = request.clone();
        request.send.session = None;
        Some(Again {
            request,
            name,
            generation,
            unknown,
            challenge,
            challenge_retry,
        })
    }

    /// Applies the one first-challenge decision and leaves its notice on the
    /// challenged hop for every command frontend to show.
    async fn challenge_action(
        &self,
        sent: &mut SessionSent,
        again: &Again,
    ) -> Option<crate::challenge::SwitchNotice> {
        if !again.challenge {
            return None;
        }
        let switcher = self.challenge_switch.as_ref()?;
        let hop = sent.replayed.hops.iter_mut().find(|hop| {
            matches!(
                hop.blocked.as_ref(),
                Some(crate::challenge::Blocked::Challenge { .. })
            )
        })?;
        let crate::challenge::Blocked::Challenge { vendor, .. } = hop.blocked.as_ref()? else {
            return None;
        };
        let notice = switcher
            .consider(
                &hop.destination.host,
                vendor,
                hop.upstream_backend,
                hop.flow,
            )
            .await?;
        hop.challenge_notice = Some(notice.clone());
        if let Some(job) = &again.request.options.job {
            job.0.record_challenge_notice(notice.clone());
        }
        Some(notice)
    }

    /// The one job retry after a successful backend switch. It is admitted
    /// as fresh job work, linked to the challenged flow, and sent through
    /// `send_direct`, so no retry rule can recurse.
    async fn challenge_retry(
        &self,
        cx: &Cx,
        first: SessionSent,
        again: &Again,
        notice: crate::challenge::SwitchNotice,
    ) -> SessionSent {
        if !notice.switched() || !again.challenge_retry || !direct_challenge(&first) {
            return first;
        }
        let parent = first_flow(&first);
        let mut request = again.request.clone();
        request.options.retry_unknown_once = false;
        request.send.parent = parent;
        request
            .send
            .tags
            .push(CHALLENGE_BACKEND_RETRY_TAG.to_owned());
        match Box::pin(self.retry(cx, request)).await {
            Ok(mut second) => {
                if let Some(hop) = second.replayed.hops.first_mut() {
                    hop.challenge_notice = Some(notice);
                }
                second
            }
            Err(reason) => {
                tracing::warn!(host = %notice.host, %reason, "challenge backend retry was not sent");
                first
            }
        }
    }

    /// The login generation of `name` now.
    fn generation_now(&self, name: Option<&SessionName>) -> u64 {
        name.map_or(0, |n| self.logins.generation(&self.sessions, n))
    }

    /// A retry: in the caller's job (admitted first, settled after), or as
    /// a plain send. `Err` is the reason word it was not sent.
    async fn retry(&self, cx: &Cx, request: SessionRequest) -> Result<SessionSent, String> {
        let Some(job) = request.options.job.as_ref().map(|j| j.0.nested()) else {
            return Box::pin(self.send_direct(cx, request))
                .await
                .map_err(|e| CommandError::from(&e).reason().to_owned());
        };
        Box::pin(retry_in_job(self, cx, request, &job)).await
    }

    /// The job's one retry of an unknown outcome (module docs): the send to
    /// judge next, the generation it went with, and whether it was a retry.
    async fn unknown_retry(
        &self,
        cx: &Cx,
        mut sent: SessionSent,
        again: &Again,
    ) -> (SessionSent, u64, bool) {
        if !(again.unknown && retryable_unknown(&sent)) {
            return (sent, again.generation, false);
        }
        let first = sent.replayed.hops.last().and_then(|h| h.flow);
        let mut request = again.request.clone();
        request.options.retry_unknown_once = false;
        if first.is_some() {
            request.send.parent = first;
        }
        request.send.tags.push(RETRY_UNKNOWN_TAG.to_owned());
        let generation = self.generation_now(again.name.as_ref());
        match Box::pin(self.retry(cx, request)).await {
            Ok(mut second) => {
                second.unknown_retry = Some(UnknownRetry {
                    first,
                    second: first_flow(&second),
                    outcome: outcome_word(&second).to_owned(),
                });
                (second, generation, true)
            }
            Err(reason) => {
                sent.unknown_retry = Some(UnknownRetry {
                    first,
                    second: None,
                    outcome: reason,
                });
                (sent, again.generation, false)
            }
        }
    }

    /// The rules after one send (module docs).
    pub(super) async fn after(&self, cx: &Cx, mut first: SessionSent, again: Again) -> SessionSent {
        if let Some(notice) = self.challenge_action(&mut first, &again).await {
            if notice.switched() && again.challenge_retry && direct_challenge(&first) {
                return Box::pin(self.challenge_retry(cx, first, &again, notice)).await;
            }
            // A challenge that is unsafe to retry is terminal for every
            // automatic follow-up rule, not just the backend retry. In
            // particular, a later-hop challenge cannot fall through into an
            // unknown-outcome or session-policy replay of the original chain.
            return first;
        }
        if !automatic_followup(&first.replayed).allowed() {
            return first;
        }
        let (mut sent, sent_generation, retried) =
            Box::pin(self.unknown_retry(cx, first, &again)).await;
        if !automatic_followup(&sent.replayed).allowed() {
            return sent;
        }
        let Some(name) = again.name.clone() else {
            return sent;
        };
        let Some(logged_out) = sent.logged_out.clone() else {
            if answered(&sent) {
                self.logins.good(&self.sessions, &name, sent_generation);
            }
            return sent;
        };
        let job = again.request.options.job.as_ref().map(|j| &j.0);
        let seen = Seen {
            name: &name,
            sent: sent_generation,
            job,
            work: work_of(&again.request.send, &name),
            evidence: logged_out.flow.into_iter().collect(),
        };
        let handled = Box::pin(self.on_logged_out(cx, seen)).await;
        let login = self.login_name(&name);
        let mut used = relogin_used(&logged_out, &handled, login);
        let why_not = if !handled.allows_retry() {
            Some(handled.not_retried())
        } else if !is_safe(&again.request.send.message) {
            Some("state-changing")
        } else if retried {
            Some("retried-once")
        } else {
            None
        };
        if let Some(why) = why_not {
            used.not_retried = Some(why.to_owned());
            sent.relogin = Some(used);
            return sent;
        }
        // The one retry, with the new jar.
        let mut request = again.request.clone();
        request.options.retry_unknown_once = false;
        request.send.tags.push(RELOGIN_RETRY_TAG.to_owned());
        let generation = self.generation_now(Some(&name));
        let mut second = match Box::pin(self.retry(cx, request)).await {
            Ok(second) => second,
            Err(reason) => {
                used.not_retried = Some(reason);
                sent.relogin = Some(used);
                return sent;
            }
        };
        used.retried = true;
        used.retry_flow = first_flow(&second).map(|f| f.0);
        if !automatic_followup(&second.replayed).allowed() {
            second.relogin = Some(used);
            second.unknown_retry = sent.unknown_retry.take();
            return second;
        }
        if let Some(again_out) = &second.logged_out {
            // Logged out again: paused with both flows (`login.rs`); never
            // sent a third time.
            let seen = Seen {
                name: &name,
                sent: generation,
                job,
                work: work_of(&again.request.send, &name),
                evidence: logged_out.flow.into_iter().chain(again_out.flow).collect(),
            };
            let then = Box::pin(self.on_logged_out(cx, seen)).await;
            if then.paused {
                used.paused = true;
                PAUSED_ACTION.clone_into(&mut used.action);
                used.reason = then.reason.or(used.reason);
            }
        } else if answered(&second) {
            self.logins.good(&self.sessions, &name, generation);
        }
        second.relogin = Some(used);
        second.unknown_retry = sent.unknown_retry.take();
        second
    }

    /// The rules after a `--times N` batch: no request is sent again.
    pub(super) async fn after_batch(
        &self,
        cx: &Cx,
        batch: &SessionBatch,
        again: Again,
    ) -> Option<ReloginUsed> {
        if !batch_followup(&batch.batch).allowed() {
            return None;
        }
        let name = again.name.clone()?;
        let Some(logged_out) = batch.logged_out.clone() else {
            let well = batch
                .batch
                .sent
                .last()
                .and_then(|r| r.hops.last())
                .is_some_and(|h| h.outcome.is_complete() && h.blocked.is_none());
            if well {
                self.logins.good(&self.sessions, &name, again.generation);
            }
            return None;
        };
        let seen = Seen {
            name: &name,
            sent: again.generation,
            job: again.request.options.job.as_ref().map(|j| &j.0),
            work: work_of(&again.request.send, &name),
            evidence: logged_out.flow.into_iter().collect(),
        };
        let handled = Box::pin(self.on_logged_out(cx, seen)).await;
        let mut used = relogin_used(&logged_out, &handled, self.login_name(&name));
        used.not_retried = Some(if handled.allows_retry() {
            "times".to_owned()
        } else {
            handled.not_retried().to_owned()
        });
        Some(used)
    }

    fn login_name(&self, name: &SessionName) -> Option<String> {
        self.sessions
            .with(name, |s| s.login.as_ref().map(|m| m.as_str().to_owned()))
            .flatten()
    }
}

const fn allows_again(in_login: bool, request: &SessionRequest) -> bool {
    !in_login && !request.options.probe && !request.options.single_request
}

const PAUSED_ACTION: &str = super::login::PAUSED;

/// The advice a command adds for `used` (sent as `session`).
///
/// Why it was not sent again and how to send it, a pause and how to resume,
/// a login that did not run. The `Next:` of a request not sent again
/// replays its logged-out flow as the session, which now has the new
/// cookies.
#[must_use]
pub fn advice(used: &ReloginUsed, session: &str) -> Vec<teapot_api::registry::Advice> {
    use teapot_api::registry::{Advice, AdviceLevel};
    let mut out = Vec::new();
    let capture = format!("teapot sessions capture {session} --wait --replace");
    if used.paused {
        out.push(
            Advice::new(
                AdviceLevel::Warn,
                "session-paused",
                format!(
                    "session {session} is paused ({}): its sends are refused until it is resumed (once the reason is dealt with) or a new login is captured",
                    used.reason.as_deref().unwrap_or(PAUSED_ACTION)
                ),
            )
            .with_command(format!("teapot sessions resume {session}")),
        );
        out.push(Advice::next(format!("teapot sessions show {session}")));
        return out;
    }
    match used.not_retried.as_deref() {
        None => {}
        Some("state-changing" | "times") => {
            let again = used
                .logged_out_flow
                .map(|f| format!("teapot flows replay {f} --session {session}"));
            let mut advice = Advice::new(
                AdviceLevel::Warn,
                "not-retried",
                format!(
                    "the answer was logged-out and session {session} is logged in again; the request was not sent again ({}): it may have acted, so sending it again is your decision",
                    used.not_retried.as_deref().unwrap_or_default()
                ),
            );
            if let Some(again) = &again {
                advice = advice.with_command(again.clone());
            }
            out.push(advice);
            if let Some(again) = again {
                out.push(Advice::next(again));
            }
        }
        Some(why) => {
            out.push(
                Advice::new(
                    AdviceLevel::Warn,
                    "logged-out",
                    format!(
                        "the answer was logged-out and session {session} was not logged in again ({why}{})",
                        used.reason
                            .as_deref()
                            .map_or_else(String::new, |r| format!(": {r}"))
                    ),
                )
                .with_command(capture),
            );
        }
    }
    out
}

/// A retry admitted in `job` (its nested reference) and settled there: the
/// unit and the request budget as for any request of the job.
async fn retry_in_job<R: Resolve + 'static, D: Dial>(
    sender: &SessionSend<R, D>,
    cx: &Cx,
    request: SessionRequest,
    job: &JobRef,
) -> Result<SessionSent, String> {
    let destination = request.send.destination.clone();
    let target = RequestTarget::new(
        registry::scheme_word(destination.scheme),
        destination.host.clone(),
        destination.port,
    );
    let what = request.send.label.clone();
    let admission = match job.admit(cx, what.clone(), &target).await {
        Ok(admission) => admission,
        Err(AdmitError::Ended(ended)) => return Err(ended.reason),
        Err(AdmitError::Skipped(skipped)) => return Err(skipped.reason.to_owned()),
    };
    match Box::pin(sender.send_direct(cx, request)).await {
        Ok(sent) => {
            admission.sent();
            job.record_block(&target.host, sent.blocked());
            if ended_unknown(&sent) {
                job.error();
            }
            Ok(sent)
        }
        Err(error) => {
            let command = CommandError::from(&error);
            if command.class() == ErrorClass::Refused {
                admission.refused(command.reason(), &what);
            } else {
                drop(admission);
                job.error();
            }
            if let Some(blocked) = error.blocked() {
                job.record_block(&target.host, Some(&blocked));
            }
            Err(command.reason().to_owned())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use teapot_core::flow::{Headers, HttpVersion, Request, RequestLine, Timing, WireBytes};

    fn hop_with(outcome: Outcome, sent_bytes_known: bool) -> crate::replay::Hop {
        crate::replay::Hop {
            flow: None,
            destination: teapot_core::flow::Destination {
                scheme: teapot_core::flow::Scheme::Http,
                host: "app.example.test".to_owned(),
                port: 80,
            },
            outcome,
            state: teapot_core::flow::FlowState::Interrupted,
            status: None,
            length: None,
            sent_bytes: 0,
            sent_bytes_known,
            elapsed: std::time::Duration::ZERO,
            tags: Vec::new(),
            upstream_backend: None,
            challenge_notice: None,
            clearance: false,
            blocked: None,
            location: None,
            released_at: None,
            released_step: None,
            release_ambiguous: false,
            first_byte_at: None,
            answer: None,
        }
    }

    fn replayed_with(outcome: Outcome, sent_bytes_known: bool) -> crate::replay::Replayed {
        crate::replay::Replayed {
            hops: vec![hop_with(outcome, sent_bytes_known)],
            follow_refused: None,
        }
    }

    fn sent_with(outcome: Outcome, sent_bytes_known: bool) -> SessionSent {
        SessionSent {
            replayed: replayed_with(outcome, sent_bytes_known),
            session: None,
            withheld: None,
            job: None,
            learned: super::super::Learned::default(),
            csrf: super::super::CsrfReport::default(),
            logged_out: None,
            relogin: None,
            unknown_retry: None,
        }
    }

    fn wire_unknown_sent() -> SessionSent {
        sent_with(
            Outcome::Unknown {
                reason: "response body ended".to_owned(),
            },
            false,
        )
    }

    fn logged_out() -> LoggedOut {
        LoggedOut {
            logged_out: true,
            rule: "status:401".to_owned(),
            hop: 0,
            flow: None,
            status: Some(401),
        }
    }

    fn callback_count(decision: AutomaticFollowup) -> usize {
        usize::from(decision.allowed())
    }

    #[test]
    fn alternate_unknown_wire_evidence_cannot_enter_any_retry_rule() {
        let native_unknown = sent_with(
            Outcome::Unknown {
                reason: "connection ended".to_owned(),
            },
            true,
        );
        let alternate_unknown = sent_with(
            Outcome::Unknown {
                reason: "connection ended".to_owned(),
            },
            false,
        );
        assert!(ended_unknown(&native_unknown));
        assert!(retryable_unknown(&native_unknown));
        assert_eq!(
            automatic_followup(&native_unknown.replayed),
            AutomaticFollowup::Allowed
        );
        assert!(ended_unknown(&alternate_unknown));
        assert!(!retryable_unknown(&alternate_unknown));
        assert_eq!(
            automatic_followup(&alternate_unknown.replayed),
            AutomaticFollowup::WireUnknown
        );
    }

    #[test]
    fn complete_alternate_response_can_enter_the_logged_out_rule() {
        let mut sent = sent_with(Outcome::Complete, false);
        sent.logged_out = Some(logged_out());
        let decision = automatic_followup(&sent.replayed);
        assert_eq!(decision, AutomaticFollowup::Allowed);
        assert_eq!(callback_count(decision), 1, "logged-out callback runs");
    }

    #[test]
    fn first_wire_unknown_result_runs_no_retry_login_or_csrf_callback() {
        let sent = wire_unknown_sent();
        let decision = automatic_followup(&sent.replayed);
        assert_eq!(decision, AutomaticFollowup::WireUnknown);
        assert_eq!(callback_count(decision), 0, "no automatic callback");
    }

    #[test]
    fn unknown_retry_result_that_becomes_wire_unknown_runs_no_login_callback() {
        let mut second = wire_unknown_sent();
        second.unknown_retry = Some(UnknownRetry {
            first: Some(FlowId(1)),
            second: Some(FlowId(2)),
            outcome: "unknown".to_owned(),
        });
        second.logged_out = Some(logged_out());
        let decision = automatic_followup(&second.replayed);
        assert_eq!(decision, AutomaticFollowup::WireUnknown);
        assert_eq!(callback_count(decision), 0, "no login callback");
    }

    #[test]
    fn relogin_retry_result_that_becomes_wire_unknown_runs_no_secondary_login_callback() {
        let mut second = wire_unknown_sent();
        second.relogin = Some(ReloginUsed {
            logged_out_flow: Some(1),
            rule: "status:401".to_owned(),
            action: "logged-in".to_owned(),
            login: Some("login-alice".to_owned()),
            ran: true,
            generation: 2,
            login_flows: vec![2],
            login_job: None,
            retried: true,
            retry_flow: Some(3),
            not_retried: None,
            reason: None,
            paused: false,
        });
        second.logged_out = Some(logged_out());
        let decision = automatic_followup(&second.replayed);
        assert_eq!(decision, AutomaticFollowup::WireUnknown);
        assert_eq!(callback_count(decision), 0, "no secondary login callback");
    }

    #[test]
    fn a_batch_with_any_wire_unknown_send_cannot_enter_login_or_retry_work() {
        let batch = crate::replay::Batch {
            sent: vec![
                replayed_with(Outcome::Complete, false),
                replayed_with(
                    Outcome::Unknown {
                        reason: "response body ended".to_owned(),
                    },
                    false,
                ),
            ],
            ended_by: None,
        };
        let decision = batch_followup(&batch);
        assert_eq!(decision, AutomaticFollowup::WireUnknown);
        assert_eq!(callback_count(decision), 0, "no batch login callback");

        let all_complete = crate::replay::Batch {
            sent: vec![
                replayed_with(Outcome::Complete, true),
                replayed_with(Outcome::Complete, false),
            ],
            ended_by: None,
        };
        assert_eq!(batch_followup(&all_complete), AutomaticFollowup::Allowed);
    }

    fn message(method: &str) -> Message {
        let at = time::OffsetDateTime::from_unix_timestamp(1_893_456_000).expect("time");
        Message::Request {
            request: Box::new(Request {
                line: Some(RequestLine {
                    method: WireBytes::from(method),
                    target: WireBytes::from("/"),
                    version: HttpVersion::Http11,
                }),
                headers: Headers::default(),
                body: None,
                trailers: None,
                raw_head: WireBytes(Vec::new()),
                anomalies: Vec::new(),
                timing: Timing::starting(at),
            }),
            body: None,
        }
    }

    #[test]
    fn only_get_and_head_are_sent_again() {
        assert!(is_safe(&message("GET")));
        assert!(is_safe(&message("HEAD")));
        for method in ["POST", "PUT", "PATCH", "DELETE", "OPTIONS", "get"] {
            assert!(!is_safe(&message(method)), "{method}");
        }
        assert!(!is_safe(&Message::Raw(b"GET / HTTP/1.1\r\n\r\n".to_vec())));
    }

    fn asking(method: &str) -> SessionRequest {
        let send = Send::replay(
            message(method),
            teapot_core::flow::Destination {
                scheme: teapot_core::flow::Scheme::Http,
                host: "app.example.test".to_owned(),
                port: 80,
            },
            None,
        );
        SessionRequest::new(send, None)
            .with_options(super::super::SendOptions::default().retry_unknown_once())
    }

    #[test]
    fn the_unknown_retry_needs_a_job() {
        // A GET asking for it outside a job: nothing is sent twice.
        assert!(!unknown_retry_applies(&asking("GET")));
        assert!(!unknown_retry_applies(&SessionRequest::new(
            asking("GET").send,
            None
        )));
    }

    #[test]
    fn a_single_request_cannot_enter_any_retry_or_relogin_path() {
        let mut request = asking("GET");
        request.options = super::super::SendOptions::default().single_request();
        request.session = Some(SessionRef::Named(
            SessionName::new("alice").expect("session name"),
        ));
        assert!(!allows_again(false, &request));
        assert!(!unknown_retry_applies(&request));
    }

    #[test]
    #[cfg(debug_assertions)]
    #[should_panic(expected = "never sent twice")]
    fn the_unknown_retry_on_a_state_changing_request_is_a_bug() {
        let _ = unknown_retry_applies(&asking("POST"));
    }

    #[test]
    #[cfg(not(debug_assertions))]
    fn the_unknown_retry_on_a_state_changing_request_is_ignored() {
        assert!(!unknown_retry_applies(&asking("POST")));
    }
}
