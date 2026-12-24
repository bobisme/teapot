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
//!   is admitted there first (`JobRef::nested_for_host`: one unit, the
//!   budgets, the caller's slot borrowed) and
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
use teapot_api::registry::{ArgClass, CommandLine};
use teapot_api::registry::{CommandError, ErrorClass};
use teapot_core::flow::FlowId;
use teapot_core::session::{SessionName, SessionRef};

use super::logged_out::LoggedOut;
use super::login::{Handled, Seen};
use super::{SessionBatch, SessionRequest, SessionSend, SessionSent, registry};
use crate::challenge::HostVerdict;
use crate::jobs::{AdmitError, HostKey, JobRef, RequestTarget};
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
    /// bn-20g8: the first send's stamp, carried whole by every retry.
    stamp: Option<super::registry::Stamp>,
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

/// A direct challenge whose transaction completed with a confirmed response.
/// Known sent-byte counts make native unknown outcomes eligible only for the
/// separate safe-method unknown retry; they never prove that a challenge
/// resend is safe, especially for state-changing requests.
fn confirmed_direct_challenge(sent: &SessionSent) -> bool {
    direct_challenge(sent)
        && sent
            .replayed
            .hops
            .first()
            .is_some_and(|hop| hop.outcome.is_complete())
}

/// bn-38p6y: why a challenged job send ended with no solve, on a path the
/// solve never reaches. Each is reported in the job's
/// `challenged_not_cleared` as the solve path reports its own outcomes, so
/// a host challenged on any send path is listed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NoSolve {
    /// The sender has a deadline (a check's timing probe): no follow-up.
    Deadline,
    /// The transport may have acted on the request (its sent bytes are
    /// unknown): nothing may be resent.
    WireUnknown,
    /// The challenge came on a redirect hop: resending the request could
    /// repeat the completed hops before it.
    LaterHop,
    /// The challenged answer did not complete.
    Incomplete,
    /// The job stopped the host for blocked answers in a row before a solve.
    HostStopped,
    /// The answer to one of the sender's own retries was challenged.
    Retry,
}

impl NoSolve {
    const fn reason(self) -> &'static str {
        match self {
            Self::Deadline => {
                "the challenge answered a timing probe, which runs no follow-up, so no solve ran"
            }
            Self::WireUnknown => {
                "the challenged request may already have acted (its transport did not say what was sent), so no solve ran and it was not sent again"
            }
            Self::LaterHop => {
                "the challenge answered a redirect hop, and sending the request again could repeat the hops before it, so no solve ran"
            }
            Self::Incomplete => "the challenged answer did not complete, so no solve ran",
            Self::HostStopped => {
                "the job stopped the host after blocked answers in a row before a solve ran"
            }
            Self::Retry => {
                "the answer to an automatic retry was a challenge, and a retry is not solved, so no solve ran"
            }
        }
    }
}

/// The host of the first hop of `sent` that answered with a challenge.
fn challenged_host(sent: &SessionSent) -> Option<&str> {
    sent.replayed
        .hops
        .iter()
        .find(|hop| {
            matches!(
                hop.blocked.as_ref(),
                Some(crate::challenge::Blocked::Challenge { .. })
            )
        })
        .map(|hop| hop.destination.host.as_str())
}

/// bn-38p6y: a challenged `sent` in a job that leaves [`SessionSend::after`]
/// without reaching the solve is reported as not cleared, with `why`.
/// Nothing is recorded outside a job or for an answer with no challenge.
fn report_unsolved(sent: &SessionSent, again: &Again, why: NoSolve) {
    let Some(job) = again.request.options.job.as_ref() else {
        return;
    };
    if let Some(host) = challenged_host(sent) {
        job.0.record_challenge_not_cleared(host, why.reason());
    }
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

fn solve_url(send: &Send) -> String {
    let scheme = match send.destination.scheme {
        teapot_core::flow::Scheme::Http => "http",
        _ => "https",
    };
    let host = if send.destination.host.contains(':') {
        format!("[{}]", send.destination.host)
    } else {
        send.destination.host.clone()
    };
    let default_port = matches!(send.destination.scheme, teapot_core::flow::Scheme::Http)
        && send.destination.port == 80
        || matches!(send.destination.scheme, teapot_core::flow::Scheme::Https)
            && send.destination.port == 443;
    let origin = if default_port {
        format!("{scheme}://{host}")
    } else {
        format!("{scheme}://{host}:{}", send.destination.port)
    };
    let Message::Request { request, .. } = &send.message else {
        return format!("{origin}/");
    };
    if request.method() != Some(b"GET") {
        return format!("{origin}/");
    }
    let Some(target) = request
        .line
        .as_ref()
        .and_then(|line| std::str::from_utf8(line.target.as_bytes()).ok())
    else {
        return format!("{origin}/");
    };
    if target.starts_with('/') {
        return format!("{origin}{target}");
    }
    if target == origin
        || target.strip_prefix(&origin).is_some_and(|rest| {
            rest.starts_with('/') || rest.starts_with('?') || rest.starts_with('#')
        })
    {
        return target.to_owned();
    }
    let explicit = format!("{scheme}://{host}:{}", send.destination.port);
    if let Some(rest) = target.strip_prefix(&explicit)
        && (rest.is_empty()
            || rest.starts_with('/')
            || rest.starts_with('?')
            || rest.starts_with('#'))
    {
        return format!("{origin}{rest}");
    }
    format!("{origin}/")
}

/// The solve a confirmed direct challenge of `sent` in `job` asks for, or
/// `None` when `sent` is not one.
fn solve_request(
    job: &JobRef,
    sent: &SessionSent,
    again: &Again,
) -> Option<crate::clearance::jobs::SolveRequest> {
    if !confirmed_direct_challenge(sent) {
        return None;
    }
    let hop = sent.replayed.hops.first()?;
    let Some(crate::challenge::Blocked::Challenge { vendor, .. }) = hop.blocked.as_ref() else {
        return None;
    };
    Some(crate::clearance::jobs::SolveRequest {
        job: job.clone(),
        url: solve_url(&again.request.send),
        destination: hop.destination.clone(),
        parent: hop.flow,
        vendor: vendor.clone(),
        headed: job.challenge_solve_headed(),
    })
}

/// The wait for the session's turn, as work on the stop path.
/// The limiter's key of the host `send` goes to: in a job the caller holds
/// its slot there for the whole send.
pub(super) fn host_of(send: &Send) -> HostKey {
    HostKey::new(
        registry::scheme_word(send.destination.scheme),
        &send.destination.host,
        send.destination.port,
    )
}

pub(super) fn work_of(send: &Send, name: &SessionName) -> Work {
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
        let challenge = (self.challenge_switch.is_some() || self.clearance_solver.get().is_some())
            && challenge_action_applies(request);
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
        let stamp = name
            .as_ref()
            .and_then(|n| self.sessions.stamp(n, generation));
        let mut request = request.clone();
        request.send.session = None;
        Some(Again {
            request,
            name,
            generation,
            stamp,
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
                hop.browser.clone(),
            )
            .await?;
        hop.challenge_notice = Some(notice.clone());
        if let Some(job) = &again.request.options.job {
            job.0.record_challenge_notice(notice.clone());
        }
        Some(notice)
    }

    /// bn-cke4: attach a confirmed direct challenge in a job, as a waiter,
    /// to the solve its own job runs for the same destination, URL, vendor
    /// and headed mode ([`crate::clearance::jobs::CoalescingSolver::attach`]):
    /// the one solve that settles it. The answer is marked accounted, so no
    /// caller counts it toward `host-limit`; it still counts as a blocked
    /// answer in the job's counters. [`crate::clearance::jobs::Attached::wait`]
    /// then holds this send, and its slot of the owner's host lane, until
    /// the solve ends: that hold bounds the answers a solve leaves uncounted
    /// (one per other slot). Any other challenged answer is counted.
    fn attach_to_running_solve(
        &self,
        sent: &mut SessionSent,
        again: &Again,
    ) -> Option<crate::clearance::jobs::Attached> {
        if sent.job_block_accounted || !confirmed_direct_challenge(sent) {
            return None;
        }
        let job = &again.request.options.job.as_ref()?.0;
        if !job.challenge_solve_enabled() {
            return None;
        }
        let solver = self.clearance_solver.get()?;
        let attached = solver.attach(&solve_request(job, sent, again)?)?;
        job.blocked();
        sent.job_block_accounted = true;
        Some(attached)
    }

    /// Charge one direct challenge before any automatic challenge action can
    /// emit follow-up traffic. Returns true when the host must receive no
    /// further request in this job.
    fn account_direct_challenge(sent: &mut SessionSent, again: &Again) -> bool {
        if sent.job_block_accounted || !direct_challenge(sent) {
            return false;
        }
        let Some(job) = again.request.options.job.as_ref().map(|job| &job.0) else {
            return false;
        };
        let Some(hop) = sent.replayed.hops.first() else {
            return false;
        };
        let Some(blocked) = hop.blocked.as_ref() else {
            return false;
        };
        let verdict = job.record_block(&hop.destination.host, Some(blocked));
        sent.job_block_accounted = true;
        matches!(
            verdict,
            HostVerdict::Stopped(_) | HostVerdict::AlreadyStopped
        )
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
        if !notice.switched() || !again.challenge_retry || !confirmed_direct_challenge(&first) {
            return first;
        }
        let parent = first_flow(&first);
        let mut request = again.request.clone();
        request.options.retry_unknown_once = false;
        // bn-20g8: a retry teaches nothing the first send could not.
        request.options.learn_stamp = again.stamp;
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

    fn stop_later_clearance_challenge(
        &self,
        job: &JobRef,
        host: &str,
        blocked: &crate::challenge::Blocked,
        sent: &SessionSent,
    ) {
        job.stop_after_clearance_retry(host, blocked);
        let revoked = sent
            .applied_clearance
            .as_ref()
            .map(|(applied_host, record)| {
                self.clearances
                    .as_ref()
                    .map(|clearances| clearances.revoke_record(applied_host, *record))
            });
        let detail = match revoked {
            Some(Some(Ok(true))) => {
                "the later challenge was terminal; its exact clearance was dropped and the host stopped".to_owned()
            }
            Some(Some(Ok(false))) => {
                "the later challenge was terminal; its exact clearance was already replaced or dropped, so the newer record was preserved and the host stopped".to_owned()
            }
            Some(Some(Err(error))) => format!(
                "the later challenge was terminal; exact-clearance revocation failed ({error}); host stopped"
            ),
            Some(None) | None => {
                "the later challenge was terminal; no exact applied clearance was available to revoke; host stopped".to_owned()
            }
        };
        job.record_challenge_not_cleared(host, &detail);
        job.record_challenge_solve_error(host, &detail);
    }

    /// bn-dmw5: the solver for a challenged job send, or `None` when no
    /// solve runs. A challenged host no solve runs for is still reported as
    /// not cleared, so a scan says the same on every machine.
    fn solve_driver(
        &self,
        job: &JobRef,
        host: &str,
    ) -> Option<&std::sync::Arc<crate::clearance::jobs::CoalescingSolver>> {
        let why = if !job.challenge_solve_enabled() {
            crate::clearance::jobs::SolveError::Disabled
        } else if let Some(driver) = self.clearance_solver.get() {
            return Some(driver);
        } else {
            crate::clearance::jobs::SolveError::Unavailable
        };
        job.record_challenge_not_cleared(host, &why.to_string());
        None
    }

    /// The one retry after a solve was challenged again: the host stops,
    /// the solve counts as failed, and the new clearance is revoked.
    fn retry_challenged_again(
        &self,
        job: &JobRef,
        host: &str,
        clearance: &crate::clearance::jobs::Solved,
        blocked_again: &crate::challenge::Blocked,
    ) {
        // Fail closed before durable mutation: even when the writer is
        // unavailable, no later work for this host may send.
        job.stop_after_clearance_retry(host, blocked_again);
        // bn-dmw5: the challenge was still there after the solve.
        job.record_clearance_solve_failure(
            host,
            "the one clearance retry after the solve was challenged again",
        );
        match self
            .clearances
            .as_ref()
            .map(|clearances| {
                clearances.revoke_record(&clearance.host, clearance.record_id)
            })
        {
            Some(Ok(true)) => job.record_challenge_solve_error(
                host,
                "the one clearance retry remained challenged; clearance dropped and host stopped",
            ),
            Some(Ok(false)) => job.record_challenge_solve_error(
                host,
                "the one clearance retry remained challenged; its clearance was already replaced or dropped, so the newer record was preserved and the host stopped",
            ),
            Some(Err(error)) => {
                tracing::warn!(%host, %error, "could not revoke clearance after challenged retry");
                job.record_challenge_solve_error(
                    host,
                    &format!(
                        "the one clearance retry remained challenged; clearance revocation failed ({error}); host stopped"
                    ),
                );
            }
            None => job.record_challenge_solve_error(
                host,
                "the one clearance retry remained challenged; clearance revocation failed (no clearance manager); host stopped",
            ),
        }
    }

    /// Pause one challenged job send for one contained browser solve, then
    /// retry the original request exactly once. A second challenge revokes
    /// the newly recorded clearance and stops this host for the job. An
    /// `attached` send (bn-cke4) waits for the running solve instead of
    /// asking the solver; its result is handled the same way.
    async fn clearance_solve(
        &self,
        cx: &Cx,
        first: SessionSent,
        again: &Again,
        attached: Option<crate::clearance::jobs::Attached>,
    ) -> SessionSent {
        let Some(job) = again.request.options.job.as_ref().map(|job| &job.0) else {
            return first;
        };
        let Some(request) = solve_request(job, &first, again) else {
            return first;
        };
        let Some(hop) = first.replayed.hops.first() else {
            return first;
        };
        let blocked = hop
            .blocked
            .clone()
            .expect("a solve request is for a challenge");
        let host = hop.destination.host.clone();
        let result = if let Some(attached) = attached {
            attached.wait().await
        } else {
            let Some(driver) = self.solve_driver(job, &host) else {
                return first;
            };
            crate::clearance::jobs::Solver::solve(driver.as_ref(), cx, request).await
        };
        let clearance = match result {
            Ok(clearance) => clearance,
            // bn-3a87: no browser ran for these two either.
            Err(
                error @ (crate::clearance::jobs::SolveError::Unavailable
                | crate::clearance::jobs::SolveError::PlainHttp),
            ) => {
                job.record_challenge_not_cleared(&host, &error.to_string());
                return first;
            }
            Err(
                crate::clearance::jobs::SolveError::IncompatibleActive
                | crate::clearance::jobs::SolveError::SharedRetryClaimed,
            ) => return first,
            Err(crate::clearance::jobs::SolveError::AlreadyAttempted) => {
                self.stop_later_clearance_challenge(job, &host, &blocked, &first);
                return first;
            }
            // bn-dmw5: skipped at once; the reason was kept when the earlier
            // solve failed, and that failure already stopped the host.
            Err(crate::clearance::jobs::SolveError::FailedEarlier(reason)) => {
                tracing::debug!(%host, %reason, "clearance solve skipped: an earlier one failed");
                job.stop_after_clearance_retry(&host, &blocked);
                return first;
            }
            Err(error) => {
                job.record_challenge_solve_error(&host, &error.to_string());
                job.stop_after_clearance_retry(&host, &blocked);
                return first;
            }
        };

        let mut request = again.request.clone();
        request.options.retry_unknown_once = false;
        request.options.clearance_record = Some(clearance.record_id);
        request.options.learn_stamp = again.stamp;
        request.send.parent = hop.flow;
        request
            .send
            .tags
            .push(crate::clearance::jobs::CLEARANCE_RETRY_TAG.to_owned());
        let second = match Box::pin(self.retry_as(cx, request, Retry::Cleared)).await {
            Ok(second) => second,
            Err(reason) => {
                let reason = format!("clearance retry was not sent: {reason}");
                job.record_clearance_solve_failure(&host, &reason);
                job.record_challenge_solve_error(&host, &reason);
                job.stop_after_clearance_retry(&host, &blocked);
                return first;
            }
        };
        if let Some(blocked_again) = second.blocked() {
            self.retry_challenged_again(job, &host, &clearance, blocked_again);
        }
        second
    }

    /// The login generation of `name` now.
    pub(super) fn generation_now(&self, name: Option<&SessionName>) -> u64 {
        name.map_or(0, |n| self.logins.generation(&self.sessions, n))
    }

    /// A retry: in the caller's job (admitted first, settled after), or as
    /// a plain send. `Err` is the reason word it was not sent.
    async fn retry(&self, cx: &Cx, request: SessionRequest) -> Result<SessionSent, String> {
        Box::pin(self.retry_as(cx, request, Retry::Plain)).await
    }

    /// [`Self::retry`], admitted as `kind` says.
    async fn retry_as(
        &self,
        cx: &Cx,
        request: SessionRequest,
        kind: Retry,
    ) -> Result<SessionSent, String> {
        // A retry is the caller's own request again: it borrows the slot the
        // caller holds on that host, and only that host (bn-29t8).
        let host = host_of(&request.send);
        let Some(job) = request
            .options
            .job
            .as_ref()
            .map(|j| j.0.nested_for_host(&host))
        else {
            return Box::pin(self.send_direct(cx, request))
                .await
                .map_err(|e| CommandError::from(&e).reason().to_owned());
        };
        Box::pin(retry_in_job(self, cx, request, &job, kind)).await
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
        request.options.learn_stamp = again.stamp;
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
    #[allow(
        clippy::too_many_lines,
        reason = "the ordered follow-up safety gates must remain visible in one state machine"
    )]
    pub(super) async fn after(&self, cx: &Cx, mut first: SessionSent, again: Again) -> SessionSent {
        // bn-tte3: a send with a deadline (a timing probe) runs no follow-up:
        // no login (whose turn could wait past the deadline), no retry, no
        // challenge action. A logged-out answer was recorded on the session
        // when it was judged, and the next ordinary send logs in; a good
        // answer is noted as always (no wait).
        if self.has_deadline() {
            if let Some(name) = again.name.as_ref()
                && first.logged_out.is_none()
                && answered(&first)
            {
                self.logins.good(&self.sessions, name, again.generation);
            }
            report_unsolved(&first, &again, NoSolve::Deadline);
            return first;
        }
        // A transport whose physical dispatch is unknown is terminal before
        // every challenge action as well as login/unknown retries. A
        // challenge response head does not make a possibly acted request
        // safe to resend, including for state-changing methods.
        if !automatic_followup(&first.replayed).allowed() {
            report_unsolved(&first, &again, NoSolve::WireUnknown);
            return first;
        }
        // bn-cke4: an answer challenged while its job's solve for the same
        // request runs is that solve's to settle. It is not counted toward
        // `host-limit`, takes no other challenge action, and waits for the
        // solve as a waiter.
        if let Some(attached) = self.attach_to_running_solve(&mut first, &again) {
            return Box::pin(self.clearance_solve(cx, first, &again, Some(attached))).await;
        }
        if Self::account_direct_challenge(&mut first, &again) {
            report_unsolved(&first, &again, NoSolve::HostStopped);
            return first;
        }
        if let Some(notice) = self.challenge_action(&mut first, &again).await
            && notice.switched()
            && again.challenge_retry
            && confirmed_direct_challenge(&first)
        {
            first = Box::pin(self.challenge_retry(cx, first, &again, notice)).await;
            // The backend retry replaced the original result. Re-evaluate
            // terminal transport safety before a still-challenged alternate
            // result can enter the browser solve/resend path.
            if !automatic_followup(&first.replayed).allowed() {
                report_unsolved(&first, &again, NoSolve::WireUnknown);
                return first;
            }
            if !direct_challenge(&first) {
                // Cleared by the switch, or challenged on a redirect hop.
                report_unsolved(&first, &again, NoSolve::LaterHop);
                return first;
            }
            if Self::account_direct_challenge(&mut first, &again) {
                report_unsolved(&first, &again, NoSolve::HostStopped);
                return first;
            }
        }
        if confirmed_direct_challenge(&first) {
            return Box::pin(self.clearance_solve(cx, first, &again, None)).await;
        }
        // A later-hop challenge is terminal for every automatic follow-up
        // rule: replaying the original chain could repeat completed work.
        if first.blocked().is_some() {
            let why = if direct_challenge(&first) {
                NoSolve::Incomplete
            } else {
                NoSolve::LaterHop
            };
            report_unsolved(&first, &again, why);
            return first;
        }
        let (mut sent, sent_generation, retried) =
            Box::pin(self.unknown_retry(cx, first, &again)).await;
        if retried {
            report_unsolved(&sent, &again, NoSolve::Retry);
        }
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
            host: host_of(&again.request.send),
            run: again.request.send.run.as_ref(),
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
        report_unsolved(&second, &again, NoSolve::Retry);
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
                host: host_of(&again.request.send),
                run: again.request.send.run.as_ref(),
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
            host: host_of(&again.request.send),
            run: again.request.send.run.as_ref(),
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
    !in_login && !request.options.probe && request.helpers_allowed()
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
    let capture = CommandLine::with_classed(
        "teapot sessions capture {} --wait --replace",
        &[(ArgClass::Filter, &session)],
    );
    if used.paused {
        out.push(
            Advice::new(
                AdviceLevel::Warn,
                "session-paused",
                format!(
                    "session {session} is paused ({}); its sends are refused until it is resumed (once the reason is dealt with) or a new login is captured",
                    used.reason.as_deref().unwrap_or(PAUSED_ACTION)
                ),
            )
            .with_command(CommandLine::with_classed("teapot sessions resume {}", &[(ArgClass::Filter, &session)])),
        );
        out.push(Advice::next(CommandLine::with_classed(
            "teapot sessions show {}",
            &[(ArgClass::Filter, &session)],
        )));
        return out;
    }
    match used.not_retried.as_deref() {
        None => {}
        Some("state-changing" | "times") => {
            let again = used.logged_out_flow.map(|f| {
                CommandLine::with_classed(
                    "teapot flows replay {} --session {}",
                    &[(ArgClass::Filter, &f), (ArgClass::Filter, &session)],
                )
            });
            let mut advice = Advice::new(
                AdviceLevel::Warn,
                "not-retried",
                format!(
                    "the answer was logged-out and session {session} is logged in again; the request was not sent again ({}); it may have acted, so sending it again is your decision",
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

/// How a retry is admitted in its job.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Retry {
    /// As any request of the job ([`JobRef::admit`]).
    Plain,
    /// bn-cke4: the one retry of a solve that recorded a clearance
    /// ([`JobRef::admit_cleared_retry`]): a host stopped by its blocked
    /// answer count does not skip it; every other admit rule applies.
    Cleared,
}

/// A retry admitted in `job` (its nested reference) and settled there: the
/// unit and the request budget as for any request of the job.
async fn retry_in_job<R: Resolve + 'static, D: Dial>(
    sender: &SessionSend<R, D>,
    cx: &Cx,
    request: SessionRequest,
    job: &JobRef,
    kind: Retry,
) -> Result<SessionSent, String> {
    let destination = request.send.destination.clone();
    let target = RequestTarget::new(
        registry::scheme_word(destination.scheme),
        destination.host.clone(),
        destination.port,
    );
    let what = request.send.label.clone();
    let admitted = match kind {
        Retry::Plain => job.admit(cx, what.clone(), &target).await,
        Retry::Cleared => job.admit_cleared_retry(cx, what.clone(), &target).await,
    };
    let admission = match admitted {
        Ok(admission) => admission,
        Err(AdmitError::Ended(ended)) => return Err(ended.reason),
        Err(AdmitError::Skipped(skipped)) => return Err(skipped.reason.to_owned()),
    };
    match Box::pin(sender.send_direct(cx, request)).await {
        Ok(sent) => {
            admission.sent();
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
                // bn-3rvui: a connect that failed counts toward the
                // target's stop.
                admission.failed(command.reason());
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
            browser: crate::challenge::BrowserFit::Usable,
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
            job_block_accounted: false,
            applied_clearance: None,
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
    fn wire_unknown_direct_challenge_cannot_enter_switch_or_solve() {
        let mut sent = wire_unknown_sent();
        sent.replayed.hops[0].blocked = Some(crate::challenge::Blocked::Challenge {
            vendor: "cloudflare".to_owned(),
            signature: "test".to_owned(),
        });
        assert!(direct_challenge(&sent));
        assert_eq!(
            automatic_followup(&sent.replayed),
            AutomaticFollowup::WireUnknown
        );
    }

    #[test]
    fn backend_retry_wire_unknown_challenge_cannot_enter_clearance_solve() {
        let mut replacement = wire_unknown_sent();
        replacement.replayed.hops[0].blocked = Some(crate::challenge::Blocked::Challenge {
            vendor: "cloudflare".to_owned(),
            signature: "alternate transport challenge".to_owned(),
        });
        assert!(direct_challenge(&replacement));
        assert_eq!(
            automatic_followup(&replacement.replayed),
            AutomaticFollowup::WireUnknown
        );
        assert_eq!(callback_count(automatic_followup(&replacement.replayed)), 0);
    }

    #[test]
    fn non_idempotent_known_wire_unknown_challenge_cannot_solve_or_retry() {
        let request = asking("POST");
        assert!(!is_safe(&request.send.message));
        let mut sent = sent_with(
            Outcome::Unknown {
                reason: "malformed challenged response head".to_owned(),
            },
            true,
        );
        sent.replayed.hops[0].blocked = Some(crate::challenge::Blocked::Challenge {
            vendor: "cloudflare".to_owned(),
            signature: "interrupted head".to_owned(),
        });

        assert!(direct_challenge(&sent), "the classifier still reports it");
        assert_eq!(
            automatic_followup(&sent.replayed),
            AutomaticFollowup::Allowed,
            "known native bytes remain eligible for the separate safe-method unknown rule"
        );
        assert!(
            !confirmed_direct_challenge(&sent),
            "Unknown is never evidence for backend or clearance resend"
        );
    }

    #[test]
    fn complete_direct_challenge_is_confirmed_for_the_bounded_solve_retry() {
        let mut sent = sent_with(Outcome::Complete, true);
        sent.replayed.hops[0].blocked = Some(crate::challenge::Blocked::Challenge {
            vendor: "cloudflare".to_owned(),
            signature: "complete head".to_owned(),
        });

        assert!(confirmed_direct_challenge(&sent));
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

    #[test]
    fn solve_url_normalizes_an_explicit_default_port() {
        let mut send = asking("GET").send;
        let Message::Request { request, .. } = &mut send.message else {
            panic!("request")
        };
        request.line.as_mut().expect("line").target =
            WireBytes::from("http://app.example.test:80/challenged?q=1");
        assert_eq!(solve_url(&send), "http://app.example.test/challenged?q=1");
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
    fn a_read_back_enters_no_retry_relogin_or_challenge_path() {
        let mut request = asking("GET");
        request.session = Some(SessionRef::Named(
            SessionName::new("alice").expect("session name"),
        ));
        assert!(allows_again(false, &request), "an ordinary send may");
        request.send.wire_check = crate::replay::WireCheck::PlainGet;
        assert!(!request.helpers_allowed());
        assert!(!allows_again(false, &request));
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
