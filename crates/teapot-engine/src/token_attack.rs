//! `token attack` (plan 9.14): a job of kind `token-attack`.
//!
//! [`run`] sends the controls and then each case of a [`Plan`]. Every send
//! is one [`job_send::send`], the path `params discover` shares: one
//! admission of the job (`JobRef::admit`: scope, the pass, the window, the
//! per-host limiter, the job's budget, stop) and one send through the
//! session sender (`ctx.sessions`, which draws the unit in the job and
//! writes the audit and the flow), with origin `token-attack`, the tag
//! `token-attack`, the job's id and the reference flow as parent. It goes
//! to the reference flow's own destination and follows nothing an answer
//! names (`follow = 0`), as recorded: no session. Nothing here sends any
//! other way.
//!
//! Each send is exactly one request (`single_request`): no CSRF source
//! fetch, no login, no retry, no backend switch, no clearance solve, so the
//! answer judged is the one the request got.
//!
//! 1. **Controls**, [`CONTROLS`] times each: the valid control (the token
//!    as recorded), the invalid control (its signature changed) and the
//!    non-token control (base64url text of the token's length, no dots: not
//!    a JWT at all). [`verdict`] reads them:
//!    - valid all accepted, invalid and non-token all refused:
//!      [`Verdict::Agree`], the cases are sent;
//!    - valid and invalid all accepted, non-token all refused:
//!      [`Verdict::SignatureNotVerified`], one finding; no case is sent
//!      (each would prove nothing more);
//!    - anything else: [`Verdict::Disagree`] with the reason. The oracle
//!      cannot tell an accepted token from a refused one, so every case is
//!      inconclusive and none is sent.
//!
//!    A challenge ends the run (`challenged`).
//!
//!    Before each valid and invalid control, every key URL the token's own
//!    header names ([`Plan::key_urls`]) is checked against the scope of
//!    that moment; one not in scope ends the run
//!    (`inherited-key-url-off-scope`) before it is sent.
//! 2. **Cases**, in order. A case with any `jku` or `x5u` URL (its own or
//!    one kept from the token) not in scope when its turn comes is
//!    `blocked` (`off-scope`) and never sent; the run goes on. A challenge
//!    ends the run.
//! 3. **An end** ([`Stop`]): a refused send, a challenge, an answer that did
//!    not come whole, a stop or a pass stop of the job. Every case not sent
//!    is inconclusive with that reason; nothing more is sent.
//!
//! Owner: bn-1hvi (M6.5, notes/m6-5-layout.md).

use std::sync::Arc;

use asupersync::Cx;
use teapot_api::commands::token_attack::reasons::INHERITED_KEY_URL_OFF_SCOPE;
use teapot_api::commands::token_attack::{CONTROLS, TAG};
use teapot_api::registry::CommandError;
use teapot_core::challenge::Matcher;
use teapot_core::flow::{ConnectionFacts, Destination, FlowId, Origin};
use teapot_core::scope::Scope;
use teapot_core::token::attack::{CaseInfo, Oracle};

use crate::gate::scope::ScopeSnapshot;
use crate::job_send::{self, Answer, Ended, JobSend};
use crate::jobs::{JobEnded, JobRef};
use crate::replay::Message;
use crate::sessions::{SendOptions, SessionSend};
use crate::upstream::dial::Dial;
use crate::upstream::resolve::Resolve;

/// The reference: where every request goes.
#[derive(Debug, Clone)]
pub struct Target {
    /// The flow it comes from (each send's parent).
    pub flow: FlowId,
    /// Where it goes: the flow's own destination, and only there.
    pub destination: Destination,
    /// `GET /path`, for refusal rows and labels (never a token).
    pub listed: String,
}

/// One case, ready to send.
#[derive(Clone)]
pub struct PlannedCase {
    /// Which case.
    pub info: &'static CaseInfo,
    /// The request with the forged token in place.
    pub message: Message,
    /// Every key URL its header names (`jku`, `x5u`: added by the case or
    /// kept from the token); each is checked against the scope just
    /// before it is sent.
    pub key_urls: Vec<String>,
}

impl std::fmt::Debug for PlannedCase {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PlannedCase")
            .field("name", &self.info.name)
            .field("key_urls", &self.key_urls)
            .finish_non_exhaustive()
    }
}

/// Everything a run sends.
#[derive(Clone)]
pub struct Plan {
    /// The request with the token as recorded.
    pub valid: Message,
    /// The request with the token's signature changed.
    pub invalid: Message,
    /// The request with a non-token in the token's place.
    pub garbage: Message,
    /// Every key URL the valid and invalid controls' header names (the
    /// token's own `jku` and `x5u`); each is checked against the scope
    /// just before each of them is sent.
    pub key_urls: Vec<String>,
    /// The cases, in order.
    pub cases: Vec<PlannedCase>,
    /// What accepts a token.
    pub oracle: Oracle,
}

impl std::fmt::Debug for Plan {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Plan")
            .field("cases", &self.cases)
            .field("oracle", &self.oracle)
            .finish_non_exhaustive()
    }
}

/// What [`run`] needs besides the job.
#[derive(Debug)]
pub struct Env<'a, R, D: Dial> {
    /// The session sender (`ctx.sessions`).
    pub sender: &'a SessionSend<R, D>,
    /// The challenge signatures in force (`ctx.challenges.matcher()`).
    pub matcher: Arc<Matcher>,
    /// The live scope, for a case's key URL.
    pub scope: ScopeSnapshot,
}

/// What ended a run early. Never a judgement.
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
    /// The session sender paused (no session is used, so not expected).
    Paused,
    /// A key URL the token's own header names was not in scope when a
    /// control's turn came: no control or case is sent.
    KeyUrlOffScope,
    /// The job is over (a stop, a pass stop, its time or request budget).
    Ended(JobEnded),
}

impl From<Ended> for Stop {
    fn from(ended: Ended) -> Self {
        match ended {
            Ended::Refused(e) => Self::Refused(e),
            Ended::Blocked => Self::Blocked { flow: None },
            Ended::Unknown { flow } => Self::Unknown { flow },
            Ended::Paused => Self::Paused,
            Ended::Ended(e) => Self::Ended(e),
        }
    }
}

impl Stop {
    /// The reason the cases not sent get.
    #[must_use]
    pub const fn reason(&self) -> &'static str {
        match self {
            Self::Refused(_) => "send-refused",
            Self::Blocked { .. } => "challenged",
            Self::Unknown { .. } => "outcome-unknown",
            Self::Paused => "session-paused",
            Self::KeyUrlOffScope => INHERITED_KEY_URL_OFF_SCOPE,
            Self::Ended(ended) => ended.state.as_str(),
        }
    }
}

/// How a case ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Judged {
    /// The oracle held.
    Accepted,
    /// It did not.
    Rejected,
    /// Not sent, or its answer was a challenge: why.
    Blocked(&'static str),
    /// Not judged: why.
    Inconclusive(&'static str),
}

impl Judged {
    /// `accepted`, `rejected`, `blocked` or `inconclusive`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Accepted => "accepted",
            Self::Rejected => "rejected",
            Self::Blocked(_) => "blocked",
            Self::Inconclusive(_) => "inconclusive",
        }
    }

    /// Why it is blocked or inconclusive.
    #[must_use]
    pub const fn reason(self) -> Option<&'static str> {
        match self {
            Self::Blocked(r) | Self::Inconclusive(r) => Some(r),
            Self::Accepted | Self::Rejected => None,
        }
    }
}

/// One case's end.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CaseOutcome {
    /// How it ended.
    pub judged: Judged,
    /// The flow that sent it.
    pub flow: Option<FlowId>,
    /// Its answer's status.
    pub status: Option<u16>,
}

/// What the controls said (module doc, step 1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// Every valid control accepted, every invalid and non-token one
    /// refused: the cases are judged.
    Agree,
    /// Every valid and invalid control accepted, every non-token one
    /// refused: the endpoint does not verify signatures. No case is sent.
    SignatureNotVerified,
    /// Otherwise: the oracle cannot tell an accepted token from a refused
    /// one. Why: `valid-not-accepted`, `non-token-accepted` or
    /// `invalid-mixed`.
    Disagree(&'static str),
}

impl Verdict {
    /// `agree`, `signature-not-verified` or `inconclusive`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Agree => "agree",
            Self::SignatureNotVerified => "signature-not-verified",
            Self::Disagree(_) => "inconclusive",
        }
    }

    /// Why the controls are inconclusive.
    #[must_use]
    pub const fn reason(self) -> Option<&'static str> {
        match self {
            Self::Disagree(r) => Some(r),
            Self::Agree | Self::SignatureNotVerified => None,
        }
    }
}

/// The verdict of the controls that came back (module doc, step 1). A
/// non-token accepted, or a valid control refused, is never read as a
/// mistake of the endpoint: the oracle is what is in doubt.
#[must_use]
pub fn verdict(valid: &[ControlSent], invalid: &[ControlSent], garbage: &[ControlSent]) -> Verdict {
    let all = |c: &[ControlSent]| !c.is_empty() && c.iter().all(|c| c.accepted);
    let none = |c: &[ControlSent]| !c.is_empty() && c.iter().all(|c| !c.accepted);
    if !all(valid) {
        Verdict::Disagree("valid-not-accepted")
    } else if !none(garbage) {
        Verdict::Disagree("non-token-accepted")
    } else if none(invalid) {
        Verdict::Agree
    } else if all(invalid) {
        Verdict::SignatureNotVerified
    } else {
        Verdict::Disagree("invalid-mixed")
    }
}

/// One control's send.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ControlSent {
    /// Its flow.
    pub flow: Option<FlowId>,
    /// Whether the oracle accepted it.
    pub accepted: bool,
}

/// What [`run`] did.
#[derive(Debug, Clone, Default)]
pub struct RunOutcome {
    /// Requests written (each one unit).
    pub sent: u64,
    /// The valid controls sent.
    pub valid: Vec<ControlSent>,
    /// The invalid controls sent.
    pub invalid: Vec<ControlSent>,
    /// The non-token controls sent.
    pub garbage: Vec<ControlSent>,
    /// The controls' verdict, when they all came back.
    pub verdict: Option<Verdict>,
    /// Each case's end, in plan order.
    pub cases: Vec<CaseOutcome>,
    /// Why the run ended early.
    pub stop: Option<Stop>,
}

/// The session options of every send: one request and nothing around it.
#[must_use]
pub fn send_options() -> SendOptions {
    SendOptions::default().single_request()
}

/// Whether `url` is in `scope`, as a request to it would be judged; `Err`
/// says why it is not a URL a case may name.
///
/// # Errors
///
/// The URL's refusal (not http or https, user information, no host).
pub fn url_in_scope(scope: &Scope, url: &str) -> Result<bool, CommandError> {
    let parsed = crate::commands::requests::parse_url(url)?;
    // A fixed time: the scope check reads none, and no wall clock is read.
    let at = time::OffsetDateTime::new_utc(time::Date::MIN, time::Time::MIDNIGHT);
    let request = crate::commands::requests::base_request("GET", &parsed, at);
    Ok(scope
        .check(
            &request,
            &ConnectionFacts::default(),
            Some(&parsed.destination),
        )
        .is_ok())
}

/// Whether every URL of `urls` is in the scope of this moment.
pub(crate) fn all_in_scope(scope: &ScopeSnapshot, urls: &[String]) -> bool {
    let scope = scope.current();
    urls.iter()
        .all(|url| matches!(url_in_scope(&scope, url), Ok(true)))
}

/// One send through [`job_send::send`] (the path `params discover`
/// shares), as recorded: the token under test is the credential, so no
/// session replaces it. A challenge the matcher knows marks the answer
/// blocked. `Err` is a [`Stop`]; `Ok` is a whole answer.
async fn send_one<R: Resolve + 'static, D: Dial>(
    cx: &Cx,
    env: &Env<'_, R, D>,
    job: &JobRef,
    target: &Target,
    message: Message,
    label: String,
    written: &mut u64,
) -> Result<Answer, Stop> {
    send_as(
        cx,
        env,
        job,
        target,
        (message, label),
        (Origin::TokenAttack, TAG),
        written,
    )
    .await
    .map_err(Stop::from)
}

/// [`send_one`] with the origin and tag of the flow written (bn-2r2w:
/// `token edit|sign --apply` sends by it too): one [`job_send::send`], as
/// recorded, one request ([`send_options`]); a challenge the matcher knows
/// marks the answer blocked.
pub(crate) async fn send_as<R: Resolve + 'static, D: Dial>(
    cx: &Cx,
    env: &Env<'_, R, D>,
    job: &JobRef,
    target: &Target,
    (message, label): (Message, String),
    (origin, tag): (Origin, &'static str),
    written: &mut u64,
) -> Result<Answer, Ended> {
    let one = JobSend {
        message,
        parent: Some(target.flow),
        destination: &target.destination,
        listed: &target.listed,
        label,
        origin,
        tag,
        session: None,
        options: send_options(),
    };
    let mut answer = job_send::send(cx, env.sender, job, one, written).await?;
    answer.blocked = answer.blocked
        || answer.status.is_some_and(|s| {
            env.matcher
                .classify(s, &answer.headers, &answer.body)
                .is_some()
        });
    Ok(answer)
}

/// Runs `plan` on `target` (module doc). Never fails: an end is in the
/// outcome.
pub async fn run<R: Resolve + 'static, D: Dial>(
    cx: &Cx,
    env: &Env<'_, R, D>,
    job: &JobRef,
    target: &Target,
    plan: &Plan,
) -> RunOutcome {
    let mut out = RunOutcome::default();
    let verdict = controls(cx, env, job, target, plan, &mut out).await;
    out.verdict = verdict;
    let not_judged = match (&verdict, &out.stop) {
        (_, Some(stop)) => Some(Judged::Inconclusive(stop.reason())),
        (None, None) => Some(Judged::Inconclusive("controls-disagree")),
        (Some(Verdict::Disagree(why)), None) => Some(Judged::Inconclusive(why)),
        (Some(Verdict::SignatureNotVerified), None) => {
            Some(Judged::Inconclusive("signature-not-verified"))
        }
        (Some(Verdict::Agree), None) => None,
    };
    if let Some(judged) = not_judged {
        out.cases = plan
            .cases
            .iter()
            .map(|_| CaseOutcome {
                judged,
                flow: None,
                status: None,
            })
            .collect();
        return out;
    }
    cases(cx, env, job, target, plan, &mut out).await;
    out
}

/// Step 1. `None` when the run ended before every control came back
/// (`out.stop` says why).
async fn controls<R: Resolve + 'static, D: Dial>(
    cx: &Cx,
    env: &Env<'_, R, D>,
    job: &JobRef,
    target: &Target,
    plan: &Plan,
    out: &mut RunOutcome,
) -> Option<Verdict> {
    for (kind, message) in [
        ("valid", &plan.valid),
        ("invalid", &plan.invalid),
        ("non-token", &plan.garbage),
    ] {
        for n in 1..=CONTROLS {
            // The token's own key URLs, under the scope of this moment: an
            // off-scope one is never put on the wire (the non-token has no
            // header).
            if kind != "non-token" && !all_in_scope(&env.scope, &plan.key_urls) {
                out.stop = Some(Stop::KeyUrlOffScope);
                return None;
            }
            let label = format!("token attack flow {}: {kind} control {n}", target.flow.0);
            let answer =
                match send_one(cx, env, job, target, message.clone(), label, &mut out.sent).await {
                    Ok(a) => a,
                    Err(stop) => {
                        out.stop = Some(stop);
                        return None;
                    }
                };
            if answer.blocked {
                out.stop = Some(Stop::Blocked { flow: answer.flow });
                return None;
            }
            let sent = ControlSent {
                flow: answer.flow,
                accepted: plan
                    .oracle
                    .accepts(answer.status, &answer.headers, &answer.body),
            };
            match kind {
                "valid" => out.valid.push(sent),
                "invalid" => out.invalid.push(sent),
                _ => out.garbage.push(sent),
            }
        }
    }
    Some(verdict(&out.valid, &out.invalid, &out.garbage))
}

/// Step 2.
async fn cases<R: Resolve + 'static, D: Dial>(
    cx: &Cx,
    env: &Env<'_, R, D>,
    job: &JobRef,
    target: &Target,
    plan: &Plan,
    out: &mut RunOutcome,
) {
    for case in &plan.cases {
        if let Some(stop) = &out.stop {
            out.cases.push(CaseOutcome {
                judged: Judged::Inconclusive(stop.reason()),
                flow: None,
                status: None,
            });
            continue;
        }
        // Every key URL of its header, checked when its turn comes, under
        // the scope of that moment: an off-scope URL is never put on the
        // wire.
        if !all_in_scope(&env.scope, &case.key_urls) {
            out.cases.push(CaseOutcome {
                judged: Judged::Blocked("off-scope"),
                flow: None,
                status: None,
            });
            continue;
        }
        let label = format!(
            "token attack flow {}: case {}",
            target.flow.0, case.info.name
        );
        match send_one(
            cx,
            env,
            job,
            target,
            case.message.clone(),
            label,
            &mut out.sent,
        )
        .await
        {
            Ok(a) if a.blocked => {
                out.cases.push(CaseOutcome {
                    judged: Judged::Blocked("challenged"),
                    flow: a.flow,
                    status: a.status,
                });
                out.stop = Some(Stop::Blocked { flow: a.flow });
            }
            Ok(a) => {
                let judged = if plan.oracle.accepts(a.status, &a.headers, &a.body) {
                    Judged::Accepted
                } else {
                    Judged::Rejected
                };
                out.cases.push(CaseOutcome {
                    judged,
                    flow: a.flow,
                    status: a.status,
                });
            }
            Err(stop) => {
                out.cases.push(CaseOutcome {
                    judged: Judged::Inconclusive(stop.reason()),
                    flow: None,
                    status: None,
                });
                out.stop = Some(stop);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use teapot_core::scope::ScopeEntry;

    use super::*;

    #[test]
    fn the_three_control_sets_decide_what_is_sent() {
        let sent = |accepted: bool| {
            vec![
                ControlSent {
                    flow: None,
                    accepted
                };
                3
            ]
        };
        let (yes, no) = (sent(true), sent(false));
        let mut mixed = sent(true);
        mixed[1].accepted = false;
        for (valid, invalid, garbage, want) in [
            (&yes, &no, &no, Verdict::Agree),
            (&yes, &yes, &no, Verdict::SignatureNotVerified),
            // Everything accepted: the oracle tells nothing apart.
            (&yes, &yes, &yes, Verdict::Disagree("non-token-accepted")),
            (&yes, &no, &yes, Verdict::Disagree("non-token-accepted")),
            (&yes, &no, &mixed, Verdict::Disagree("non-token-accepted")),
            (&no, &no, &no, Verdict::Disagree("valid-not-accepted")),
            (&mixed, &no, &no, Verdict::Disagree("valid-not-accepted")),
            (&yes, &mixed, &no, Verdict::Disagree("invalid-mixed")),
        ] {
            assert_eq!(verdict(valid, invalid, garbage), want);
        }
        assert_eq!(
            verdict(&[], &[], &[]),
            Verdict::Disagree("valid-not-accepted")
        );
    }

    #[test]
    fn every_send_is_one_request() {
        let options = send_options();
        assert!(options.single_request);
        assert!(!options.retry_unknown_once && !options.probe);
        assert!(options.set_by_caller.is_empty());
    }

    #[test]
    fn a_key_url_is_judged_as_a_request_to_it() {
        let mut scope = Scope::default();
        assert_eq!(
            scope.add(ScopeEntry::parse("app.example.test").expect("entry")),
            Ok(true)
        );
        for (url, want) in [
            ("https://app.example.test/jwks.json", true),
            ("http://app.example.test:8080/k", true),
            ("https://other.example.test/jwks.json", false),
            ("https://app.example.test.other.example/k", false),
        ] {
            assert_eq!(url_in_scope(&scope, url).ok(), Some(want), "{url}");
        }
        for bad in [
            "ftp://app.example.test/k",
            "https://user@app.example.test/k",
            "app.example.test/k",
            "https://app.example.test/a b",
        ] {
            assert!(url_in_scope(&scope, bad).is_err(), "{bad}");
        }
    }
}
