//! bn-3gsw1: the identity probe of a blind scan (scourge ADR SSRF-06,
//! session drift; docs/oob.md "Session drift", notes/oob-layout.md section
//! 17).
//!
//! A blind finding is a callback after a send. If the session the scan
//! sends as logged out or became another principal around that send, the
//! callback may not be that principal's. The probe checks it: the session's
//! own probe page (`[sessions.<name>] probe`, the page `sessions check`
//! asks), sent as the session, and its principal rule (`[sessions.<name>]
//! principal`, a macro extract rule, `teapot_core::session::PrincipalRule`)
//! read from the answer exactly (`teapot_core::correlate::extract_exact`,
//! where the macro runner's reader reads). Nothing here parses an answer
//! any other way.
//!
//! # When: a bracket per send
//!
//! Review th-2gopp4: every send that carries a label (a payload, and the
//! run's path-fetch control) is bracketed: the principal is read right
//! before it ([`before`]) and right after it ([`after`]), in the scan job
//! like the send (scope, the pass, the budget, the per-host limiter, stop),
//! with no redirect followed. The probe before may log the session in, as
//! any send of the scan would; the probe after never does
//! (`SendOptions::probe`): a session the send logged out must show as
//! logged out, not be hidden by a fresh login.
//!
//! Sends in sequence share a probe: the reading after send n is the reading
//! before send n+1 when it read a principal and the job admitted nothing
//! else between (`JobRef::admissions`), so N sends in a row cost N+1
//! probes. A send that runs beside others gets its own probe before.
//!
//! What a bracket cannot see: a switch and back inside its own window,
//! between the probe before and the probe after. With one send at a time
//! that is the send's own round trip; with sends that run at once, another
//! send of the scan can run inside the window too (docs/oob.md, "Session
//! drift").
//!
//! # What it records
//!
//! The bracket is kept with the send (`oob_sends.identity`, store v22, in
//! the write that records the send): the session and, per probe, `read`
//! with the digest of the principal read, `failed` (no whole answer, a
//! refusal, a challenge, a logged-out answer, a status that is not 2xx) or
//! `unread` (the rule found nothing, an empty value or a JSON `null`), why,
//! the status, the flow and the time.
//!
//! Review th-2rs0i0 and th-2jskwk: a reading is the exact bytes the rule
//! reads and their JSON type, kept as the full SHA-256 of the scan job, the
//! type and the length-prefixed bytes
//! (`teapot_core::session::principal_digest`); two readings are one
//! principal only when their digests are equal. Neither the name nor the
//! digest is shown, logged or exported.
//!
//! A blind finding takes the doubt the brackets of its label's sends give
//! (`teapot_store::oob::label_doubt`): `identity-probe-failed`,
//! `identity-unread` or `session-drift`, written by the one judge path
//! (`teapot_store::oob::judge`) in the same write as the finding and its
//! verdict.
//! A doubt is information: the finding still counts for every gate.
//!
//! With no named session, nothing is sent and nothing said (there is no
//! session to drift). A named session without a principal rule (or without
//! a probe page) is not checked; the scan says so once
//! ([`DRIFT_UNCHECKED`]).

use asupersync::Cx;
use teapot_api::commands::scan::ScanOobIdentity;
use teapot_api::registry::{Advice, AdviceLevel};
use teapot_core::correlate::Reply;
use teapot_core::flow::Origin;
use teapot_core::session::{PrincipalRule, SessionName, SessionRef, principal_digest};
use teapot_store::oob::{Bracket, IdentityProbe, PROBE_FAILED, PROBE_READ, PROBE_UNREAD};
use time::format_description::well_known::Rfc3339;

use crate::engine::EngineCtx;
use crate::job_send::{self, Ended, JobSend};
use crate::jobs::JobRef;
use crate::replay::Message;
use crate::sessions::SendOptions;

/// The advice of a scan whose session declares no principal rule: drift
/// was not checked.
pub const DRIFT_UNCHECKED: &str = "oob-drift-unchecked";
/// The advice of a scan or poll that marked findings doubtful by the
/// identity probe.
pub const IDENTITY_DOUBT: &str = "oob-identity-doubt";
/// [`ScanOobIdentity::state`] when the session declares no principal rule.
pub const UNCHECKED: &str = "unchecked";
/// [`ScanOobIdentity::state`] when every bracket read one principal.
pub const SAME: &str = "same";
/// [`ScanOobIdentity::state`] while the scan runs.
pub const PENDING: &str = "pending";
/// [`ScanOobIdentity::state`] when no send carried a label: nothing was
/// bracketed.
pub const UNSENT: &str = "unsent";
/// The work label of a probe's request.
pub const LABEL: &str = "scan identity probe";
/// The tag of a probe's flow.
pub const TAG: &str = "identity-probe";

/// Most bytes of a probe's `why`.
const MAX_WHY: usize = 200;

/// What a scan's session gives the probe.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Plan {
    /// No named session: nothing to check, nothing said.
    None,
    /// A named session with no probe page or no principal rule: not
    /// checked ([`DRIFT_UNCHECKED`]).
    Unchecked(SessionName),
    /// The probe to send.
    Probe(Probe),
}

/// One session's identity probe.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Probe {
    /// The session.
    pub session: SessionName,
    /// Its probe page.
    pub url: String,
    /// Its principal rule.
    pub rule: PrincipalRule,
}

/// The probe of a scan sent as `session`, as its session declares it now.
#[must_use]
pub fn plan(engine: &EngineCtx, session: Option<&SessionRef>) -> Plan {
    let Some(SessionRef::Named(name)) = session else {
        return Plan::None;
    };
    let declared = engine
        .sessions
        .sessions()
        .with(name, |s| (s.probe.clone(), s.principal.clone()));
    match declared {
        Some((Some(url), Some(rule))) => Plan::Probe(Probe {
            session: name.clone(),
            url,
            rule,
        }),
        _ => Plan::Unchecked(name.clone()),
    }
}

fn now_text(engine: &EngineCtx) -> String {
    engine.clock.now_utc().format(&Rfc3339).unwrap_or_default()
}

fn failed(engine: &EngineCtx, why: &str, status: Option<u16>, flow: Option<u64>) -> IdentityProbe {
    IdentityProbe {
        outcome: PROBE_FAILED.to_owned(),
        digest: None,
        why: Some(teapot_core::redact::cut_for_message(why, MAX_WHY)),
        status,
        flow,
        at: now_text(engine),
    }
}

/// What one answer to the probe in scan job `job` says, by the rule:
/// `read` with the digest of the principal read (`principal_digest`),
/// `failed` or `unread`, with why.
#[must_use]
pub fn judge(
    job: u64,
    rule: &PrincipalRule,
    answer: &job_send::Answer,
) -> (&'static str, Option<String>, Option<String>) {
    if answer.blocked {
        return (
            PROBE_FAILED,
            None,
            Some("a challenge answered, not the page".to_owned()),
        );
    }
    if answer.logged_out {
        return (
            PROBE_FAILED,
            None,
            Some("the answer matched the session's logged-out rule".to_owned()),
        );
    }
    match answer.status {
        Some(200..=299) => {}
        Some(status) => {
            return (
                PROBE_FAILED,
                None,
                Some(format!("the answer's status is {status}, not 2xx")),
            );
        }
        None => {
            return (
                PROBE_FAILED,
                None,
                Some("the answer has no status".to_owned()),
            );
        }
    }
    let reply = Reply {
        headers: &answer.headers,
        body: &answer.body,
    };
    rule.read(&reply).map_or_else(
        || {
            (
                PROBE_UNREAD,
                None,
                Some(format!(
                    "the answer holds no principal at {} `{}` (nothing, an empty value or null)",
                    rule.from.name(),
                    teapot_core::redact::cut_for_message(&rule.expr, 64)
                )),
            )
        },
        |name| (PROBE_READ, Some(principal_digest(job, &name)), None),
    )
}

/// Sends `probe` in `job` once and says what it found. `may_log_in`: the
/// probe before a send may log the session in; the one after never does
/// (module docs, "When").
pub async fn send(
    cx: &Cx,
    engine: &EngineCtx,
    job: &JobRef,
    probe: &Probe,
    may_log_in: bool,
) -> IdentityProbe {
    let url = match crate::commands::requests::parse_url(&probe.url) {
        Ok(url) => url,
        Err(e) => {
            return failed(
                engine,
                &format!("the probe page: {}", e.message()),
                None,
                None,
            );
        }
    };
    let request =
        crate::commands::requests::base_request("GET", &url, engine.sessions.sessions().now());
    let listed = format!("GET {}", url.target.split('?').next().unwrap_or("/"));
    let options = if may_log_in {
        SendOptions::default()
    } else {
        SendOptions::default().probe()
    };
    let one = JobSend {
        message: Message::Request {
            request: Box::new(request),
            body: None,
        },
        parent: None,
        destination: &url.destination,
        listed: &listed,
        label: LABEL.to_owned(),
        origin: Origin::Scan,
        tag: TAG,
        session: Some(SessionRef::Named(probe.session.clone())),
        options,
    };
    let mut written = 0;
    match Box::pin(job_send::send(cx, &engine.sessions, job, one, &mut written)).await {
        Ok(answer) => {
            let (outcome, digest, why) = judge(job.id().0, &probe.rule, &answer);
            IdentityProbe {
                outcome: outcome.to_owned(),
                digest,
                why,
                status: answer.status,
                flow: answer.flow.map(|f| f.0),
                at: now_text(engine),
            }
        }
        Err(ended) => {
            let (why, flow) = match ended {
                Ended::Refused(e) => (format!("refused: {} ({})", e.message(), e.reason()), None),
                Ended::Blocked => (
                    "the scan stopped work on the probe page's host".to_owned(),
                    None,
                ),
                Ended::Unknown { flow } => ("no whole answer".to_owned(), flow.map(|f| f.0)),
                Ended::Paused => ("the session is paused".to_owned(), None),
                Ended::Ended(e) => (format!("the scan ended ({})", e.reason), None),
            };
            failed(engine, &why, None, flow)
        }
    }
}

/// One scan job's identity lane: its probe, the reading the next send may
/// share, and what its brackets found (held with the job's labels,
/// `crate::oob_blind`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Lane {
    probe: Probe,
    /// The reading after the last bracketed send, when it read a principal
    /// and nothing of the job was in flight, with the job's admissions
    /// then: the next send shares it while that count has not moved.
    shared: Option<(IdentityProbe, u64)>,
    brackets: u64,
    doubted: u64,
    probes: u64,
    /// The first doubt a bracket gave: its reason and why.
    first_doubt: Option<(String, String)>,
}

impl Lane {
    /// A lane for `probe`, nothing read yet.
    #[must_use]
    pub const fn new(probe: Probe) -> Self {
        Self {
            probe,
            shared: None,
            brackets: 0,
            doubted: 0,
            probes: 0,
            first_doubt: None,
        }
    }

    /// The scan's identity part (`ScanOob::identity`) now.
    #[must_use]
    pub fn part(&self) -> ScanOobIdentity {
        let (state, why) = match &self.first_doubt {
            Some((reason, why)) => (reason.clone(), Some(why.clone())),
            None if self.brackets == 0 => (UNSENT.to_owned(), None),
            None => (SAME.to_owned(), None),
        };
        ScanOobIdentity {
            session: self.probe.session.to_string(),
            state,
            why,
            brackets: self.brackets,
            doubted: self.doubted,
            probes: self.probes,
        }
    }
}

/// The reading right before a send of scan job `job` that carries a label.
///
/// It is the one after the send before it, when nothing of the job went
/// between, else a probe sent now (it may log the session in). `None` when
/// the job has no identity lane (no probe to send).
pub async fn before(cx: &Cx, engine: &EngineCtx, job: &JobRef) -> Option<IdentityProbe> {
    let id = job.id().0;
    let (admitted, _) = job.admissions();
    let found = crate::oob_blind::with_lane(id, |lane| match lane.shared.take() {
        Some((reading, mark)) if mark == admitted => Ok(reading),
        _ => Err(lane.probe.clone()),
    })?;
    match found {
        Ok(reading) => Some(reading),
        Err(probe) => {
            let reading = Box::pin(send(cx, engine, job, &probe, true)).await;
            crate::oob_blind::with_lane(id, |lane| lane.probes += 1);
            Some(reading)
        }
    }
}

/// The reading right after a send of scan job `job` that carries a label
/// (a probe sent now, never logging in), and the send's bracket with
/// `before`. `None` when the job has no identity lane.
pub async fn after(
    cx: &Cx,
    engine: &EngineCtx,
    job: &JobRef,
    before: IdentityProbe,
) -> Option<Bracket> {
    let id = job.id().0;
    let probe = crate::oob_blind::with_lane(id, |lane| lane.probe.clone())?;
    let after = Box::pin(send(cx, engine, job, &probe, false)).await;
    let (admitted, in_flight) = job.admissions();
    let bracket = Bracket {
        session: probe.session.to_string(),
        before,
        after,
    };
    let doubt = bracket.doubt(0);
    crate::oob_blind::with_lane(id, |lane| {
        lane.probes += 1;
        lane.brackets += 1;
        if let Some(doubt) = doubt {
            lane.doubted += 1;
            if lane.first_doubt.is_none() {
                let identity =
                    doubt
                        .identity
                        .unwrap_or_else(|| teapot_store::findings::IdentityDoubt {
                            session: bracket.session.clone(),
                            probe: None,
                            why: None,
                            send: None,
                            flow: None,
                        });
                let why = why_text(identity.probe.as_deref(), identity.why.as_deref());
                lane.first_doubt = Some((doubt.reason, why));
            }
        }
        // Review th-2gopp4: shared only when it read a principal and
        // nothing else of the job is in flight to land after it.
        lane.shared = (in_flight == 0 && bracket.after.outcome == PROBE_READ)
            .then(|| (bracket.after.clone(), admitted));
    });
    Some(bracket)
}

/// A doubt's probe and why, as one line.
fn why_text(probe: Option<&str>, why: Option<&str>) -> String {
    match (probe, why) {
        (Some(probe), Some(why)) => format!("the probe {probe} a send: {why}"),
        (Some(probe), None) => format!("the probe {probe} a send"),
        (None, _) => "the probes before and after a send read different principals".to_owned(),
    }
}

/// What the scan says about its identity probe: once, that drift was not
/// checked; or, when its probes give a doubt, what it is.
#[must_use]
pub fn advice(identity: &ScanOobIdentity) -> Option<Advice> {
    match identity.state.as_str() {
        UNCHECKED => Some(Advice::new(
            AdviceLevel::Info,
            DRIFT_UNCHECKED,
            format!(
                "session drift was not checked: session {} declares no identity probe, so the blind checks cannot tell whether it logged out or became another principal between their sends. Declare one with [sessions.{}] probe (a page that names the logged-in user) and principal (how to read the name from it, as a macro extract rule)",
                identity.session, identity.session
            ),
        )),
        SAME | PENDING | UNSENT => None,
        reason => Some(Advice::new(
            AdviceLevel::Warn,
            IDENTITY_DOUBT,
            format!(
                "the identity probe of session {} gave doubt to {} of {} sends that carried a label, first {reason}: {}; a blind finding of such a send is marked doubtful. The findings stay as they were and still fail --fail-on; see `teapot findings show ID`",
                identity.session,
                identity.doubted,
                identity.brackets,
                identity.why.as_deref().unwrap_or_default()
            ),
        )),
    }
}

#[cfg(test)]
mod tests {
    use teapot_core::flow::Headers;
    use teapot_core::macros::ExtractFrom;

    use super::*;

    fn answer(status: Option<u16>, body: &str) -> job_send::Answer {
        let mut headers = Headers::new();
        headers.push("content-type", "application/json");
        job_send::Answer {
            flow: None,
            status,
            headers,
            body: body.as_bytes().to_vec(),
            blocked: false,
            logged_out: false,
        }
    }

    fn rule(from: ExtractFrom, expr: &str) -> PrincipalRule {
        PrincipalRule {
            from,
            expr: expr.to_owned(),
        }
    }

    /// The probe's answer is judged by the session's rule, read exactly: a
    /// name is read (and kept as its digest only), a page without one is
    /// unread, and anything but a whole 2xx answer of the logged-in page is
    /// a failed probe, with why.
    #[test]
    fn a_probe_answer_reads_a_principal_or_says_why_it_did_not() {
        let user = rule(ExtractFrom::JsonPointer, "/user");
        let alice = judge(7, &user, &answer(Some(200), r#"{"user":"alice"}"#));
        assert_eq!(alice.0, PROBE_READ);
        let digest = alice.1.expect("a digest");
        assert_eq!(digest.len(), 64);
        assert!(!digest.contains("alice"));
        assert_eq!(
            judge(7, &user, &answer(Some(200), r#"{ "user": "alice" }"#)).1,
            Some(digest.clone())
        );
        // Another scan job: another digest of the same name.
        assert_ne!(
            judge(8, &user, &answer(Some(200), r#"{"user":"alice"}"#)).1,
            Some(digest.clone())
        );
        let bob = judge(7, &user, &answer(Some(200), r#"{"user":"bob"}"#));
        assert_ne!(bob.1, Some(digest));
        let by_regex = rule(ExtractFrom::Regex, r#""user":"([a-z]+)""#);
        assert_eq!(
            judge(7, &by_regex, &answer(Some(200), r#"{"user":"bob"}"#)).0,
            PROBE_READ
        );

        for body in [
            r#"{"name":"alice"}"#,
            r#"{"user":""}"#,
            r#"{"user":null}"#,
            "not json",
        ] {
            let (outcome, digest, why) = judge(7, &user, &answer(Some(200), body));
            assert_eq!((outcome, digest), (PROBE_UNREAD, None), "{body}");
            assert!(why.expect("why").contains("json_pointer `/user`"), "{body}");
        }

        let (outcome, _, why) = judge(7, &user, &answer(Some(401), r#"{"user":"alice"}"#));
        assert_eq!(outcome, PROBE_FAILED);
        assert!(why.expect("why").contains("401"));
        let mut out = answer(Some(200), r#"{"user":"alice"}"#);
        out.logged_out = true;
        let (outcome, _, why) = judge(7, &user, &out);
        assert_eq!(outcome, PROBE_FAILED);
        assert!(why.expect("why").contains("logged-out"));
        let mut blocked = answer(Some(200), r#"{"user":"alice"}"#);
        blocked.blocked = true;
        assert_eq!(judge(7, &user, &blocked).0, PROBE_FAILED);
        assert_eq!(judge(7, &user, &answer(None, "")).0, PROBE_FAILED);
    }

    /// Review th-2rs0i0 and th-2jskwk, as the probe reads them: names that
    /// differ only in space, a number and a string of the same digits, and
    /// the reviewer's two names whose 8-digit fingerprints are equal, each
    /// read as two principals, so a bracket of them is a drift.
    #[test]
    fn principals_that_the_old_reading_made_one_are_two() {
        let user = rule(ExtractFrom::JsonPointer, "/user");
        let read = |body: &str| {
            let (outcome, digest, why) = judge(7, &user, &answer(Some(200), body));
            IdentityProbe {
                outcome: outcome.to_owned(),
                digest,
                why,
                status: Some(200),
                flow: Some(1),
                at: "2026-12-16T00:00:00Z".to_owned(),
            }
        };
        for (a, b) in [
            (r#"{"user":"alice"}"#, r#"{"user":" alice "}"#),
            (r#"{"user":1}"#, r#"{"user":"1"}"#),
            (r#"{"user":"user90137"}"#, r#"{"user":"user118756"}"#),
        ] {
            let bracket = Bracket {
                session: "alice".to_owned(),
                before: read(a),
                after: read(b),
            };
            let doubt = bracket.doubt(9).expect(a);
            assert_eq!(
                doubt.reason,
                teapot_store::findings::DOUBT_SESSION_DRIFT,
                "{a} {b}"
            );
            let same = Bracket {
                session: "alice".to_owned(),
                before: read(a),
                after: read(a),
            };
            assert_eq!(same.doubt(9), None, "{a}");
        }
    }

    #[test]
    fn the_scan_says_once_that_drift_was_not_checked_and_names_a_doubt() {
        let unchecked = ScanOobIdentity {
            session: "alice".to_owned(),
            state: UNCHECKED.to_owned(),
            ..ScanOobIdentity::default()
        };
        let said = advice(&unchecked).expect("advice");
        assert_eq!(said.kind, DRIFT_UNCHECKED);
        assert!(
            said.message.contains("[sessions.alice] probe"),
            "{}",
            said.message
        );
        let same = ScanOobIdentity {
            state: SAME.to_owned(),
            ..unchecked.clone()
        };
        assert!(advice(&same).is_none());
        let unsent = ScanOobIdentity {
            state: UNSENT.to_owned(),
            ..unchecked.clone()
        };
        assert!(advice(&unsent).is_none());
        let drift = ScanOobIdentity {
            state: teapot_store::findings::DOUBT_SESSION_DRIFT.to_owned(),
            why: Some(why_text(None, None)),
            brackets: 5,
            doubted: 2,
            ..unchecked
        };
        let said = advice(&drift).expect("advice");
        assert_eq!(said.kind, IDENTITY_DOUBT);
        assert!(said.message.contains("session-drift"), "{}", said.message);
        assert!(said.message.contains("2 of 5 sends"), "{}", said.message);
    }
}
