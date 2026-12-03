//! Logged-out detection in the engine (plan 9.3, 4).
//!
//! # For the bones that build on this
//!
//! - **The verdict of a send** (bn-k64x's retry rules, the crawl's stop):
//!   `SessionSent::logged_out` (and `SessionBatch::logged_out`), an
//!   optional [`LoggedOut`]: `Some` when a hop's answer matched the
//!   session's rule, with the hop, its flow, its status and the rule text
//!   that matched. [`LoggedOut`] serializes as `{"logged_out": true, "rule":
//!   ..., "hop": ..., "flow": ..., "status": ...}`. A blocked hop (a
//!   challenge, `Hop::blocked`) is never logged-out. `SessionSent::is_logged_out`
//!   is the same as a bool.
//! - **The check** (`sessions check`, and `t.sessions.check` of bn-1vwh):
//!   one engine function,
//!
//!   ```text
//!   pub async fn check<R: Resolve + 'static, D: Dial>(
//!       cx: &Cx,
//!       sender: &SessionSend<R, D>,
//!       probe: &Probe,
//!   ) -> Result<SessionCheck, CommandError>
//!   ```
//!
//!   with `Probe::new(session, url: Option<String>)` ([`Probe::new`]; set `infer`,
//!   `origin`, `job`, `tags` as needed; a script send gives
//!   `Origin::Script` and its `script:<name>` tag) and the result type
//!   `teapot_api::commands::sessions_check::SessionCheck` (serde, so it maps
//!   to a Lua table as it is). Refusals come back as the `CommandError` the
//!   command prints (exit 1 or 4, nothing spent). [`plan`] is the dry run.
//! - **Events**: [`events`] gives a session's logged-out count and the last
//!   time (engine clock) and flow. Recording never changes the session's
//!   state: pausing is bn-k64x's decision.
//!
//! # Where the rule is evaluated
//!
//! In the session's own path of every send made with a named session
//! (`SessionSend`, the replay client's `HopSession::judge` for each hop),
//! after the answer is read and the challenge classifier has given its
//! verdict, and before the result is returned. The rule is compiled once
//! per change of its text and kept here ([`Tracker`], one per engine inside
//! `Sessions`): a send compares the text in force with the compiled one
//! (no allocation when equal) and compiles only when it differs. A rule that
//! cannot be compiled (written into config.toml by hand) is logged once per
//! change and judges nothing; `sessions check` reports it (`rule-invalid`).
//!
//! An ordinary answer costs one filter evaluation over its status line and
//! headers (a copy of them). Only a rule with a `res.body:` term reads the
//! body: the first [`MAX_BODY_PREFIX`] (16 KiB) bytes of it, decoded with
//! the challenge classifier's decoder (`crate::challenge::decode_prefix`:
//! at most 16 KiB of output whatever the coding). A session with no rule
//! costs a lookup.
//!
//! Each judged answer that is a 2xx to a `GET` with no query string, not
//! blocked and not logged-out, is remembered as the session's last good URL
//! (in memory; an allocation only when the URL changes): the probe URL a
//! check uses when none is given and the session declares no probe page
//! (`[sessions.<name>] probe`, which `sessions capture` proposes, bn-oy72).
//!
//! Job-listener traffic (the stage in `stage.rs`, the crawl browser's
//! learn-only listener) is no send of `SessionSend` and has no result to
//! carry the verdict. bn-11yf: the session stage judges the document
//! answers on a listener bound to a named session with [`judge_document`]
//! (an event of the session, as here) and keeps the first one's evidence
//! per listener (`Sessions::listener_logged_out`), which the browser crawl
//! reads to end with `session-logged-out`. Only the status line and
//! headers are judged there unless another stage had a body prefix held:
//! a rule with only `res.body:` terms may not match on that path.
//!
//! # The check
//!
//! [`check`] resolves the session and the probe URL, admits BOTH requests
//! (the session's and `anon`'s: 2 units) before writing either, so a
//! refusal spends nothing, then sends them (no redirect followed: the probe
//! must see a redirect itself) and reports the state from the session's
//! answer as this module judged it. With no usable rule, or `infer`, the
//! two answers are compared and a rule proposed
//! (`teapot_core::session::logged_out::infer`); nothing is written here.
//!
//! Owner: bn-2pcb (M4, notes/m4-layout.md).

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use asupersync::Cx;
use serde::Serialize;
use teapot_api::commands::sessions_check::{CHECK_UNITS, SessionCheck};
use teapot_api::registry::CommandError;
use teapot_core::flow::{Destination, FlowId, Origin, Response, Scheme};
use teapot_core::session::logged_out::{Answer, RequestAt, infer};
use teapot_core::session::{MAX_SESSIONS, SessionName, SessionRef};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

pub use teapot_core::session::logged_out::{CompiledRule, MAX_BODY_PREFIX, RuleError};

use super::{SessionRequest, SessionSend, SessionSendError, SessionSent, Sessions};
use crate::replay::{HopAnswer, Message, Send};
use crate::stop::{JobId, WorkKind};
use crate::upstream::dial::Dial;
use crate::upstream::resolve::Resolve;

/// The work label of a check's requests on the stop path.
pub const LABEL: &str = "sessions check";

/// A send's answer that matched the session's logged-out rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LoggedOut {
    /// Always true (`{"logged_out": true, ...}`).
    pub logged_out: bool,
    /// The rule that matched, as written.
    pub rule: String,
    /// The hop it was (0: the request itself; then each redirect).
    pub hop: usize,
    /// Its flow, when capture recorded one.
    pub flow: Option<FlowId>,
    /// Its status.
    pub status: Option<u16>,
}

/// The logged-out answers seen for one session since the engine started.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct LoggedOutEvents {
    /// How many.
    pub count: u64,
    /// When the last was seen (engine clock).
    pub last_at: Option<OffsetDateTime>,
    /// Its flow.
    pub last_flow: Option<FlowId>,
}

/// A URL the session fetched well (module docs): the default probe.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProbeUrl {
    /// Where.
    pub destination: Destination,
    /// The request target (a path, no query).
    pub target: String,
}

impl ProbeUrl {
    /// `scheme://host[:port]/path`, the port left out when it is the
    /// scheme's default.
    #[must_use]
    pub fn url(&self) -> String {
        let d = &self.destination;
        let host = if d.host.contains(':') {
            format!("[{}]", d.host)
        } else {
            d.host.clone()
        };
        let default = if d.scheme == Scheme::Https { 443 } else { 80 };
        if d.port == default {
            format!("{}://{host}{}", d.scheme.as_str(), self.target)
        } else {
            format!("{}://{host}:{}{}", d.scheme.as_str(), d.port, self.target)
        }
    }
}

/// A session's rule as compiled, shared: the rule, or why it cannot be used.
pub type Compiled = Arc<Result<CompiledRule, RuleError>>;

#[derive(Default)]
struct Entry {
    /// The rule text compiled, and what it compiled to.
    rule: Option<(String, Compiled)>,
    events: LoggedOutEvents,
    last_good: Option<ProbeUrl>,
    /// When it was last used, in [`Tracker`] ticks (for eviction).
    used: u64,
}

#[derive(Default)]
struct Table {
    entries: BTreeMap<SessionName, Entry>,
    tick: u64,
}

/// The engine's compiled rules, events and last good URLs, per session
/// (module docs). At most [`MAX_SESSIONS`] entries: a new one past that
/// replaces the least recently used.
#[derive(Default)]
pub struct Tracker {
    table: Mutex<Table>,
}

impl std::fmt::Debug for Tracker {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Tracker")
            .field("sessions", &self.lock().entries.len())
            .finish()
    }
}

impl Tracker {
    fn lock(&self) -> MutexGuard<'_, Table> {
        self.table.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The entry of `name`, made (evicting the least recently used past
    /// the bound) when there is none.
    fn entry<'t>(table: &'t mut Table, name: &SessionName) -> &'t mut Entry {
        table.tick += 1;
        let tick = table.tick;
        if !table.entries.contains_key(name) && table.entries.len() >= MAX_SESSIONS {
            let oldest = table
                .entries
                .iter()
                .min_by_key(|(_, e)| e.used)
                .map(|(n, _)| n.clone());
            if let Some(oldest) = oldest {
                table.entries.remove(&oldest);
            }
        }
        let entry = table.entries.entry(name.clone()).or_default();
        entry.used = tick;
        entry
    }

    /// The compiled rule of `name` when it was compiled from `text`.
    fn cached(&self, name: &SessionName, text: &str) -> Option<Compiled> {
        self.lock()
            .entries
            .get(name)?
            .rule
            .as_ref()
            .filter(|(cached, _)| cached == text)
            .map(|(_, compiled)| Arc::clone(compiled))
    }

    fn store(&self, name: &SessionName, text: String, compiled: Compiled) {
        let mut table = self.lock();
        Self::entry(&mut table, name).rule = Some((text, compiled));
    }

    fn forget_rule(&self, name: &SessionName) {
        if let Some(entry) = self.lock().entries.get_mut(name) {
            entry.rule = None;
        }
    }

    /// Records one judged answer: an event when `logged_out`, else the
    /// last good URL when `good` names one that differs.
    fn record(
        &self,
        name: &SessionName,
        logged_out: Option<(OffsetDateTime, Option<FlowId>)>,
        good: Option<(&Destination, &str)>,
    ) {
        let mut table = self.lock();
        let entry = Self::entry(&mut table, name);
        Self::update(entry, logged_out, good);
        drop(table);
    }

    fn update(
        entry: &mut Entry,
        logged_out: Option<(OffsetDateTime, Option<FlowId>)>,
        good: Option<(&Destination, &str)>,
    ) {
        if let Some((at, flow)) = logged_out {
            entry.events.count += 1;
            entry.events.last_at = Some(at);
            entry.events.last_flow = flow;
        }
        if let Some((destination, target)) = good {
            let same = entry
                .last_good
                .as_ref()
                .is_some_and(|u| u.destination == *destination && u.target == target);
            if !same {
                entry.last_good = Some(ProbeUrl {
                    destination: destination.clone(),
                    target: target.to_owned(),
                });
            }
        }
    }
}

/// The rule in force for `name`, compiled (once per change of its text);
/// `None` when the session has no rule or does not exist.
#[must_use]
pub fn rule_of(sessions: &Sessions, name: &SessionName) -> Option<Compiled> {
    enum Seen {
        NoRule,
        Cached(Compiled),
        Changed(String),
    }
    let tracker = sessions.logged_out();
    // The registry's lock, then the tracker's: always in this order.
    let seen = sessions.with(name, |s| {
        s.logged_out.as_ref().map_or(Seen::NoRule, |rule| {
            tracker
                .cached(name, rule.as_str())
                .map_or_else(|| Seen::Changed(rule.as_str().to_owned()), Seen::Cached)
        })
    })?;
    match seen {
        Seen::NoRule => {
            tracker.forget_rule(name);
            None
        }
        Seen::Cached(compiled) => Some(compiled),
        Seen::Changed(text) => {
            let compiled = Arc::new(CompiledRule::parse_session(&text));
            if let Err(error) = compiled.as_ref() {
                tracing::warn!(session = %name, %error, "sessions: the logged-out rule cannot be used, so no answer of this session is judged logged-out");
            }
            tracker.store(name, text, Arc::clone(&compiled));
            Some(compiled)
        }
    }
}

/// Judges one hop's answer of a send made as `name` (module docs): the
/// rule text that matched, or `None`. Records the event, or the last good
/// URL. A blocked answer is never logged-out and is not recorded.
pub(crate) fn judge(
    sessions: &Sessions,
    name: &SessionName,
    answer: &HopAnswer<'_>,
) -> Option<String> {
    if answer.blocked {
        return None;
    }
    let matched = rule_of(sessions, name).and_then(|compiled| {
        let rule = compiled.as_ref().as_ref().ok()?;
        let body = if rule.needs_body() && answer.has_body {
            crate::challenge::decode_prefix(&answer.response.headers, answer.body)
        } else {
            Cow::Borrowed(&[][..])
        };
        let request = answer.request.line.as_ref().and_then(|l| {
            Some(RequestAt {
                method: std::str::from_utf8(l.method.as_bytes()).ok()?,
                target: l.target.as_str()?,
                origin: Some(answer.destination),
            })
        });
        rule.matches_at(answer.response, request, &body, answer.has_body)
            .then(|| rule.text().to_owned())
    });
    let good = if matched.is_none()
        && answer
            .response
            .status()
            .is_some_and(|s| (200..300).contains(&s))
        && answer.request.method() == Some(b"GET")
    {
        answer
            .request
            .line
            .as_ref()
            .and_then(|l| std::str::from_utf8(&l.target.0).ok())
            .filter(|t| t.starts_with('/') && !t.contains(['?', '#']) && t.len() <= 2048)
            .map(|t| (answer.destination, t))
    } else {
        None
    };
    let event = matched.as_ref().map(|_| (sessions.now(), answer.flow));
    sessions.logged_out().record(name, event, good);
    matched
}

/// Judges a document answer on a job listener bound to `name` (module
/// docs): the rule text that matched, recorded as [`judge`] records it.
pub(crate) fn judge_document(
    sessions: &Sessions,
    name: &SessionName,
    request: &teapot_core::flow::Request,
    response: &Response,
    prefix: Option<&[u8]>,
    destination: &Destination,
) -> Option<String> {
    judge(
        sessions,
        name,
        &HopAnswer {
            request,
            response,
            body: prefix.unwrap_or_default(),
            has_body: prefix.is_some(),
            destination,
            flow: None,
            blocked: false,
        },
    )
}

/// The logged-out events of `name` seen by this engine.
#[must_use]
pub fn events(sessions: &Sessions, name: &SessionName) -> LoggedOutEvents {
    sessions
        .logged_out()
        .lock()
        .entries
        .get(name)
        .map_or_default(|e| e.events)
}

/// The last good URL of `name` (module docs), if this engine saw one.
#[must_use]
pub fn last_good_url(sessions: &Sessions, name: &SessionName) -> Option<ProbeUrl> {
    sessions
        .logged_out()
        .lock()
        .entries
        .get(name)
        .and_then(|e| e.last_good.clone())
}

// ---- the check ----------------------------------------------------------------------

/// What to check (module docs).
#[derive(Debug, Clone)]
pub struct Probe {
    /// The session name (not `anon`).
    pub session: String,
    /// The probe URL; `None`: the session's declared probe page
    /// (`[sessions.<name>] probe`, bn-oy72), else its last good URL.
    pub url: Option<String>,
    /// Propose a rule even when the session has a usable one.
    pub infer: bool,
    /// The origin of the two flows (`replay` for the command, `script` for
    /// `t.sessions.check`).
    pub origin: Origin,
    /// The job it runs in, if any (its stop path and units, `flows.job`).
    pub job: Option<JobId>,
    /// Tags put on both flows (`script:<name>` for a script).
    pub tags: Vec<String>,
}

impl Probe {
    /// A check of `session` at `url` (or its last good URL), as the command
    /// sends it.
    #[must_use]
    pub fn new(session: impl Into<String>, url: Option<String>) -> Self {
        Self {
            session: session.into(),
            url,
            infer: false,
            origin: Origin::Replay,
            job: None,
            tags: Vec::new(),
        }
    }
}

/// What a check resolved before sending.
struct Planned {
    name: SessionName,
    url: crate::commands::requests::Url,
    url_text: String,
    url_from: &'static str,
    rule: Option<Compiled>,
}

fn time_text(at: OffsetDateTime) -> String {
    at.format(&Rfc3339).unwrap_or_default()
}

fn resolve(sessions: &Sessions, probe: &Probe) -> Result<Planned, CommandError> {
    if probe.session == teapot_core::session::ANON {
        return Err(CommandError::usage(
            "bad-session-name",
            "anon is no session and cannot be logged out: check a named session",
        )
        .with_fix("teapot sessions list"));
    }
    let name = SessionName::new(&probe.session).map_err(|e| {
        CommandError::usage("bad-session-name", e.to_string()).with_fix("teapot sessions list")
    })?;
    if sessions.with(&name, |_| ()).is_none() {
        return Err(CommandError::usage(
            "no-such-session",
            format!("there is no session named {name}"),
        )
        .with_fix("teapot sessions list"));
    }
    // bn-oy72: the declared probe page (`sessions capture` proposes it)
    // before the last good URL.
    let declared = sessions.with(&name, |s| s.probe.clone()).flatten();
    let (url_text, url_from) = match (&probe.url, declared) {
        (Some(url), _) => (url.clone(), "url"),
        (None, Some(declared)) => (declared, "probe"),
        (None, None) => (
            last_good_url(sessions, &name)
                .ok_or_else(|| {
                    CommandError::usage(
                        "probe-url-needed",
                        format!(
                            "session {name} has no probe URL: name a page only a logged-in \
                             session may see with --url (it declares no probe page, and this \
                             engine has seen no 2xx GET as {name} to use instead)"
                        ),
                    )
                    // bn-slr6: a fix runs as printed: the map lists the
                    // pages to choose from, not a made-up URL.
                    .with_fix("teapot sitemap show")
                })?
                .url(),
            "last-used",
        ),
    };
    let url = crate::commands::requests::parse_url(&url_text)?;
    let rule = rule_of(sessions, &name);
    Ok(Planned {
        name,
        url,
        url_text,
        url_from,
        rule,
    })
}

fn empty_check(planned: &Planned, events: LoggedOutEvents, dry_run: bool) -> SessionCheck {
    SessionCheck {
        name: planned.name.to_string(),
        dry_run,
        url: planned.url_text.clone(),
        url_from: planned.url_from.to_owned(),
        state: None,
        reason: None,
        rule: None,
        matched: None,
        units: if dry_run { CHECK_UNITS } else { 0 },
        session_flow: None,
        session_status: None,
        anon_flow: None,
        anon_status: None,
        blocked: None,
        rule_matches_anon: None,
        body_similarity: None,
        proposed: None,
        proposed_basis: None,
        why: None,
        saved: false,
        logged_out_events: events.count,
        last_logged_out: events.last_at.map(time_text),
    }
}

/// The dry run of [`check`]: what it would send and spend (2 units), with
/// the session's rule. Nothing is sent or spent.
///
/// # Errors
///
/// As [`check`]'s refusals before sending.
pub fn plan<R: Resolve + 'static, D: Dial>(
    sender: &SessionSend<R, D>,
    probe: &Probe,
) -> Result<SessionCheck, CommandError> {
    let sessions = sender.sessions();
    let planned = resolve(sessions, probe)?;
    let mut out = empty_check(&planned, events(sessions, &planned.name), true);
    out.rule = rule_text(sessions, &planned.name);
    Ok(out)
}

/// The rule text in force for `name`, as declared.
fn rule_text(sessions: &Sessions, name: &SessionName) -> Option<String> {
    sessions
        .with(name, |s| {
            s.logged_out.as_ref().map(|r| r.as_str().to_owned())
        })
        .flatten()
}

/// One probe's answer, read back from its hop.
struct Probed {
    flow: Option<FlowId>,
    status: Option<u16>,
    blocked: Option<String>,
    /// The response head and decoded body prefix, when it completed.
    answer: Option<(Response, Vec<u8>, bool)>,
    /// Why there is no usable answer.
    failed: Option<String>,
}

fn probed(result: &Result<SessionSent, SessionSendError>) -> Probed {
    let sent = match result {
        Ok(sent) => sent,
        Err(error) => {
            return Probed {
                flow: None,
                status: None,
                blocked: error.blocked().map(|b| b.describe()),
                answer: None,
                failed: Some(error.to_string()),
            };
        }
    };
    let Some(hop) = sent.replayed.hops.first() else {
        return Probed {
            flow: None,
            status: None,
            blocked: None,
            answer: None,
            failed: Some("nothing was sent".to_owned()),
        };
    };
    let kept = hop.answer.as_ref().and_then(|a| {
        let response = a.response.clone()?;
        let body = a.response_body.as_deref().unwrap_or_default();
        let decoded = crate::challenge::decode_prefix(&response.headers, body).into_owned();
        Some((response, decoded, a.response_body.is_some()))
    });
    let failed = if hop.outcome.is_complete() {
        kept.is_none().then(|| "the answer was not kept".to_owned())
    } else {
        Some(hop.outcome.to_string())
    };
    Probed {
        flow: hop.flow,
        status: hop.status,
        blocked: hop
            .blocked
            .as_ref()
            .map(crate::challenge::Blocked::describe),
        answer: if failed.is_none() { kept } else { None },
        failed,
    }
}

/// Checks a session (module docs, "The check").
///
/// # Errors
///
/// A [`CommandError`] when nothing was sent: a bad or unknown session, no
/// probe URL, a bad URL (exit 1), or a refusal of either request by the
/// stop path, the window, scope, the pass or a paused session (exit 4).
/// Nothing is spent then.
pub async fn check<R: Resolve + 'static, D: Dial>(
    cx: &Cx,
    sender: &SessionSend<R, D>,
    probe: &Probe,
) -> Result<SessionCheck, CommandError> {
    let sessions = sender.sessions();
    let planned = resolve(sessions, probe)?;
    let request = crate::commands::requests::base_request("GET", &planned.url, sessions.now());
    let build = |who: SessionRef| {
        let mut send = Send::replay(
            Message::Request {
                request: Box::new(request.clone()),
                body: None,
            },
            planned.url.destination.clone(),
            None,
        );
        send.origin = probe.origin;
        send.kind = if probe.job.is_some() {
            WorkKind::Job
        } else {
            WorkKind::Send
        };
        LABEL.clone_into(&mut send.label);
        send.job = probe.job;
        send.tags.clone_from(&probe.tags);
        send.keep_answer = true;
        send.follow = 0;
        // bn-k64x: a probe reports the state; it never logs in or pauses.
        SessionRequest::new(send, Some(who)).with_options(super::SendOptions::default().probe())
    };
    // Both admitted before either is written: a refusal spends nothing
    // (a dropped prepared send gives its unit back). Each step is boxed, so
    // this future stays small for its callers (`clippy::large_futures`).
    let as_session = Box::pin(sender.prepare(cx, build(SessionRef::Named(planned.name.clone()))))
        .await
        .map_err(|e| CommandError::from(&e.error))?;
    let as_anon = Box::pin(sender.prepare(cx, build(SessionRef::Anon)))
        .await
        .map_err(|e| CommandError::from(&e.error))?;
    let session_sent = Box::pin(sender.send_prepared(cx, as_session)).await;
    let anon_sent = Box::pin(sender.send_prepared(cx, as_anon)).await;
    sender.committed().await;
    for result in [&session_sent, &anon_sent] {
        if let Err(error) = result
            && error.blocked().is_none()
            && CommandError::from(error).class() == teapot_api::registry::ErrorClass::Refused
        {
            return Err(CommandError::from(error));
        }
    }

    Ok(report(
        sessions,
        &planned,
        probe.infer,
        &session_sent,
        &anon_sent,
    ))
}

/// The check's answer from the two sends (module docs, "The check").
fn report(
    sessions: &Sessions,
    planned: &Planned,
    infer_asked: bool,
    session_sent: &Result<SessionSent, SessionSendError>,
    anon_sent: &Result<SessionSent, SessionSendError>,
) -> SessionCheck {
    let mine = probed(session_sent);
    let anon = probed(anon_sent);
    let mut out = empty_check(planned, LoggedOutEvents::default(), false);
    out.units = u64::from(session_sent.is_ok()) + u64::from(anon_sent.is_ok());
    out.rule = rule_text(sessions, &planned.name);
    out.session_flow = mine.flow.map(|f| f.0);
    out.session_status = mine.status;
    out.anon_flow = anon.flow.map(|f| f.0);
    out.anon_status = anon.status;
    out.blocked = mine.blocked.clone().or_else(|| anon.blocked.clone());
    let matched = session_sent
        .as_ref()
        .ok()
        .and_then(|s| s.logged_out.as_ref())
        .map(|l| l.rule.clone());
    let usable = planned.rule.as_ref().and_then(|c| c.as_ref().as_ref().ok());
    let (state, reason) = match (&planned.rule, usable) {
        _ if mine.blocked.is_some() => ("unknown", Some("blocked")),
        _ if mine.failed.is_some() => ("unknown", Some("probe-failed")),
        (None, _) => ("unknown", Some("no-rule")),
        (Some(_), None) => ("unknown", Some("rule-invalid")),
        (Some(_), Some(_)) if matched.is_some() => ("logged-out", None),
        (Some(_), Some(_)) => ("logged-in", None),
    };
    out.state = Some(state.to_owned());
    out.reason = reason.map(str::to_owned);
    out.matched = matched;
    if let (Some(rule), Some((response, body, has_body))) = (usable, &anon.answer)
        && anon.blocked.is_none()
    {
        out.rule_matches_anon = Some(rule.matches_at(
            response,
            Some(RequestAt::get(&planned.url_text)),
            body,
            *has_body,
        ));
    }
    if infer_asked || usable.is_none() {
        propose(&mut out, &planned.url_text, &mine, &anon);
    }
    if let Some(Err(error)) = planned.rule.as_deref() {
        let head = format!("the rule cannot be used: {error}");
        out.why = Some(
            out.why
                .take()
                .map_or_else(|| head.clone(), |why| format!("{head}; {why}")),
        );
    }
    let seen = events(sessions, &planned.name);
    out.logged_out_events = seen.count;
    out.last_logged_out = seen.last_at.map(time_text);
    out
}

/// Compares the two answers and puts the proposed rule, or why there is
/// none, in `out`.
fn propose(out: &mut SessionCheck, url: &str, mine: &Probed, anon: &Probed) {
    {
        let proposal = match (&mine.answer, &anon.answer) {
            _ if mine.blocked.is_some() || anon.blocked.is_some() => {
                Err("a challenge blocked a probe, so there is nothing to compare".to_owned())
            }
            (Some((s, sb, sh)), Some((a, ab, ah))) => {
                let inferred = infer(
                    Answer {
                        response: s,
                        body: sb,
                        has_body: *sh,
                    },
                    Answer {
                        response: a,
                        body: ab,
                        has_body: *ah,
                    },
                    Some(url),
                );
                out.body_similarity = Some(inferred.compared.body_similarity);
                inferred.proposal
            }
            _ => Err(format!(
                "a probe failed, so there is nothing to compare: {}",
                mine.failed
                    .as_deref()
                    .or(anon.failed.as_deref())
                    .unwrap_or("no answer")
            )),
        };
        match proposal {
            Ok(p) => {
                out.proposed = Some(p.rule.text().to_owned());
                out.proposed_basis = Some(p.basis.as_str().to_owned());
                out.why = Some(p.why);
            }
            Err(why) => out.why = Some(why),
        }
    }
}

#[cfg(test)]
mod tests;
