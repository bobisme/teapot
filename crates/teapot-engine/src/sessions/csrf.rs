//! CSRF tokens per session.
//!
//! Plan 4, 6.5, 9.3: responses sent with a session
//! update its latest value per token name (`teapot_core::session::csrf`);
//! an outgoing request that carries an older value gets the latest,
//! recorded as an edit of the flow. A tracked token with no value seen yet:
//! GET the source page once (one unit, same session) before sending.
//!
//! # Learning
//!
//! Every response to a send with a named session, on every hop, is read
//! for tokens ([`teapot_core::session::csrf::discover`]: headers,
//! `Set-Cookie`, and the body decoded from its content coding, at most
//! `MAX_SCAN_BYTES`) through the replay client's `HopSession::learn_body`.
//! A response is learned from only when its destination matches the
//! session's origins (`Session::sends_credentials_to`): a page on another
//! host cannot plant a token. What is learned is the latest value per key
//! with its source page, fresh. The session stage learns the same way from
//! a job listener's response heads (headers and cookies; the stage has no
//! body there).
//!
//! # Substitution
//!
//! Inside the same per-hop hook that applies cookies and headers
//! (`HopSession::apply_hop`), so every redirect hop is asked again: when the
//! hop's destination matches the session's origins, each token the request
//! already carries (form field, header, JSON leaf, query) whose key has a
//! fresh value gets that value; the request's own value is replaced only
//! there, a token is never added, a raw send is never touched (it is
//! refused with a session anyway). When the destination is outside the
//! origins nothing is substituted, the names the request carries are
//! reported as withheld (`session-origin`, with the extra headers), and a
//! value this send put in on an earlier hop (a 307 that keeps the body) is
//! put back to what the request had. Each replacement tags the hop's flow
//! `csrf:<location>:<name>` (the edit record: `flows show` lists it; never
//! the value), and the send's result lists it ([`CsrfReport::refreshed`]).
//!
//! A name the caller set itself in this send is left alone: the macro
//! runner (bn-3v8u) puts the names its step set from macro variables in
//! `SendOptions::set_by_caller`, and tracking neither replaces nor fetches
//! for them (matched without case).
//!
//! # Single use, and one send at a time
//!
//! teapot cannot tell a reusable token from a single-use one by looking at
//! a page, so every value is treated as single-use: handing it to a send
//! marks it spent, and only a response that gives a value again (the same
//! or a new one) makes it fresh. Sends of one session that carry a token
//! (after the caller's names are left out, to a destination in the
//! session's origins) take the session's turn, one at a time, from before
//! the source fetch until the send's last hop is read
//! (`SessionSend::prepare` to `send_prepared`, or the whole of
//! `send_times`). So N parallel state-changing sends on one session do not
//! share a value: each gets the value the previous one's response left, or
//! fetches the source page for a fresh one, and all N succeed against a
//! site that rotates one token per session (the testbed). Other traffic of
//! the session that renders a page meanwhile (a crawl) can still make the
//! value in flight stale on such a site; that is the site's rule.
//!
//! # The source fetch
//!
//! When a send that takes the turn carries a key with no fresh value, one
//! `GET` of the source page goes first, as the same session, through the
//! same sender (scope, pass, window, units, origin rule all apply), tagged
//! `csrf-source`, at most once per send and never recursively (the fetch
//! itself never fetches). The page: the token's recorded source URL, else
//! the request's `Referer` when it has the request's own origin, else none
//! and the result says `csrf: unknown-source`. In a job the fetch is
//! admitted through `JobRef::admit` first (`SendOptions::job`), settled as
//! sent or refused like any request. When the fetch is refused, fails, or
//! gives no fresh value, the original request is still sent as it is and
//! the result says `csrf: not-refreshed` (lead default: refusing would
//! break replays of requests that need no token).
//!
//! # Persistence
//!
//! Tokens are session state: they are written to the session row
//! (`sessions.csrf`, bounded by `MAX_CSRF_TOKENS`) behind the send path,
//! with the learned cookies, so a crawl that resumes after an engine
//! restart has them (lead default).
//!
//! Owner: bn-1143 (M4, notes/m4-layout.md).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Mutex, PoisonError};

use asupersync::Cx;
use asupersync::sync::OwnedMutexGuard;
use serde::Serialize;
use teapot_api::registry::{CommandError, Exit};
use teapot_core::decode::{Limits as DecodeLimits, decode_body};
use teapot_core::flow::{
    Destination, FlowId, Headers, HttpVersion, Request, RequestLine, Response, Scheme, Timing,
    WireBytes,
};
use teapot_core::html::Url;
use teapot_core::session::csrf::{self as core, Carried, MAX_SCAN_BYTES, MAX_URL_LEN, Replaced};
use teapot_core::session::{Secret, SessionName, SessionRef};

use super::registry::{self, Sessions};
use super::{SessionRequest, SessionSend};
use crate::jobs::{HostKey, RequestTarget};
use crate::replay::{Message, Send};
use crate::upstream::dial::Dial;
use crate::upstream::resolve::Resolve;

/// `csrf: unknown-source`: a token needed a fresh value and there was no
/// page to fetch it from; the request went as it was.
pub const UNKNOWN_SOURCE: &str = "unknown-source";
/// `csrf: not-refreshed`: the source fetch was refused, failed or gave no
/// fresh value; the request went as it was.
pub const NOT_REFRESHED: &str = "not-refreshed";
/// The tag on the flow of a source fetch.
pub const SOURCE_TAG: &str = "csrf-source";

/// Longest label of a source fetch on the stop path.
const MAX_LABEL: usize = 200;

/// One token replaced in a send: its name and where it sat, never the
/// value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CsrfEdit {
    /// The name as the request wrote it.
    pub name: String,
    /// `form`, `header`, `json` or `query`.
    pub location: &'static str,
}

/// What CSRF tracking did in one send (module docs).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct CsrfReport {
    /// Tokens replaced, over every hop, in order.
    pub refreshed: Vec<CsrfEdit>,
    /// The source page fetched first, if one was.
    pub fetched: Option<FlowId>,
    /// [`UNKNOWN_SOURCE`] or [`NOT_REFRESHED`] when a token could not be
    /// refreshed; `None` otherwise.
    pub note: Option<&'static str>,
    /// Tokens learned from the send's responses.
    pub learned: usize,
}

/// The CSRF part of one send's session hook.
pub(super) struct PerSend {
    /// Names the caller set (lower case): left alone.
    skip: BTreeSet<String>,
    /// `(ours, theirs)`: each value this send put in, with what the request
    /// had there, to put back on a hop outside the origins.
    handed: Mutex<Vec<(Secret, Secret)>>,
    report: Mutex<CsrfReport>,
}

impl PerSend {
    pub(super) fn new(set_by_caller: &BTreeSet<String>) -> Self {
        Self {
            skip: set_by_caller
                .iter()
                .map(|n| n.to_ascii_lowercase())
                .collect(),
            handed: Mutex::default(),
            report: Mutex::default(),
        }
    }

    fn skips(&self, carried: &Carried) -> bool {
        self.skip.contains(&carried.name.to_ascii_lowercase())
    }

    /// Counts `stored` tokens learned.
    pub(super) fn learned(&self, stored: usize) {
        if stored > 0 {
            self.report
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .learned += stored;
        }
    }

    /// What it did so far.
    pub(super) fn report(&self) -> CsrfReport {
        self.report
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

/// True when `name` may send its tokens to `destination` (the origin rule).
fn allowed(sessions: &Sessions, name: &SessionName, destination: &Destination) -> bool {
    let scheme = registry::scheme_word(destination.scheme);
    let host = registry::origin_host(destination);
    sessions
        .with(name, |s| {
            s.sends_credentials_to(scheme, &host, destination.port)
        })
        .unwrap_or(false)
}

/// The substitution for one hop (module docs, "Substitution"): edits
/// `request` and `body`, adds the names withheld by the origin rule to
/// `withheld`, and returns the hop's tags.
pub(super) fn apply(
    sessions: &Sessions,
    name: &SessionName,
    per: &PerSend,
    request: &mut Request,
    body: &mut Option<Vec<u8>>,
    destination: &Destination,
    withheld: &mut Vec<String>,
) -> Vec<String> {
    let carried: Vec<Carried> = core::carried(request, body.as_deref())
        .into_iter()
        .filter(|c| !per.skips(c))
        .collect();
    if carried.is_empty() {
        return Vec::new();
    }
    if !allowed(sessions, name, destination) {
        withheld.extend(carried.iter().map(|c| c.name.clone()));
        let handed = per
            .handed
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        if !handed.is_empty() {
            core::substitute(request, body, |c, current| {
                if per.skips(c) {
                    return None;
                }
                handed
                    .iter()
                    .find(|(ours, _)| ours == current)
                    .map(|(_, theirs)| theirs.clone())
            });
        }
        return Vec::new();
    }
    let keys = core::keys(&carried);
    let values: BTreeMap<String, Secret> = sessions
        .csrf(name, |session, _| {
            let taken: BTreeMap<String, Secret> = keys
                .iter()
                .filter_map(|k| session.csrf.take(k).map(|v| (k.clone(), v)))
                .collect();
            let changed = !taken.is_empty();
            (taken, changed)
        })
        .unwrap_or_default();
    if values.is_empty() {
        return Vec::new();
    }
    let mut handed = Vec::new();
    let replaced = core::substitute(request, body, |c, current| {
        if per.skips(c) {
            return None;
        }
        let value = values.get(&c.key)?;
        handed.push((value.clone(), current.clone()));
        Some(value.clone())
    });
    per.handed
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .extend(handed);
    let mut report = per.report.lock().unwrap_or_else(PoisonError::into_inner);
    report.refreshed.extend(replaced.iter().map(|r| CsrfEdit {
        name: r.name.clone(),
        location: r.location.as_str(),
    }));
    drop(report);
    replaced.iter().map(Replaced::tag).collect()
}

/// The URL of the page `request` asked for at `destination`.
pub(crate) fn page_url(request: &Request, destination: &Destination) -> Option<Url> {
    let target = String::from_utf8_lossy(registry::target_of(request));
    let lower = target.get(..8).map_or_default(str::to_ascii_lowercase);
    if lower.starts_with("http://") || lower.starts_with("https://") {
        return Url::parse(&target).ok();
    }
    let path = if target.starts_with('/') {
        target.as_ref()
    } else {
        "/"
    };
    Url::parse(&format!(
        "{}://{}:{}{path}",
        registry::scheme_word(destination.scheme),
        registry::origin_host(destination),
        destination.port
    ))
    .ok()
}

/// `body` decoded from its content coding, at most `MAX_SCAN_BYTES`; empty
/// when it cannot be decoded (the headers are still read).
pub(crate) fn decoded<'a>(headers: &Headers, body: &'a [u8]) -> std::borrow::Cow<'a, [u8]> {
    if headers.get(b"content-encoding").is_none() {
        return std::borrow::Cow::Borrowed(body.get(..MAX_SCAN_BYTES).unwrap_or(body));
    }
    let limits = DecodeLimits {
        max_output: MAX_SCAN_BYTES,
        max_input: body.len().min(4 * MAX_SCAN_BYTES),
        ..DecodeLimits::default()
    };
    decode_body(headers, body, &limits).map_or(std::borrow::Cow::Borrowed(&[][..]), |d| {
        std::borrow::Cow::Owned(d.data)
    })
}

/// Learns the tokens of `response` (head, and `body` as read) to `request`
/// at `destination` into `name` (module docs, "Learning"). Returns how many
/// were stored.
pub(crate) fn learn(
    sessions: &Sessions,
    name: &SessionName,
    request: &Request,
    response: &Response,
    body: &[u8],
    destination: &Destination,
) -> usize {
    if !allowed(sessions, name, destination) {
        return 0;
    }
    let Some(url) = page_url(request, destination) else {
        return 0;
    };
    let body = decoded(&response.headers, body);
    let found = core::discover(&url, &response.headers, &body);
    if found.tokens.is_empty() {
        return 0;
    }
    sessions
        .csrf(name, |session, now| {
            let report = session.csrf.learn(&found, &url, now);
            (report.stored, report.stored > 0)
        })
        .unwrap_or(0)
}

/// A session's turn, held by a send that carries a token (module docs).
/// Held, never read: dropping it ends the turn.
pub(super) struct Turn {
    _guard: OwnedMutexGuard<()>,
}

impl std::fmt::Debug for Turn {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Turn")
    }
}

/// What happened before a send ([`before`]): the turn it holds, the source
/// fetch, the note.
#[derive(Debug, Default)]
pub(super) struct Before {
    /// Held until the send was read; never read itself.
    pub(super) _turn: Option<Turn>,
    pub(super) fetched: Option<FlowId>,
    pub(super) note: Option<&'static str>,
}

impl Before {
    /// The report of a send: the hook's part with this one's.
    pub(super) fn report(&self, per: Option<&PerSend>) -> CsrfReport {
        let mut report = per.map_or_default(PerSend::report);
        report.fetched = self.fetched;
        report.note = self.note;
        report
    }
}

/// `Referer` of `request` when it is a page of `destination`'s own origin.
fn referer(request: &Request, destination: &Destination) -> Option<Url> {
    let value = request.headers.get(b"referer")?;
    if value.len() > MAX_URL_LEN {
        return None;
    }
    let url = Url::parse(std::str::from_utf8(value).ok()?.trim()).ok()?;
    let host = url.host_str()?;
    let host = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host);
    let same = url.scheme() == registry::scheme_word(destination.scheme)
        && host.eq_ignore_ascii_case(destination.host.trim_end_matches('.'))
        && url.port_or_known_default() == Some(destination.port);
    same.then_some(url)
}

/// Where a URL's request goes.
fn destination_of(url: &Url) -> Option<Destination> {
    let scheme = match url.scheme() {
        "http" => Scheme::Http,
        "https" => Scheme::Https,
        _ => return None,
    };
    let host = url.host_str()?;
    let host = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host);
    Some(Destination {
        scheme,
        host: host.to_owned(),
        port: url.port_or_known_default()?,
    })
}

/// The `GET` of `url`, with the original request's `User-Agent`.
pub(crate) fn source_request(url: &Url, original: &Request, now: time::OffsetDateTime) -> Request {
    let mut target = url.path().to_owned();
    if let Some(query) = url.query() {
        target.push('?');
        target.push_str(query);
    }
    let host = url.host_str().unwrap_or_default();
    let authority = url
        .port()
        .map_or_else(|| host.to_owned(), |port| format!("{host}:{port}"));
    let mut headers = Headers::default();
    headers.push("Host", authority);
    if let Some(agent) = original.headers.get(b"user-agent") {
        headers.push("User-Agent", agent.to_vec());
    }
    headers.push("Accept", "text/html,application/xhtml+xml,*/*;q=0.8");
    Request {
        line: Some(RequestLine {
            method: WireBytes::from("GET"),
            target: WireBytes::from(target.as_str()),
            version: HttpVersion::Http11,
        }),
        headers,
        body: None,
        trailers: None,
        raw_head: WireBytes(Vec::new()),
        anomalies: Vec::new(),
        timing: Timing::starting(now),
    }
}

/// The step before a send (module docs, "One send at a time" and "The
/// source fetch"): takes the session's turn when the request carries a
/// token for a destination in the session's origins, and fetches the
/// source page when a token has no fresh value.
pub(super) async fn before<R: Resolve + 'static, D: Dial>(
    sender: &SessionSend<R, D>,
    cx: &Cx,
    request: &SessionRequest,
) -> Before {
    if !allows_source_fetch(&request.options) {
        return Before::default();
    }
    let Some(SessionRef::Named(name)) = &request.session else {
        return Before::default();
    };
    let Message::Request { request: req, body } = &request.send.message else {
        return Before::default();
    };
    let per = PerSend::new(&request.options.set_by_caller);
    let carried: Vec<Carried> = core::carried(req, body.as_deref())
        .into_iter()
        .filter(|c| !per.skips(c))
        .collect();
    let sessions = sender.sessions();
    let destination = &request.send.destination;
    if carried.is_empty() || !allowed(sessions, name, destination) {
        return Before::default();
    }
    // bn-tte3: a sender with a deadline waits for the turn until it at
    // most; then nothing is fetched, and the send is refused before a dial
    // (its ticket is past the deadline).
    let Some(locked) = sender
        .by_deadline(OwnedMutexGuard::lock(sessions.csrf_turn(name), cx))
        .await
    else {
        return Before::default();
    };
    let turn = locked.ok().map(|guard| Turn { _guard: guard });
    let keys = core::keys(&carried);
    let (missing, page) = sessions
        .with(name, |s| {
            let missing: Vec<String> = keys
                .iter()
                .filter(|k| s.csrf.fresh(k).is_none())
                .cloned()
                .collect();
            let page = missing
                .iter()
                .find_map(|k| s.csrf.source_page(k))
                .map(str::to_owned);
            (missing, page)
        })
        .unwrap_or_default();
    if missing.is_empty() {
        return Before {
            _turn: turn,
            ..Before::default()
        };
    }
    let source = page
        .and_then(|p| Url::parse(&p).ok())
        .or_else(|| referer(req, destination));
    let Some(source) = source else {
        return Before {
            _turn: turn,
            note: Some(UNKNOWN_SOURCE),
            ..Before::default()
        };
    };
    let fetched = fetch(sender, cx, request, req, &source).await;
    let still = sessions
        .with(name, |s| missing.iter().any(|k| s.csrf.fresh(k).is_none()))
        .unwrap_or(true);
    Before {
        _turn: turn,
        fetched,
        note: still.then_some(NOT_REFRESHED),
    }
}

const fn allows_source_fetch(options: &super::SendOptions) -> bool {
    !options.single_request
}

/// One `GET` of `source` as the original send's session, admitted in its
/// job when it has one. The flow, when one was recorded.
async fn fetch<R: Resolve + 'static, D: Dial>(
    sender: &SessionSend<R, D>,
    cx: &Cx,
    original: &SessionRequest,
    req: &Request,
    source: &Url,
) -> Option<FlowId> {
    let destination = destination_of(source)?;
    let request = source_request(source, req, sender.sessions().now());
    let mut send = Send::replay(
        Message::Request {
            request: Box::new(request),
            body: None,
        },
        destination.clone(),
        original.send.parent,
    );
    send.origin = original.send.origin;
    send.kind = original.send.kind;
    if matches!(
        &original.send.units,
        crate::allocator::UnitSource::Reserved(_)
    ) {
        send.units.clone_from(&original.send.units);
    }
    let label = format!("CSRF source page for {}", original.send.label);
    send.label = label.chars().take(MAX_LABEL).collect();
    send.job = original.send.job;
    send.units = original.send.units.clone();
    // A standalone referenced send's source fetch is still work of that
    // run member. If this fetch discovers the session is logged out, only
    // its login-turn winner may create the separate relogin job in the run.
    send.run.clone_from(&original.send.run);
    // Keep the original operation tags. In particular, a referenced send's
    // CSRF source request uses that member's dedicated units, so its flow
    // must retain `send-ref:REF` for lookup's used-unit accounting.
    send.tags.clone_from(&original.send.tags);
    send.tags.push(SOURCE_TAG.to_owned());
    // bn-29t8: the caller holds its admission's limiter slot on its own host
    // for the whole send; a second turn there could wait forever (a timing
    // hold queued on the host drains that slot and holds every new turn
    // meanwhile). Only a fetch to that same host borrows it; a source page
    // on another host takes its ordinary turn there.
    let outer = &original.send.destination;
    let outer = HostKey::new(registry::scheme_word(outer.scheme), &outer.host, outer.port);
    let nested = original
        .options
        .job
        .as_ref()
        .map(|j| j.0.nested_for_host(&outer));
    let job = nested.as_ref();
    let admission = match job {
        Some(job) => {
            let target = RequestTarget::new(
                registry::scheme_word(destination.scheme),
                destination.host.clone(),
                destination.port,
            );
            // bn-tte3: bounded by the sender's deadline, as the turn is.
            let admitted = sender
                .by_deadline(job.admit(cx, send.label.clone(), &target))
                .await?;
            match admitted {
                Ok(admission) => Some(admission),
                Err(not) => {
                    // The job ended, or stopped work on this host: no
                    // fetch, the request goes as it is (not-refreshed).
                    tracing::info!(
                        ended = not.ended().is_some(),
                        "csrf: the source page fetch was not admitted in the job"
                    );
                    return None;
                }
            }
        }
        None => None,
    };
    match sender
        .send_plain(cx, SessionRequest::new(send, original.session.clone()))
        .await
    {
        Ok(answer) => {
            if let Some(admission) = admission {
                admission.sent();
            }
            answer.replayed.hops.first().and_then(|h| h.flow)
        }
        Err(error) => {
            let command = CommandError::from(&error);
            if let Some(admission) = admission {
                if command.exit() == Exit::Refused {
                    admission.refused(command.reason(), source.as_str());
                } else {
                    drop(admission);
                    if let Some(job) = job {
                        job.error();
                    }
                }
            }
            tracing::info!(reason = %command.reason(), "csrf: the source page was not fetched; the request goes as it is");
            None
        }
    }
}

#[cfg(test)]
mod single_request_tests {
    use super::*;

    #[test]
    fn single_request_policy_forbids_a_csrf_source_fetch() {
        let options = super::super::SendOptions::default().single_request();
        assert!(!allows_source_fetch(&options));
    }
}
