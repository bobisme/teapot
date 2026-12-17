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
//! A login or relogin that completes (the session's login generation moves,
//! `login.rs`) marks every token of the session spent (bn-20g8): apps rotate
//! tokens at sign-in, so a value learned from the sign-in form is stale. The
//! next send that needs one fetches its source page first. A response read
//! after the login still makes a token fresh. No token is learned from an
//! answer the session's logged-out rule judges logged out (a sign-in page
//! carries its own token); it stays spent. Every send also notes the login
//! generation it went with (a retry keeps its first send's), and learns
//! tokens only while the session is still at it, so a slow answer read after
//! a login teaches nothing. The check and the storing are one registry
//! operation (`Sessions::learn_csrf_if_generation`, the only way a token is
//! learned), and a login's generation bump and the spending of every token
//! are one too (`Sessions::login_completed`). An answer of a session removed
//! and made again is not learned either. A job listener notes the session's
//! life and generation as a `login-gen:<life>:<n>` tag. Credentials written
//! from outside the engine (`sessions capture` over a session, an import) are
//! a new life as well, whatever their bytes: the command writes the row with
//! its login generation moved on (`teapot_store::sessions::save_new_life`),
//! and the engine, rereading it, spends every token and refuses learning that
//! was on its way.
//!
//! # The source fetch
//!
//! When a send that takes the turn carries a key with no fresh value, one
//! `GET` of the source page goes first, as the same session, through the
//! same sender (scope, pass, window, units, origin rule all apply), tagged
//! `csrf-source`, at most once per send and never recursively (the fetch
//! itself never fetches). The page: the token's recorded source URL, else
//! the request's `Referer` when it has the request's own origin, else none
//! and the result says `csrf: unknown-source`. A recorded source that is the
//! sign-in form page of the session's login macro (a `GET` step before its
//! first state-changing step, same origin and path) is not used when the
//! request has a `Referer` of its own origin on another page (bn-1898): that
//! page carried the form being submitted and is signed in, while an app may
//! show the sign-in form, with a sign-in token, to a signed-in session. With
//! no such `Referer` the sign-in page is fetched and the result says
//! `reason: sign-in-source`. In a job the fetch is
//! admitted through `JobRef::admit` first (`SendOptions::job`), settled as
//! sent or refused like any request. When the fetch is refused, fails, or
//! gives no fresh value, the original request is still sent as it is and
//! the result says `csrf: not-refreshed` (lead default: refusing would
//! break replays of requests that need no token).
//!
//! # Lock order (bn-30ze)
//!
//! In a job the caller holds its limiter slot on the send's own host for
//! the whole send, and every sender of the session that carries a token
//! waits for the session's turn while holding its slot. So the turn must
//! never be held while waiting for a limiter turn: a holder waiting for a
//! turn on host B, while the senders holding B's slots wait for the turn,
//! would wait for ever. The order is: limiter slots first, the session's
//! turn after.
//!
//! - A source page on the send's own host borrows the caller's slot (no
//!   turn, no wait; `JobRef::nested_for_host`).
//! - A source page on another host takes its ordinary turn there (never a
//!   bypass), but only a turn free at once while the session's turn is held
//!   (`JobRef::admit_within` with no wait). When none is free, the send lets
//!   the session's turn go, waits for the source host's turn without it
//!   (at most `NESTED_WAIT`: it still holds its own slot), takes the
//!   session's turn again, and looks again: a value may have come
//!   meanwhile, so the fetch may not be needed any more (the turn taken for
//!   it is given back). It lets the turn go at most once per send; if the
//!   source host changed meanwhile and its turn is not free, or the wait
//!   ran out, the request goes as it is (`not-refreshed`,
//!   `turn-wait-expired`).
//! - The source fetch runs no follow-up while the turn is held: it is sent
//!   as a probe (`SendOptions::probe`), so a logged-out answer starts no
//!   login, no retry and no challenge action there. A login waits for the
//!   login turn and for limiter turns, and its own steps may carry a CSRF
//!   token and so take this turn: under the turn it could wait for ever.
//!   A logged-out source answer (`source-logged-out`) makes the send let
//!   the turn go (the fetch's admission is settled already), run the
//!   relogin outside the turn under the same rules as any relogin (in the
//!   caller's job, its steps through `JobRef::nested_for_host`, so a step
//!   on another host waits at most `NESTED_WAIT`), then take the turn again
//!   and look again (the source page, the tokens) before one more fetch. It
//!   does so at most once per send: when the login did not allow a retry,
//!   or the second answer is logged out too, the request goes as it is
//!   (`not-refreshed`, with the reason).
//! - The turn is not re-entrant. The registry records which task holds it,
//!   and a task that asks for a turn it holds is a bug: a debug build
//!   panics, a release build sends without the turn and without a fetch
//!   (`not-refreshed`, `csrf-turn-held`) rather than wait for itself.
//!
//! # Persistence
//!
//! Tokens are session state: they are written to the session row
//! (`sessions.csrf`, bounded by `MAX_CSRF_TOKENS`) behind the send path,
//! with the learned cookies, so a crawl that resumes after an engine
//! restart has them (lead default).
//!
//! Owner: bn-1143 (M4, notes/m4-layout.md).

use std::collections::BTreeMap;
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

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

use super::logged_out::LoggedOut;
use super::login::{Handled, Seen};
use super::registry::{self, Sessions};
use super::sender::{host_of, work_of};
use super::{SessionRequest, SessionSend};
use crate::jobs::lanes::TURN_WAIT_EXPIRED;
use crate::jobs::{Admission, AdmitError, HostKey, JobRef, RequestTarget};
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
/// bn-30ze: why a token was not refreshed: the source page's answer was
/// logged out (the session's logged-out rule), and the relogin did not
/// allow a retry, or the page was logged out again after it.
pub const SOURCE_LOGGED_OUT: &str = "source-logged-out";
/// bn-30ze: why a token was not refreshed: the send's own task held the
/// session's turn already (a bug; module docs, "Lock order").
pub const TURN_HELD: &str = "csrf-turn-held";
/// bn-1898: the sign-in page was fetched as the token's source.
///
/// The token's source page is a sign-in form page of the session's login
/// macro, and the request names no signed-in page to refresh from (no
/// `Referer` of the request's own origin, other than the sign-in page). On an app that shows the form when signed in
/// that gives a sign-in token, and the send can still be refused. Set with
/// no `note` when the fetch gave a value, with `not-refreshed` when not.
pub const SIGN_IN_SOURCE: &str = "sign-in-source";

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
    /// bn-30ze: with [`NOT_REFRESHED`], why, when it is known:
    /// [`SOURCE_LOGGED_OUT`], `turn-wait-expired` or [`TURN_HELD`].
    pub reason: Option<&'static str>,
    /// bn-30ze: what the relogin after a logged-out source answer did (the
    /// login's action word: `re-logged-in`, `login-shared`, `login-failed`,
    /// `login-stopped`, `paused`), when there was one.
    pub relogin: Option<&'static str>,
    /// Tokens learned from the send's responses.
    pub learned: usize,
}

/// The CSRF part of one send's session hook.
pub(super) struct PerSend {
    /// The fields the caller set: left alone.
    skip: core::CallerSet,
    /// `(ours, theirs)`: each value this send put in, with what the request
    /// had there, to put back on a hop outside the origins.
    handed: Mutex<Vec<(Secret, Secret)>>,
    report: Mutex<CsrfReport>,
}

impl PerSend {
    pub(super) fn new(set_by_caller: &core::CallerSet) -> Self {
        Self {
            skip: set_by_caller.clone(),
            handed: Mutex::default(),
            report: Mutex::default(),
        }
    }

    /// bn-2maao: `index` is which occurrence of its name at its location
    /// `carried` is ([`core::indexed`]).
    fn skips(&self, carried: &Carried, index: usize) -> bool {
        self.skip.skips(carried, index)
    }

    /// The occurrences of `request` and `body` the caller did not set.
    fn tracked(&self, request: &Request, body: Option<&[u8]>) -> Vec<Carried> {
        core::indexed(core::carried(request, body))
            .into_iter()
            .filter(|(c, index)| !self.skips(c, *index))
            .map(|(c, _)| c)
            .collect()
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
    let carried: Vec<Carried> = per.tracked(request, body.as_deref());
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
            core::substitute_indexed(request, body, |c, index, current| {
                if per.skips(c, index) {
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
    let replaced = core::substitute_indexed(request, body, |c, index, current| {
        if per.skips(c, index) {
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
    at: registry::Stamp,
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
    // bn-20g8: the generation check and the storing are one registry
    // operation: nothing else writes a learned token.
    sessions
        .learn_csrf_if_generation(name, at, |session, now| {
            let report = session.csrf.learn(&found, &url, now);
            (report.stored, report.stored > 0)
        })
        .unwrap_or(0)
}

/// A session's turn, held by a send that carries a token (module docs).
/// Held, never read: dropping it ends the turn (and its holder's record).
pub(super) struct Turn {
    sessions: Sessions,
    name: SessionName,
    _guard: OwnedMutexGuard<()>,
}

impl Drop for Turn {
    fn drop(&mut self) {
        // Before the guard (a field) lets the turn go.
        self.sessions.csrf_turn_held_by(&self.name, None);
    }
}

/// bn-30ze: true when the task of `cx` holds `name`'s turn already: taking
/// it again would wait for itself (module docs, "Lock order").
///
/// It assumes one send per task: no task drives two sends that take a
/// session's CSRF turn at once (joined or polled side by side), else the
/// second would be taken for a re-entry. The race polls many sends in one
/// task, but they are `single_request` and never take the turn.
fn turn_reentered(sessions: &Sessions, name: &SessionName, cx: &Cx) -> bool {
    let held = sessions.csrf_turn_holder(name) == Some(cx.task_id());
    debug_assert!(
        !held,
        "bn-30ze: a task asked for the CSRF turn of session {name} that it holds"
    );
    held
}

/// Takes `name`'s turn and records the task that holds it: `Some(None)`
/// when the wait was cancelled (the send goes on; its stop comes on the
/// send path). bn-tte3: a sender with a deadline waits until it at most:
/// `None` then, and the send is refused before a dial (its ticket is past
/// the deadline). Every taking of the turn goes through here, the first and
/// the one after a back-off or a relogin.
async fn take_turn<R: Resolve + 'static, D: Dial>(
    sender: &SessionSend<R, D>,
    name: &SessionName,
    cx: &Cx,
) -> Option<Option<Turn>> {
    let sessions = sender.sessions();
    let locked = sender
        .by_deadline(OwnedMutexGuard::lock(sessions.csrf_turn(name), cx))
        .await?;
    Some(locked.ok().map(|guard| {
        sessions.csrf_turn_held_by(name, Some(cx.task_id()));
        Turn {
            sessions: sessions.clone(),
            name: name.clone(),
            _guard: guard,
        }
    }))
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
    pub(super) reason: Option<&'static str>,
    pub(super) relogin: Option<&'static str>,
    /// bn-e3up: requests the source fetches and relogins wrote (hops, login
    /// steps): a lower bound, 0 when nothing was written.
    pub(super) helper_writes: u32,
}

impl Before {
    /// The report of a send: the hook's part with this one's.
    pub(super) fn report(&self, per: Option<&PerSend>) -> CsrfReport {
        let mut report = per.map_or_default(PerSend::report);
        report.fetched = self.fetched;
        report.note = self.note;
        report.reason = self.reason;
        report.relogin = self.relogin;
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
#[allow(
    clippy::too_many_lines,
    reason = "one loop: turn, fetch, relogin outside it, look again; every exit counts its helper writes"
)]
pub(super) async fn before<R: Resolve + 'static, D: Dial>(
    sender: &SessionSend<R, D>,
    cx: &Cx,
    request: &SessionRequest,
) -> Before {
    let sessions = sender.sessions();
    let Some((name, req, keys)) = tracked(sessions, request) else {
        return Before::default();
    };
    let destination = &request.send.destination;
    // bn-30ze: the lock order (module docs): a turn of the limiter is never
    // waited for, and no login is run, while the session's turn is held.
    let mut early: Option<(HostKey, Admission)> = None;
    let mut backed_off = false;
    let mut gave_up = false;
    let mut fetched = None;
    let mut reason = None;
    let mut relogin = None;
    let mut writes: u32 = 0;
    loop {
        if turn_reentered(sessions, name, cx) {
            return Before {
                note: Some(NOT_REFRESHED),
                reason: Some(TURN_HELD),
                helper_writes: writes,
                ..Before::default()
            };
        }
        let Some(turn) = take_turn(sender, name, cx).await else {
            // bn-tte3: the deadline came first: nothing (more) is fetched.
            return Before {
                fetched,
                relogin,
                helper_writes: writes,
                ..Before::default()
            };
        };
        let (missing, page) = missing_and_page(sessions, name, &keys);
        if missing.is_empty() {
            // A turn taken early for a fetch not needed now is given back
            // when `early` drops.
            return Before {
                _turn: turn,
                fetched,
                relogin,
                helper_writes: writes,
                ..Before::default()
            };
        }
        let recorded = page.and_then(|p| Url::parse(&p).ok());
        // bn-1898: a token learned from the sign-in form records that form.
        // After the login spent it, the sign-in page may give another
        // sign-in token; the page that carried the form being submitted (the
        // request's Referer) is a signed-in source. Only when there is none
        // is the sign-in page fetched, and the result says so.
        let sign_in = recorded
            .as_ref()
            .is_some_and(|r| sender.logins.is_sign_in_page(sessions, name, r));
        let source = if sign_in {
            let better = referer(req, destination).filter(|r| {
                !recorded
                    .as_ref()
                    .is_some_and(|old| old.origin() == r.origin() && old.path() == r.path())
            });
            if better.is_none() {
                reason = Some(SIGN_IN_SOURCE);
            }
            better.or(recorded)
        } else {
            recorded.or_else(|| referer(req, destination))
        };
        let Some(source) = source else {
            return Before {
                _turn: turn,
                fetched,
                note: Some(UNKNOWN_SOURCE),
                relogin,
                helper_writes: writes,
                ..Before::default()
            };
        };
        let step = if gave_up {
            SourceTurn::No
        } else {
            source_turn(sender, cx, request, &source, &mut early).await
        };
        match step {
            SourceTurn::Go(admission) => {
                let generation = sender.generation_now(Some(name));
                let got = fetch(sender, cx, request, req, &source, admission).await;
                fetched = got.flow.or(fetched);
                writes = writes.saturating_add(got.writes);
                if let Some(out) = got.logged_out {
                    reason = Some(SOURCE_LOGGED_OUT);
                    // bn-tte3: a sender with a deadline runs no login (its
                    // turn could wait past the deadline); the logged-out
                    // answer is recorded, and the next ordinary send logs in.
                    if relogin.is_none() && !sender.has_deadline() {
                        // Let the session's turn go, run the relogin outside
                        // it, then take the turn again and look again: one
                        // more fetch at most.
                        drop(turn);
                        let handled =
                            relogin_outside(sender, cx, request, name, generation, &out).await;
                        relogin = Some(handled.action);
                        writes = writes
                            .saturating_add(u32::try_from(handled.flows.len()).unwrap_or(u32::MAX));
                        if handled.allows_retry() {
                            backed_off = false;
                        } else {
                            gave_up = true;
                        }
                        continue;
                    }
                }
            }
            SourceTurn::Later(key, target) if !backed_off => {
                // Let the session's turn go, wait for the source host's turn
                // without it (bounded: `nested_for_host`), then take the
                // session's turn again and look again.
                drop(turn);
                backed_off = true;
                match source_host_turn(sender, cx, request, &target).await {
                    Ok(admission) => early = Some((key, admission)),
                    Err(why) => {
                        reason = why.or(reason);
                        gave_up = true;
                    }
                }
                continue;
            }
            // Not admitted; or its host changed since the send let the turn
            // go and has no turn free now: never wait while holding the turn.
            SourceTurn::No | SourceTurn::Later(..) => {}
        }
        let still = sessions
            .with(name, |s| missing.iter().any(|k| s.csrf.fresh(k).is_none()))
            .unwrap_or(true);
        return Before {
            _turn: turn,
            fetched,
            note: still.then_some(NOT_REFRESHED),
            reason: reason.filter(|r| still || *r == SIGN_IN_SOURCE),
            relogin,
            helper_writes: writes,
        };
    }
}

/// The session, the request and the keys of the tokens it carries, when
/// the send takes the session's turn (module docs, "Single use").
fn tracked<'a>(
    sessions: &Sessions,
    request: &'a SessionRequest,
) -> Option<(&'a SessionName, &'a Request, Vec<String>)> {
    if !allows_source_fetch(request) {
        return None;
    }
    carried(sessions, request)
}

/// bn-3bhm: whether `request` carries a CSRF token of its session with no
/// fresh value: one the session would refresh with a source-page fetch.
/// A send no helper may act for (a read-back) is refused for it
/// (`SessionSend::prepare`).
pub(super) fn needs_refresh(sessions: &Sessions, request: &SessionRequest) -> bool {
    carried(sessions, request)
        .is_some_and(|(name, _, keys)| !missing_and_page(sessions, name, &keys).0.is_empty())
}

/// [`tracked`] whatever the send allows.
fn carried<'a>(
    sessions: &Sessions,
    request: &'a SessionRequest,
) -> Option<(&'a SessionName, &'a Request, Vec<String>)> {
    let Some(SessionRef::Named(name)) = &request.session else {
        return None;
    };
    let Message::Request { request: req, body } = &request.send.message else {
        return None;
    };
    let per = PerSend::new(&request.options.set_by_caller);
    let carried: Vec<Carried> = per.tracked(req, body.as_deref());
    if carried.is_empty() || !allowed(sessions, name, &request.send.destination) {
        return None;
    }
    Some((name, req.as_ref(), core::keys(&carried)))
}

/// The keys of `keys` with no fresh value in `name`, and the first one's
/// source page.
fn missing_and_page(
    sessions: &Sessions,
    name: &SessionName,
    keys: &[String],
) -> (Vec<String>, Option<String>) {
    sessions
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
        .unwrap_or_default()
}

/// bn-30ze: the source host's turn, waited for with the session's turn let
/// go (bounded: `nested_for_host`, at most `NESTED_WAIT`; bn-tte3: and by
/// the sender's deadline). `Err` when none came, with `turn-wait-expired`
/// when the bound ran out.
async fn source_host_turn<R: Resolve + 'static, D: Dial>(
    sender: &SessionSend<R, D>,
    cx: &Cx,
    original: &SessionRequest,
    target: &RequestTarget,
) -> Result<Admission, Option<&'static str>> {
    let Some(job) = nested_job(original) else {
        return Err(None);
    };
    let Some(admitted) = sender
        .by_deadline(job.admit(cx, source_label(original), target))
        .await
    else {
        tracing::info!("csrf: the sender's deadline came before the source page's turn");
        return Err(None);
    };
    admitted.map_err(|not| {
        tracing::info!(
            ended = not.ended().is_some(),
            "csrf: the source page's host gave no turn in time; the request goes as it is"
        );
        match &not {
            AdmitError::Skipped(skipped) if skipped.reason == TURN_WAIT_EXPIRED => {
                Some(TURN_WAIT_EXPIRED)
            }
            _ => None,
        }
    })
}

/// bn-30ze: the relogin after a logged-out source answer, run with the
/// session's turn let go (module docs, "Lock order"), as the sender runs
/// one after a logged-out answer: in the caller's job, by the caller's
/// host, one login at a time.
async fn relogin_outside<R: Resolve + 'static, D: Dial>(
    sender: &SessionSend<R, D>,
    cx: &Cx,
    original: &SessionRequest,
    name: &SessionName,
    sent: u64,
    out: &LoggedOut,
) -> Handled {
    let seen = Seen {
        name,
        sent,
        job: original.options.job.as_ref().map(|j| &j.0),
        host: host_of(&original.send),
        run: original.send.run.as_ref(),
        work: work_of(&original.send, name),
        evidence: out.flow.into_iter().collect(),
    };
    Box::pin(sender.on_logged_out(cx, seen)).await
}

/// bn-30ze: whether the source fetch may go now, while the session's turn
/// is held (module docs, "Lock order").
enum SourceTurn {
    /// Fetch now, admitted so in the job (`None`: outside a job).
    Go(Option<Admission>),
    /// Not admitted (the job ended, or stopped work on the host): no fetch.
    No,
    /// The source host has no turn free now: wait for it without the
    /// session's turn.
    Later(HostKey, RequestTarget),
}

/// The caller's job, nested in the caller's admission on the send's own
/// host (bn-29t8): a request to that host borrows the caller's slot; one to
/// another host takes its turn there, waiting at most `NESTED_WAIT`.
fn nested_job(original: &SessionRequest) -> Option<JobRef> {
    let outer = &original.send.destination;
    let outer = HostKey::new(registry::scheme_word(outer.scheme), &outer.host, outer.port);
    original
        .options
        .job
        .as_ref()
        .map(|j| j.0.nested_for_host(&outer))
}

/// The source fetch's label on the stop path.
fn source_label(original: &SessionRequest) -> String {
    let label = format!("CSRF source page for {}", original.send.label);
    label.chars().take(MAX_LABEL).collect()
}

/// bn-30ze: the source fetch's admission, taken without waiting: to the
/// send's own host the caller's slot is borrowed; to another host only a
/// turn free now (or the one `early` took while the turn was let go).
/// bn-tte3: bounded by the sender's deadline too.
async fn source_turn<R: Resolve + 'static, D: Dial>(
    sender: &SessionSend<R, D>,
    cx: &Cx,
    original: &SessionRequest,
    source: &Url,
    early: &mut Option<(HostKey, Admission)>,
) -> SourceTurn {
    let Some(destination) = destination_of(source) else {
        return SourceTurn::No;
    };
    let Some(job) = nested_job(original) else {
        return SourceTurn::Go(None);
    };
    let target = RequestTarget::new(
        registry::scheme_word(destination.scheme),
        destination.host.clone(),
        destination.port,
    );
    let key = HostKey::new(&target.scheme, &target.host, target.port);
    // A turn taken for another host is given back when it drops.
    if let Some((taken, admission)) = early.take()
        && taken == key
    {
        return SourceTurn::Go(Some(admission));
    }
    let Some(admitted) = sender
        .by_deadline(job.admit_within(cx, source_label(original), &target, Duration::ZERO))
        .await
    else {
        // The deadline came first: no fetch.
        return SourceTurn::No;
    };
    match admitted {
        Ok(admission) => SourceTurn::Go(Some(admission)),
        Err(AdmitError::Skipped(skipped)) if skipped.reason == TURN_WAIT_EXPIRED => {
            SourceTurn::Later(key, target)
        }
        Err(not) => {
            // The job ended, or stopped work on this host: no fetch, the
            // request goes as it is (not-refreshed).
            tracing::info!(
                ended = not.ended().is_some(),
                "csrf: the source page fetch was not admitted in the job"
            );
            SourceTurn::No
        }
    }
}

/// The one rule ([`SessionRequest::helpers_allowed`]): no source fetch for
/// a send that budgeted one request, or for a read-back.
const fn allows_source_fetch(request: &SessionRequest) -> bool {
    request.helpers_allowed()
}

/// What a source fetch got.
#[derive(Default)]
struct Fetched {
    /// Its flow, when one was recorded.
    flow: Option<FlowId>,
    /// Its answer was logged out (the session's rule).
    logged_out: Option<LoggedOut>,
    /// bn-e3up: requests it wrote (its hops).
    writes: u32,
}

/// One `GET` of `source` as the original send's session, admitted in its
/// job when it has one (`admission`, taken by [`source_turn`]). It is sent
/// as a probe (bn-30ze): with the session's turn held, a logged-out answer
/// is only reported, and no follow-up (login, retry, challenge action) runs.
async fn fetch<R: Resolve + 'static, D: Dial>(
    sender: &SessionSend<R, D>,
    cx: &Cx,
    original: &SessionRequest,
    req: &Request,
    source: &Url,
    admission: Option<Admission>,
) -> Fetched {
    let Some(destination) = destination_of(source) else {
        return Fetched::default();
    };
    let request = source_request(source, req, sender.sessions().now());
    let mut send = Send::replay(
        Message::Request {
            request: Box::new(request),
            body: None,
        },
        destination,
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
    send.label = source_label(original);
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
    let probe = SessionRequest::new(send, original.session.clone())
        .with_options(super::SendOptions::default().probe());
    match sender.send_plain(cx, probe).await {
        Ok(answer) => {
            if let Some(admission) = admission {
                admission.sent();
            }
            Fetched {
                flow: answer.replayed.hops.first().and_then(|h| h.flow),
                logged_out: answer.logged_out,
                writes: u32::try_from(answer.replayed.hops.len()).unwrap_or(u32::MAX),
            }
        }
        Err(error) => {
            let command = CommandError::from(&error);
            if let Some(admission) = admission {
                if command.exit() == Exit::Refused {
                    admission.refused(command.reason(), source.as_str());
                } else {
                    // bn-3rvui: a connect that failed counts toward the
                    // target's stop.
                    admission.failed(command.reason());
                    if let Some(job) = &original.options.job {
                        job.0.error();
                    }
                }
            }
            tracing::info!(reason = %command.reason(), "csrf: the source page was not fetched; the request goes as it is");
            Fetched::default()
        }
    }
}

#[cfg(test)]
mod single_request_tests {
    use super::*;

    #[test]
    fn single_request_policy_forbids_a_csrf_source_fetch() {
        let send = crate::replay::Send::replay(
            crate::replay::Message::Raw(Vec::new()),
            teapot_core::flow::Destination {
                scheme: teapot_core::flow::Scheme::Http,
                host: "h".to_owned(),
                port: 80,
            },
            None,
        );
        let mut request = SessionRequest::new(send, None)
            .with_options(super::super::SendOptions::default().single_request());
        assert!(!allows_source_fetch(&request));
        request.options = super::super::SendOptions::default();
        assert!(allows_source_fetch(&request));
        // bn-3bhm: a read-back's helpers are off by the same rule.
        request.send.wire_check = crate::replay::WireCheck::PlainGet;
        assert!(!allows_source_fetch(&request));
    }
}

/// bn-2maao: the caller's fields as the session's CSRF tracking leaves them.
#[cfg(test)]
mod caller_set_tests {
    use super::*;
    use teapot_core::flow::{HttpVersion, RequestLine, Timing, WireBytes};
    use teapot_core::session::OriginPattern;
    use teapot_core::session::Session;

    const AT: &str = "http://app.example.test/app/form";

    fn sessions() -> (Sessions, SessionName) {
        let name = SessionName::new("alice").expect("name");
        let now = time::macros::datetime!(2026-12-01 12:00 UTC);
        let mut session = Session::new(name.clone(), now);
        session
            .set_origins(vec![
                OriginPattern::parse("http://app.example.test").expect("origin"),
            ])
            .expect("origins");
        let url = Url::parse(AT).expect("url");
        let mut page = Headers::default();
        page.push("Content-Type", "text/html");
        let found = core::discover(
            &url,
            &page,
            b"<form><input type=hidden name=csrf value=fresh-0002></form>",
        );
        session.csrf.learn(&found, &url, now);
        let sessions = Sessions::new(crate::clock::SystemClock::shared());
        sessions.load(vec![session]);
        (sessions, name)
    }

    fn post(body: &str) -> (Request, Option<Vec<u8>>) {
        let mut headers = Headers::default();
        headers.push("Content-Type", "application/x-www-form-urlencoded");
        let request = Request {
            line: Some(RequestLine {
                method: WireBytes::from("POST"),
                target: WireBytes::from("/app/form"),
                version: HttpVersion::Http11,
            }),
            headers,
            body: None,
            trailers: None,
            raw_head: WireBytes(Vec::new()),
            anomalies: Vec::new(),
            timing: Timing::starting(time::macros::datetime!(2026-12-01 12:00 UTC)),
        };
        (request, Some(body.as_bytes().to_vec()))
    }

    fn applied(skip: &core::CallerSet) -> String {
        let (sessions, name) = sessions();
        let (mut request, mut body) = post("csrf=stale-0001&csrf=caller-0009&qty=1");
        let destination = Destination {
            scheme: teapot_core::flow::Scheme::Http,
            host: "app.example.test".to_owned(),
            port: 80,
        };
        let per = PerSend::new(skip);
        let mut withheld = Vec::new();
        apply(
            &sessions,
            &name,
            &per,
            &mut request,
            &mut body,
            &destination,
            &mut withheld,
        );
        String::from_utf8(body.expect("body")).expect("text")
    }

    /// `form#2:csrf=...` is the caller's second `csrf` only: the first is
    /// still given the session's fresh value. `form:csrf=...` covers both.
    #[test]
    fn a_numbered_caller_field_leaves_the_others_of_its_name_tracked() {
        let mut second = core::CallerSet::default();
        second.insert_occurrence(core::TokenLocation::Form, "csrf", 1);
        assert_eq!(applied(&second), "csrf=fresh-0002&csrf=caller-0009&qty=1");
        let whole: core::CallerSet = std::iter::once("csrf").collect();
        assert_eq!(applied(&whole), "csrf=stale-0001&csrf=caller-0009&qty=1");
    }
}
