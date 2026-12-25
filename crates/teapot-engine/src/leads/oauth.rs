//! OAuth and `OpenID` Connect flows, recognised passively (plan 9.14, M7;
//! bn-33mr9).
//!
//! A cross-flow lead rule set beside [`super::cross`]: it reads captured
//! flows, sends nothing, and hands its leads to the leads engine
//! ([`super::Leads::raise`]) as [`LeadSource::Cross`], so they are ranked,
//! merged by (rule, endpoint shape, point) and dismissed like any other
//! lead. The passive follower runs it in the same pass as the other
//! cross-flow rules, never past the site map's watermark.
//!
//! # What it recognises
//!
//! | Piece | Seen as |
//! |---|---|
//! | authorization request | a URL whose query has `response_type` and `client_id`: an in-scope request's target, or the `Location` of an in-scope redirect |
//! | redirect back | a URL with `code`, `access_token` or `id_token` in its query or fragment: an in-scope request's target (query), or a redirect's `Location` (query or fragment) |
//! | token exchange | an in-scope `POST` whose form (or JSON) body has `grant_type` |
//!
//! Names are percent-decoded and compared without regard to ASCII case
//! (`Access_Token` and `access%5Ftoken` are `access_token`), in a query, a
//! fragment, a form or a JSON body alike.
//!
//! # Read whole, or not judged
//!
//! Each input has one byte limit, applied once: [`MAX_URL`] for a URL (a
//! query, a `Location`, a `Referer`), [`MAX_BODY`] for a token request body.
//! Within it every parameter is read. Over it, or a body cut when captured
//! or decoded, the input is not read at all and is counted in
//! `Outcome::too_long`: an unread `state`, `code_challenge` or token is
//! unknown, never missing, so it raises no lead and clears none.
//!
//! # One authorization, and what links its pieces
//!
//! Each authorization request starts an authorization (in memory, at most
//! [`MAX_AUTHS`], the oldest dropped and counted). A second request that
//! differs in anything (only its `state` shared, say) is an authorization of
//! its own, with its own PKCE.
//!
//! # A redirect, and the browser following it
//!
//! A piece seen as a 3xx `Location` (an authorization request or a redirect
//! back) is its own piece, always: two `Location`s are never one, even with
//! identical URLs. A piece seen as a request with no evidence of its own
//! (a redirect back with no `state` or known code; any authorization
//! request) is the browser following the newest `Location` not yet followed
//! whose whole URL is the same (scheme, host, port, path, every query and
//! fragment pair in order; a hash of an unambiguous, length-prefixed
//! encoding where absent, empty and NUL stay apart). It joins that
//! `Location`'s authorization, adds its flow and is counted in
//! `Outcome::repeats`; each `Location` is followed at most once. With no
//! such `Location` it is judged on its own, but for one case: a redirect back
//! with no evidence whose whole URL is that of a `Location` already followed
//! is the browser asking for it again (a reload, Back), when it can be nothing
//! else (bn-15xzj). It is a repeat too, and adds nothing to the authorization,
//! whose few flows are for its pieces. It can be something else, and is
//! judged on its own, when an authorization waits for its redirect back at
//! that URL (link 2 below), or a later one than the `Location`'s waits and did
//! not say where, or may have been dropped from memory or not read: a lead
//! too many is noise, one that is missing hides a flaw. Nothing else is a
//! repeat.
//!
//! A redirect back seen as a `Location` belongs to the authorization of the
//! flow whose response carries it: a flow is an authorization's when one of
//! its pieces was seen in it (its request's own query, the usual case: the
//! identity provider answers the authorization request with the redirect
//! back), unless the two `state`s differ. A `Location` on a flow of no
//! authorization (a login form's answer, say) links like any redirect back.
//! The links:
//!
//! 1. **code, then state**: a redirect back joins the authorization that
//!    carried its code (states agreeing), else the newest request with its
//!    `state`.
//!    A redirect back whose `state` matches no request is never joined by
//!    its redirect URI.
//! 2. **redirect URI**: a redirect back with no `state` joins the newest
//!    request whose `redirect_uri` (scheme, host, port, path) it goes to and
//!    that has no redirect back yet.
//! 3. **code**: a token exchange joins the redirect back that carried its
//!    `code`; else the newest request with the same `client_id` and
//!    `redirect_uri` and no exchange yet.
//!
//! Values are compared by an in-memory hash; no value is kept.
//!
//! **Each piece is judged on its own merits.** A request with no `state` is
//! a no-state lead; so is a redirect back with no `state`, whatever its
//! request sent (one lead per authorization: when the request had no
//! `state` either, its lead covers both). A redirect back that links to
//! nothing is an authorization of its own only when its path names a
//! callback (`callback`, `oauth`, `openid`, `oidc`, `sso`, `/auth`,
//! `signin`) or it carries a `state`, so `?code=` on an ordinary page is not
//! one. A public exchange is judged with its linked request's PKCE: no
//! `code_challenge` (a method alone is not one), `plain` (or no method) or a
//! method other than `S256` is a lead even with a verifier; no verifier is a
//! lead whatever the request had. An exchange with a verifier and no linked
//! request is not a lead: the method is unknown, and a request outside the
//! capture is the common reason.
//!
//! # The rules
//!
//! | Rule id | Weight | Point | Says |
//! |---|---|---|---|
//! | [`NO_STATE_RULE`] | 6 | `query:state` | an authorization request without `state` (on the flow that showed it first), or a redirect back without `state` (on the flow that showed it first) |
//! | [`PKCE_RULE`] | 7 | `body:code_verifier` | a public client (no `client_secret`, no `client_assertion`, no `Authorization: Basic` at the token endpoint) exchanged a code without PKCE, with no challenge on its request, or with `plain` or an unusual method |
//! | [`TOKEN_URL_RULE`] | 7 | `query:<name>`, `header:location` or `ambient:referer` | an access, ID or refresh token in a URL: a request's query, a redirect's `Location` (query or fragment), or a `Referer` |
//!
//! A code exchanged with PKCE (`S256`) by a request that sent `state` gives
//! no lead. A `Location` and a `Referer` are read whatever the request's
//! target (`OPTIONS *` has no URL of its own).
//!
//! # What a lead holds
//!
//! The flow ids of the authorization and a summary of it: which pieces were
//! seen, `response_type`, whether `state` and PKCE were there and the PKCE
//! method, whether the client authenticated, the client id when it is a
//! plain word, and the redirect URI's host and plain-word path. Never a
//! value: no state, code, token, client secret, assertion or code verifier.
//! The text then goes through the same redaction as every lead
//! ([`super::new_lead`]). A promoted lead's evidence flows are exported with
//! the OAuth names masked too (`teapot_store::export::findings`).
//!
//! # When a flow is read
//!
//! As soon as its response head is in and its request has ended: nothing here
//! reads a response's body, so one that takes long, or never ends, holds
//! nothing up. A flow held at intercept with no response is passed and read
//! when it has one (`super::unended`, bn-3k31k). Its pieces then link as if
//! they had come last.
//!
//! # Cost of one run
//!
//! | Bound | Value |
//! |---|---|
//! | flow ids walked | [`MAX_WALK`] |
//! | flows read | [`MAX_FLOWS`] |
//! | URL read (query, `Location`, `Referer`) | [`MAX_URL`] bytes, every pair; longer is not read (`too_long`) |
//! | token request body | [`MAX_BODY`] bytes, read and parsed whole; longer or cut is not read (`too_long`) |
//! | authorizations kept | [`MAX_AUTHS`], the oldest dropped; counted in [`Capacity`], and the run is reported incomplete (`leads status`, the `oauth-incomplete` advice) |
//! | redirects (`Location`s) kept for the browser to follow | [`MAX_AUTHS`], the oldest dropped; likewise |
//!
//! Like the other cross-flow rules, the cursor is in memory and a lead
//! already in the store is not raised again, so a restart re-reads the flows
//! and raises nothing twice.
//!
//! Owner: bn-33mr9.

use std::collections::VecDeque;
use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash as _, Hasher as _};
use std::sync::{Arc, Mutex, PoisonError};

use teapot_core::discover::Url;
use teapot_core::findings::{Endpoint, lead_key};
use teapot_core::flow::{Completeness, FlowId, Headers, Origin};
use teapot_core::points::PointClass;
use teapot_core::redact::{cut_for_message, percent_decode};
use teapot_core::scope::Scope;
use teapot_core::shape::{self, Input};
use teapot_lua::api::lead::{LeadOut, LeadPoint};
use teapot_store::leads as store;
use teapot_store::project::ProjectDir;
use teapot_store::query::{BodyRead, Decoding, FlowReader, MAX_BODY_READ};
use teapot_store::record::MessageKind;

use super::cross::{CrossError, safe_word, words_prefix};
use super::unended::{ENDED, HEAD_IN, Unended};
use super::{LeadOrigin, LeadSource, Leads, RaiseInput};

/// An authorization request without `state`.
pub const NO_STATE_RULE: &str = "oauth.no-state";
/// A public client that exchanged a code without PKCE or with `plain`.
pub const PKCE_RULE: &str = "oauth.public-pkce";
/// An access, ID or refresh token in a URL.
pub const TOKEN_URL_RULE: &str = "oauth.token-in-url";

/// Weight of [`NO_STATE_RULE`].
pub const NO_STATE_WEIGHT: u8 = 6;
/// Weight of [`PKCE_RULE`].
pub const PKCE_WEIGHT: u8 = 7;
/// Weight of [`TOKEN_URL_RULE`].
pub const TOKEN_URL_WEIGHT: u8 = 7;

/// Flow ids one run walks past at most.
pub const MAX_WALK: u64 = 20_000;
/// Flows one run reads at most.
pub const MAX_FLOWS: usize = 100;
/// Authorizations kept in memory.
pub const MAX_AUTHS: usize = 256;
/// Bytes of a URL (or query) read; a longer one is not read.
pub const MAX_URL: usize = 8 * 1024;
/// Bytes of a token request body read.
pub const MAX_BODY: usize = 16 * 1024;
/// Flows named in one authorization.
const MAX_AUTH_FLOWS: usize = 8;

/// The names of a token in a URL.
const TOKEN_NAMES: &[&str] = &["access_token", "id_token", "refresh_token"];

/// Path words of a callback (module docs, "When linkage is missing").
const CALLBACK_WORDS: &[&str] = &[
    "callback", "oauth", "openid", "oidc", "sso", "/auth", "signin",
];

/// What one [`OAuth::run`] did. Counts only; nothing from a flow.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Outcome {
    /// Flow ids the walk went past.
    pub walked: u64,
    /// Flow rows read.
    pub flows: usize,
    /// Request bodies read (token exchanges).
    pub bodies: usize,
    /// Authorization requests recognised.
    pub requests: usize,
    /// Redirects back recognised.
    pub callbacks: usize,
    /// Token exchanges recognised.
    pub exchanges: usize,
    /// Requests and redirects back that were the same URL seen again for
    /// the same authorization (a `Location`, then the browser's request).
    pub repeats: usize,
    /// Leads the leads engine took.
    pub raised: usize,
    /// Leads not raised because the store already holds them.
    pub known: usize,
    /// New leads the leads engine dropped at its own cap.
    pub capped: usize,
    /// Authorizations dropped past [`MAX_AUTHS`].
    pub dropped_auths: u64,
    /// URLs or bodies not read because they were over a bound.
    pub too_long: u64,
}

/// Where a piece was seen: the in-scope flow and its endpoint.
#[derive(Debug, Clone)]
struct Place {
    flow: FlowId,
    endpoint: Endpoint,
}

/// What an authorization request said (no value but the client id, kept to
/// compare and shown only when it is a plain word).
#[derive(Debug, Clone)]
struct Request {
    flow: FlowId,
    response_type: String,
    state: bool,
    pkce: Pkce,
    /// `host/path` of the authorization endpoint, plain words only.
    target: String,
}

/// What an authorization request said of PKCE.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Pkce {
    /// No `code_challenge` (a method alone is not one).
    Absent,
    /// `S256`.
    S256,
    /// `plain`, or a challenge with no method (plain by default, RFC 7636).
    Plain,
    /// Any other method.
    Other,
}

impl Pkce {
    fn of(p: &[(String, String)]) -> Self {
        if get(p, "code_challenge").is_none() {
            return Self::Absent;
        }
        match get(p, "code_challenge_method") {
            None => Self::Plain,
            Some("S256") => Self::S256,
            Some(m) if m.eq_ignore_ascii_case("plain") => Self::Plain,
            Some(_) => Self::Other,
        }
    }

    const fn shown(self) -> &'static str {
        match self {
            Self::Absent => "no PKCE",
            Self::S256 => "PKCE S256",
            Self::Plain => "PKCE plain",
            Self::Other => "PKCE with an unusual method",
        }
    }
}

/// What a token exchange said.
#[derive(Debug, Clone)]
struct Exchange {
    flow: FlowId,
    client_auth: bool,
    verifier: bool,
}

/// One authorization (module docs).
#[derive(Debug, Clone, Default)]
struct Authz {
    /// Its number, in this engine's run (the leads find it by this).
    id: u64,
    flows: Vec<FlowId>,
    client: Option<String>,
    /// The redirect URI's scheme, host, port and path.
    redirect: Option<String>,
    state: Option<u64>,
    code: Option<u64>,
    request: Option<Request>,
    /// The redirect back: its flow, and what it carried.
    callback: Option<(FlowId, &'static str)>,
    exchange: Option<Exchange>,
    no_state_raised: bool,
}

impl Authz {
    fn add_flow(&mut self, flow: FlowId) {
        if !self.flows.contains(&flow) && self.flows.len() < MAX_AUTH_FLOWS {
            self.flows.push(flow);
        }
    }
}

#[derive(Default)]
struct State {
    reader: Option<FlowReader>,
    cursor: u64,
    settled: u64,
    /// Flows the cursor is past that had no response yet.
    unended: Unended,
    auths: VecDeque<Authz>,
    next_auth: u64,
    /// The newest authorization when a URL was last too long to read.
    unread_after: u64,
    dropped_auths: u64,
    /// Leads the leads engine refused (busy, gone): raised first next run.
    retry: Vec<Pending>,
    /// Pieces seen as a `Location`, for the browser's request that follows
    /// one (at most [`MAX_AUTHS`], the oldest dropped).
    locations: VecDeque<Shown>,
    /// Pieces dropped from `locations` (a [`Capacity`] count).
    dropped_locations: u64,
}

/// A piece seen as a 3xx `Location`.
#[derive(Debug, Clone, Copy)]
struct Shown {
    /// Its whole URL ([`url_print`]).
    print: u64,
    /// The authorization it belongs to ([`Authz::id`]).
    auth: u64,
    /// The browser's request for it was seen.
    followed: bool,
}

/// How a piece was seen.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Seen {
    /// In a request's own target.
    Request,
    /// In a 3xx response's `Location`.
    Location,
}

impl State {
    fn index_of(&self, id: u64) -> Option<usize> {
        self.auths.iter().position(|a| a.id == id)
    }

    /// Records a piece seen as a `Location`, of authorization `index`.
    fn shown(&mut self, print: u64, index: usize) {
        if self.locations.len() >= MAX_AUTHS {
            self.locations.pop_front();
            self.dropped_locations += 1;
        }
        let auth = self.auths[index].id;
        self.locations.push_back(Shown {
            print,
            auth,
            followed: false,
        });
    }

    /// The browser's request for the newest `Location` not yet followed with
    /// this whole URL (and, when `of` is given, of that authorization): marks
    /// it followed and gives its authorization's index.
    fn follow(&mut self, print: u64, of: Option<usize>) -> Option<usize> {
        let want = of.map(|i| self.auths[i].id);
        let k = self
            .locations
            .iter()
            .rposition(|l| !l.followed && l.print == print && want.is_none_or(|w| w == l.auth))?;
        self.locations[k].followed = true;
        self.index_of(self.locations[k].auth)
    }

    /// Whether a redirect back with this whole URL that answers no known
    /// authorization can only be the browser asking again for a `Location` it
    /// followed. While that one's authorization is in memory every later one
    /// is too: the oldest goes first.
    fn asked_again(&self, print: u64) -> bool {
        let mut newest = self.locations.iter().rev();
        let Some(of) = newest.find(|l| l.followed && l.print == print) else {
            return false;
        };
        let waits_somewhere = |a: &Authz| {
            a.id > of.auth && a.request.is_some() && a.callback.is_none() && a.redirect.is_none()
        };
        of.auth > self.unread_after
            && self.index_of(of.auth).is_some()
            && !self.auths.iter().any(waits_somewhere)
    }

    /// A URL was too long to read: it may have been an authorization.
    const fn unread(&mut self) {
        self.unread_after = self.next_auth;
    }
}

/// What the OAuth rules' bounded memory dropped since the engine started.
///
/// Value-free counts. Nonzero means a lead may have been missed, so the
/// rules' results are incomplete (review cr-35rlx8, th-38yyrt: the bound
/// stays, and it is reported).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Capacity {
    /// Authorizations dropped past [`MAX_AUTHS`], oldest first, before their
    /// flows ended: a later piece of one (its redirect back, its token
    /// exchange) is judged without it.
    pub authorizations_dropped: u64,
    /// Redirects seen as a `Location` dropped past [`MAX_AUTHS`] before the
    /// browser's request for one was seen: that request is judged on its own.
    pub locations_dropped: u64,
}

impl Capacity {
    /// Something was dropped: leads may be missed.
    #[must_use]
    pub const fn incomplete(&self) -> bool {
        self.authorizations_dropped > 0 || self.locations_dropped > 0
    }

    /// The plain sentence that says so, when [`Self::incomplete`].
    #[must_use]
    pub fn message(&self) -> Option<String> {
        if !self.incomplete() {
            return None;
        }
        let mut parts = Vec::new();
        if self.authorizations_dropped > 0 {
            parts.push(format!(
                "{} OAuth authorization{} {} dropped from memory before {} flows ended",
                self.authorizations_dropped,
                if self.authorizations_dropped == 1 {
                    ""
                } else {
                    "s"
                },
                if self.authorizations_dropped == 1 {
                    "was"
                } else {
                    "were"
                },
                if self.authorizations_dropped == 1 {
                    "its"
                } else {
                    "their"
                },
            ));
        }
        if self.locations_dropped > 0 {
            parts.push(format!(
                "{} OAuth redirect{} {} dropped from memory before the browser followed {}",
                self.locations_dropped,
                if self.locations_dropped == 1 { "" } else { "s" },
                if self.locations_dropped == 1 {
                    "was"
                } else {
                    "were"
                },
                if self.locations_dropped == 1 {
                    "it"
                } else {
                    "them"
                },
            ));
        }
        Some(format!(
            "{}; OAuth leads may be missed (the memory holds {MAX_AUTHS})",
            parts.join(", and ")
        ))
    }
}

/// The OAuth rules over one project. One per engine.
pub struct OAuth {
    project: ProjectDir,
    state: Mutex<State>,
}

impl std::fmt::Debug for OAuth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OAuth").finish_non_exhaustive()
    }
}

/// One flow row the walk selected.
struct Row {
    id: i64,
    scheme: String,
    host: String,
    port: u16,
    method: String,
    path: String,
    query: Option<String>,
    status: Option<i64>,
    req_type: Option<String>,
    req_size: i64,
    /// The flow ended.
    ended: bool,
    /// Its response head is in and its request has ended: that is all [`look`]
    /// reads.
    head_in: bool,
}

fn text<E: std::fmt::Display>(e: &E) -> CrossError {
    CrossError::Read(e.to_string())
}

fn hash(value: &str) -> u64 {
    let mut h = DefaultHasher::new();
    value.hash(&mut h);
    h.finish()
}

/// An unambiguous encoding of `parts` (review cr-35rlx8): the number of
/// parts, then for each part the number of its items and every item
/// length-prefixed. No item can run into the next, and an empty part, an
/// empty item and an item holding any byte (NUL included) all encode apart:
/// two inputs encode alike only when every part has the same items in the
/// same order.
fn canonical(parts: &[Vec<&str>]) -> Vec<u8> {
    fn put(out: &mut Vec<u8>, n: usize) {
        out.extend_from_slice(&(n as u64).to_le_bytes());
    }
    let mut out = Vec::new();
    put(&mut out, parts.len());
    for items in parts {
        put(&mut out, items.len());
        for item in items {
            put(&mut out, item.len());
            out.extend_from_slice(item.as_bytes());
        }
    }
    out
}

/// What makes a piece a repeat (review cr-35rlx8 round 3): its whole
/// normalized URL. Scheme, host (lower case), port, path, then the query
/// and the fragment, each as every pair in order (names and values
/// percent-decoded), marked present so that no query, an empty one and one
/// with pairs stay apart. A hash of the [`canonical`] encoding; no value is
/// kept.
fn url_print(url: &Url) -> u64 {
    fn part(mark: &'static str, text: Option<&str>) -> Vec<String> {
        text.map_or_else(Vec::new, |t| {
            std::iter::once(mark.to_owned())
                .chain(
                    params(t, usize::MAX)
                        .unwrap_or_default()
                        .into_iter()
                        .flat_map(<[String; 2]>::from),
                )
                .collect()
        })
    }
    let host = url.host_str().unwrap_or("").to_ascii_lowercase();
    let port = url
        .port_or_known_default()
        .map_or_else(String::new, |p| p.to_string());
    let query = part("?", url.query());
    let fragment = part("#", url.fragment());
    let parts: Vec<Vec<&str>> = vec![
        vec![url.scheme()],
        vec![host.as_str()],
        vec![port.as_str()],
        vec![url.path()],
        query.iter().map(String::as_str).collect(),
        fragment.iter().map(String::as_str).collect(),
    ];
    let mut h = DefaultHasher::new();
    canonical(&parts).hash(&mut h);
    h.finish()
}

/// The parameters of a query, fragment or form, read whole: names
/// percent-decoded and ASCII lower-cased (so `Access_Token` and
/// `access%5Ftoken` are `access_token`), values percent-decoded. `None` when
/// it is over `max` bytes: not read at all, so nothing in it is judged
/// absent. Every pair is read (the byte limit bounds them).
fn params(s: &str, max: usize) -> Option<Vec<(String, String)>> {
    if s.len() > max {
        return None;
    }
    Some(
        s.split('&')
            .filter(|p| !p.is_empty())
            .map(|p| {
                let (n, v) = p.split_once('=').unwrap_or((p, ""));
                let n = String::from_utf8_lossy(&percent_decode(n.as_bytes(), true))
                    .to_ascii_lowercase();
                let v = String::from_utf8_lossy(&percent_decode(v.as_bytes(), true)).into_owned();
                (n, v)
            })
            .collect(),
    )
}

fn get<'a>(pairs: &'a [(String, String)], name: &str) -> Option<&'a str> {
    pairs
        .iter()
        .find(|(n, v)| n == name && !v.is_empty())
        .map(|(_, v)| v.as_str())
}

/// The query and the fragment of `url` (either may be absent).
fn query_and_fragment(url: &str) -> (Option<&str>, Option<&str>) {
    let (before, fragment) = url
        .split_once('#')
        .map_or((url, None), |(b, f)| (b, Some(f)));
    let query = before.split_once('?').map(|(_, q)| q);
    (query, fragment)
}

/// `scheme://host:port/path` of `url`, the form redirect URIs are compared
/// in.
fn base_of(url: &Url) -> Option<String> {
    Some(format!(
        "{}://{}:{}{}",
        url.scheme(),
        url.host_str()?.to_ascii_lowercase(),
        url.port_or_known_default()?,
        url.path()
    ))
}

/// The host and plain-word path of `url` for a summary.
fn shown(url: &Url) -> String {
    let host = url.host_str().unwrap_or("");
    let host = if host
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'[' | b']' | b':'))
    {
        host
    } else {
        "a host"
    };
    let path = words_prefix(url.path()).unwrap_or_default();
    format!("{host}{path}")
}

fn row_url(row: &Row) -> Option<Url> {
    let host = if row.host.contains(':') {
        format!("[{}]", row.host)
    } else {
        row.host.clone()
    };
    let target = row
        .query
        .as_ref()
        .map_or_else(|| row.path.clone(), |q| format!("{}?{q}", row.path));
    Url::parse(&format!("{}://{host}:{}{target}", row.scheme, row.port)).ok()
}

/// `scheme://host:port/` of the flow: the base a `Location` is read
/// against when the request target is not a URL (`OPTIONS *`).
fn origin_url(row: &Row) -> Option<Url> {
    let host = if row.host.contains(':') {
        format!("[{}]", row.host)
    } else {
        row.host.clone()
    };
    Url::parse(&format!("{}://{host}:{}/", row.scheme, row.port)).ok()
}

fn is_callback_path(path: &str) -> bool {
    let path = path.to_ascii_lowercase();
    CALLBACK_WORDS.iter().any(|w| path.contains(w))
}

fn tokens_in(pairs: &[(String, String)]) -> Vec<&'static str> {
    TOKEN_NAMES
        .iter()
        .copied()
        .filter(|n| get(pairs, n).is_some())
        .collect()
}

/// A word safe to show: letters, digits, `_`, `-`, `.` and spaces, at most
/// 32 bytes; else `unusual`.
fn plain(s: &str) -> String {
    if !s.is_empty()
        && s.len() <= 32
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b' '))
    {
        s.to_owned()
    } else {
        "unusual".to_owned()
    }
}

/// What a person reads about one authorization: the pieces and their flows,
/// never a value (module docs, "What a lead holds").
fn summary(a: &Authz) -> String {
    let mut parts = Vec::new();
    if let Some(r) = &a.request {
        let client = a
            .client
            .as_deref()
            .filter(|c| safe_word(c))
            .map_or_else(|| "a client".to_owned(), |c| format!("client `{c}`"));
        let pkce = r.pkce.shown();
        parts.push(format!(
            "an authorization request (flow {}) to {} for {client}: response_type {}, {}, {pkce}",
            r.flow,
            r.target,
            plain(&r.response_type),
            if r.state { "with state" } else { "no state" },
        ));
    }
    if let Some((flow, what)) = a.callback {
        parts.push(format!("a redirect back with {what} (flow {flow})"));
    }
    if let Some(x) = &a.exchange {
        parts.push(format!(
            "a token exchange (flow {}) {}, {}",
            x.flow,
            if x.client_auth {
                "with client authentication"
            } else {
                "with no client authentication"
            },
            if x.verifier {
                "with a code_verifier"
            } else {
                "with no code_verifier"
            },
        ));
    }
    let flows: Vec<String> = a.flows.iter().map(ToString::to_string).collect();
    cut_for_message(
        &format!(
            "Authorization in flows {}: {}.",
            flows.join(", "),
            parts.join("; ")
        ),
        1_000,
    )
}

/// A lead to raise: rule, place, lead and evidence flows.
struct Pending {
    rule: &'static str,
    weight: u8,
    place: Place,
    lead: LeadOut,
    flows: Vec<FlowId>,
    /// The authorization the lead is about and why: its summary and flows
    /// are taken again when it is raised, with every piece seen by then.
    auth: Option<(u64, &'static str)>,
}

impl OAuth {
    /// The rules over `project` (a read-only reader is opened on the first
    /// run).
    #[must_use]
    pub fn new(project: ProjectDir) -> Self {
        Self {
            project,
            state: Mutex::new(State::default()),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Every flow at or below this id has been read and its leads raised, but
    /// for one still held with no response. Never past the site map's
    /// watermark.
    #[must_use]
    pub fn settled(&self) -> u64 {
        self.lock().settled
    }

    /// Authorizations dropped past [`MAX_AUTHS`] since the start.
    #[must_use]
    pub fn dropped_auths(&self) -> u64 {
        self.lock().dropped_auths
    }

    /// What the bounded memory dropped since this engine started
    /// (`leads status`, and the `oauth-incomplete` advice).
    #[must_use]
    pub fn capacity(&self) -> Capacity {
        let state = self.lock();
        Capacity {
            authorizations_dropped: state.dropped_auths,
            locations_dropped: state.dropped_locations,
        }
    }

    /// Reads what is new (up to the site map's watermark) and hands the
    /// leads to `leads`. Only flows in `scope` count. Nothing is sent.
    ///
    /// # Errors
    ///
    /// [`CrossError::Read`] when the store cannot be read;
    /// [`CrossError::Leads`] when the leads engine refused. The cursor stays
    /// before the flow that failed, so the next run reads it again.
    pub fn run(&self, leads: &Leads, scope: Arc<Scope>) -> Result<Outcome, CrossError> {
        let mut state = self.lock();
        let mut reader = match state.reader.take() {
            Some(r) => r,
            None => FlowReader::open(&self.project).map_err(|e| text(&e))?,
        };
        reader.set_scope(scope);
        let result = step(&mut state, &reader, leads);
        state.reader = Some(reader);
        result
    }
}

const ROWS_SQL: &str = "SELECT f.id, f.scheme, f.host, f.port, f.method, f.path, f.query, \
     f.status, f.req_content_type, coalesce(f.req_size, 0), <ENDED>, <HEAD_IN> \
     FROM flows AS f \
     WHERE f.id > ?1 AND f.id <= ?2 AND f.host IS NOT NULL AND f.method IS NOT NULL \
       AND f.path IS NOT NULL \
       AND f.origin NOT IN (<ACTIVE>) \
       AND NOT EXISTS (SELECT 1 FROM flow_tags AS t WHERE t.flow_id = f.id \
                         AND t.tag IN ('browser-own', 'authz-compare')) \
     ORDER BY f.id LIMIT ?3";

fn rows_sql() -> String {
    let active: Vec<String> = Origin::ACTIVE
        .iter()
        .map(|o| format!("'{}'", o.as_str()))
        .collect();
    ROWS_SQL
        .replace("<ACTIVE>", &active.join(", "))
        .replace("<ENDED>", ENDED)
        .replace("<HEAD_IN>", HEAD_IN)
}

fn step(state: &mut State, reader: &FlowReader, leads: &Leads) -> Result<Outcome, CrossError> {
    let mut out = Outcome::default();
    let bound: i64 = reader
        .connection()
        .query_row(
            "SELECT watermark FROM sitemap_state WHERE singleton = 1",
            [],
            |r| r.get(0),
        )
        .map_err(|e| text(&e))?;
    let bound = u64::try_from(bound).unwrap_or(0);
    // Leads a refused raise left: first, in order.
    let waiting = std::mem::take(&mut state.retry);
    if let Err(e) = raise_all(state, reader, leads, waiting, &mut out) {
        settle(state);
        return Err(e);
    }
    let mut pending: Vec<Pending> = Vec::new();
    if let Err(e) = walk(state, reader, bound, &mut pending, &mut out) {
        // The flows before are read: their leads wait for the next run, and
        // the flow that failed is read again.
        state.retry.extend(pending);
        settle(state);
        return Err(e);
    }
    // Raised once the batch is read, so a lead's summary has every piece
    // of its authorization this batch held.
    let result = raise_all(state, reader, leads, pending, &mut out);
    settle(state);
    result.map(|()| out)
}

/// Reads the flows it passed before that have come further, and the next ones
/// up to `bound`. What it found before a failed read is in `pending`.
fn walk(
    state: &mut State,
    reader: &FlowReader,
    bound: u64,
    pending: &mut Vec<Pending>,
    out: &mut Outcome,
) -> Result<(), CrossError> {
    for (id, seen) in state.unended.next_turn() {
        match read_rows(reader, id.saturating_sub(1), id)?.first() {
            Some(row) if !seen.due(row.ended, row.head_in) => {}
            Some(row) => {
                out.flows += 1;
                pending.extend(fold(state, reader, row, out)?);
            }
            None => state.unended.remove(id),
        }
    }
    if state.cursor >= bound {
        return Ok(());
    }
    let from = state.cursor;
    let to = bound.min(from.saturating_add(MAX_WALK));
    let rows = read_rows(reader, from, to)?;
    out.flows += rows.len();
    let reached = if rows.len() >= MAX_FLOWS {
        rows.last()
            .map_or(to, |r| u64::try_from(r.id).unwrap_or(to))
    } else {
        to
    };
    for row in &rows {
        pending.extend(fold(state, reader, row, out)?);
        state.cursor = u64::try_from(row.id).unwrap_or(state.cursor);
    }
    out.walked = reached.saturating_sub(from);
    state.cursor = reached;
    Ok(())
}

/// [`look`] at the flow of `row` when it is in scope, and keeps the flow when
/// it has to come back to it.
fn fold(
    state: &mut State,
    reader: &FlowReader,
    row: &Row,
    out: &mut Outcome,
) -> Result<Vec<Pending>, CrossError> {
    let Some(flow) = FlowId::from_rowid(row.id) else {
        return Ok(Vec::new());
    };
    let mut found = Vec::new();
    if reader.id_in_scope(flow).map_err(|e| text(&e))? == Some(true) {
        if !(row.ended || row.head_in) {
            state.unended.keep(flow.0, false);
            return Ok(found);
        }
        found = look(state, reader, row, flow, out)?;
    } else if !row.ended {
        state.unended.keep_unplaced(flow.0, row.head_in);
        return Ok(found);
    }
    state.unended.remove(flow.0);
    Ok(found)
}

/// Moves [`State::settled`]: to the cursor, or below the oldest flow whose
/// lead still waits to be raised.
fn settle(state: &mut State) {
    let waiting = state
        .retry
        .iter()
        .map(|p| p.place.flow.0.saturating_sub(1))
        .min();
    let to = waiting.map_or(state.cursor, |w| w.min(state.cursor));
    state.settled = state.settled.max(to);
}

/// Raises `pending` in order; on a refusal keeps the rest in
/// [`State::retry`] for the next run.
fn raise_all(
    state: &mut State,
    reader: &FlowReader,
    leads: &Leads,
    pending: Vec<Pending>,
    out: &mut Outcome,
) -> Result<(), CrossError> {
    let mut rest = pending.into_iter();
    while let Some(mut p) = rest.next() {
        if let Some((id, why)) = p.auth
            && let Some(a) = state.auths.iter().find(|a| a.id == id)
        {
            p.lead.detail = format!("{why}. {}", summary(a));
            p.flows.clone_from(&a.flows);
        }
        if let Err(e) = raise(reader, leads, &p, out) {
            state.retry.push(p);
            state.retry.extend(rest);
            return Err(e);
        }
    }
    Ok(())
}

fn read_rows(reader: &FlowReader, from: u64, to: u64) -> Result<Vec<Row>, CrossError> {
    let sql = rows_sql();
    let conn = reader.connection();
    let mut stmt = conn.prepare_cached(&sql).map_err(|e| text(&e))?;
    let limit = i64::try_from(MAX_FLOWS).unwrap_or(i64::MAX);
    let from = i64::try_from(from).unwrap_or(i64::MAX);
    let to = i64::try_from(to).unwrap_or(i64::MAX);
    let mapped = stmt
        .query_map([from, to, limit], |r| {
            let port: i64 = r.get(3)?;
            Ok(Row {
                id: r.get(0)?,
                scheme: r.get(1)?,
                host: r.get(2)?,
                port: u16::try_from(port).unwrap_or(0),
                method: r.get(4)?,
                path: r.get(5)?,
                query: r.get(6)?,
                status: r.get(7)?,
                req_type: r.get(8)?,
                req_size: r.get(9)?,
                ended: r.get(10)?,
                head_in: r.get(11)?,
            })
        })
        .map_err(|e| text(&e))?;
    mapped.collect::<Result<Vec<_>, _>>().map_err(|e| text(&e))
}

fn headers_of(reader: &FlowReader, flow: FlowId, kind: &str) -> Result<Headers, CrossError> {
    let conn = reader.connection();
    let mut stmt = conn
        .prepare_cached("SELECT headers FROM messages WHERE flow_id = ?1 AND kind = ?2")
        .map_err(|e| text(&e))?;
    let mut rows = stmt
        .query_map((i64::try_from(flow.0).unwrap_or(i64::MAX), kind), |r| {
            r.get::<_, Vec<u8>>(0)
        })
        .map_err(|e| text(&e))?;
    let blob = rows.next().transpose().map_err(|e| text(&e))?;
    Ok(blob
        .and_then(|b| Headers::from_blob(&b).ok())
        .unwrap_or_default())
}

fn endpoint_of(row: &Row, body: &[u8]) -> Endpoint {
    let target = row
        .query
        .as_ref()
        .map_or_else(|| row.path.clone(), |q| format!("{}?{q}", row.path));
    let mut input = Input::new(
        row.method.as_bytes(),
        &row.scheme,
        &row.host,
        row.port,
        target.as_bytes(),
    )
    .with_body(body);
    input.content_type = row.req_type.as_deref().map(str::as_bytes);
    let shape = shape::analyze(&input).shape;
    Endpoint {
        shape_key: shape.key().as_str().to_owned(),
        scheme: row.scheme.clone(),
        host: shape.host().to_owned(),
        port: row.port,
        method: shape.method().to_owned(),
        template: shape.template().to_owned(),
    }
}

/// Reads one in-scope flow: its URL, its redirect, its `Referer`, its token
/// request body. Returns the leads it decided.
///
/// Each input is read whole under its one byte limit ([`MAX_URL`] for a
/// URL, [`MAX_BODY`] for a body) or not at all: an input over its limit, a
/// body cut when captured or decoded, is counted in `too_long` and judged
/// on nothing (an unread `state` is unknown, not missing).
#[allow(
    clippy::too_many_lines,
    reason = "the four places a piece can be, in order, each read whole or skipped"
)]
fn look(
    state: &mut State,
    reader: &FlowReader,
    row: &Row,
    flow: FlowId,
    out: &mut Outcome,
) -> Result<Vec<Pending>, CrossError> {
    let mut pending = Vec::new();
    // The request's URL, when its target is one (`OPTIONS *` is not: its
    // headers are read all the same, against the origin).
    let url = row_url(row);
    let origin = origin_url(row);
    // A token request: read the body first, the shape key depends on it.
    let mut body = None;
    let form = row.method.eq_ignore_ascii_case("POST")
        && row.req_size > 0
        && row
            .req_type
            .as_deref()
            .is_some_and(|t| t.contains("x-www-form-urlencoded") || t.contains("json"));
    if form {
        if usize::try_from(row.req_size).unwrap_or(usize::MAX) > MAX_BODY {
            out.too_long += 1;
        } else {
            out.bodies += 1;
            let read = BodyRead {
                decode: true,
                max_bytes: MAX_BODY.min(MAX_BODY_READ),
            };
            match reader.read_body(flow, MessageKind::Request, read) {
                Ok(Some(got))
                    if !got.cut
                        && got.completeness == Completeness::Complete
                        && !matches!(got.decoding, Decoding::Unsupported { .. }) =>
                {
                    body = Some(got.bytes);
                }
                // Not whole: unknown, not judged.
                Ok(Some(_)) => out.too_long += 1,
                Ok(None) | Err(_) => {}
            }
        }
    }
    let place = Place {
        flow,
        endpoint: endpoint_of(row, body.as_deref().unwrap_or_default()),
    };
    let req_headers = headers_of(reader, flow, "request")?;
    // 1. The request's own query.
    if let (Some(url), Some(q)) = (url.as_ref(), row.query.as_deref()) {
        match params(q, MAX_URL) {
            None => {
                out.too_long += 1;
                state.unread();
            }
            Some(p) => {
                if get(&p, "response_type").is_some() && get(&p, "client_id").is_some() {
                    out.requests += 1;
                    pending.extend(request(state, &place, Seen::Request, url, &p, out));
                } else if get(&p, "code").is_some() || !tokens_in(&p).is_empty() {
                    out.callbacks += 1;
                    pending.extend(callback(state, &place, Seen::Request, url, &p, out));
                }
                for name in tokens_in(&p) {
                    pending.push(token_lead(
                        &place,
                        PointClass::Query,
                        name,
                        &format!("The request carries `{name}` in its query string"),
                    ));
                }
            }
        }
    }
    // 2. A redirect's Location, whatever the request's target.
    if row.status.is_some_and(|s| (300..400).contains(&s)) {
        let headers = headers_of(reader, flow, "response")?;
        if let Some(loc) = headers.get(b"location") {
            if loc.len() > MAX_URL {
                out.too_long += 1;
                state.unread();
            } else {
                let loc = String::from_utf8_lossy(loc).into_owned();
                let target = url
                    .as_ref()
                    .or(origin.as_ref())
                    .and_then(|b| b.join(&loc).ok())
                    .or_else(|| Url::parse(&loc).ok());
                pending.extend(location(state, &place, target.as_ref(), &loc, out));
            }
        }
    }
    // 3. A Referer that carries a token.
    if let Some(referer) = req_headers.get(b"referer") {
        if referer.len() > MAX_URL {
            out.too_long += 1;
        } else {
            let referer = String::from_utf8_lossy(referer);
            let parts: [Option<&str>; 2] = query_and_fragment(&referer).into();
            let mut names = Vec::new();
            for part in parts.into_iter().flatten() {
                // Within MAX_URL: read whole.
                for n in params(part, MAX_URL)
                    .as_deref()
                    .map_or_else(Vec::new, tokens_in)
                {
                    if !names.contains(&n) {
                        names.push(n);
                    }
                }
            }
            if !names.is_empty() {
                pending.push(token_lead(
                    &place,
                    PointClass::Ambient,
                    "referer",
                    &format!(
                        "The request's Referer carries a token (`{}`). The page's URL held \
                         it, and every request the page makes, to any site, can pass it on",
                        names.join("`, `")
                    ),
                ));
            }
        }
    }
    // 4. A token exchange.
    if let Some(body) = body.as_deref()
        && let Some(p) = form_params(body, row.req_type.as_deref())
        && get(&p, "grant_type").is_some()
    {
        out.exchanges += 1;
        pending.extend(exchange(state, &place, &p, &req_headers));
    }
    Ok(pending)
}

/// The parameters of a token request body, read whole: a form, or every
/// string and number member of a JSON object. `None` when it is neither.
fn form_params(body: &[u8], ctype: Option<&str>) -> Option<Vec<(String, String)>> {
    if ctype.is_some_and(|t| t.contains("json")) {
        let value: serde_json::Value = serde_json::from_slice(body).ok()?;
        let obj = value.as_object()?;
        return Some(
            obj.iter()
                .filter_map(|(k, v)| {
                    let v = match v {
                        serde_json::Value::String(s) => s.clone(),
                        serde_json::Value::Number(n) => n.to_string(),
                        _ => return None,
                    };
                    Some((k.to_ascii_lowercase(), v))
                })
                .collect(),
        );
    }
    params(&String::from_utf8_lossy(body), MAX_BODY)
}

fn new_auth(state: &mut State, out: &mut Outcome) -> usize {
    if state.auths.len() >= MAX_AUTHS {
        state.auths.pop_front();
        state.dropped_auths += 1;
        out.dropped_auths += 1;
    }
    state.next_auth += 1;
    state.auths.push_back(Authz {
        id: state.next_auth,
        ..Authz::default()
    });
    state.auths.len() - 1
}

fn redirect_base(p: &[(String, String)]) -> Option<String> {
    get(p, "redirect_uri")
        .and_then(|r| Url::parse(r).ok())
        .and_then(|u| base_of(&u))
}

/// An authorization request (in a request's query or a `Location`).
fn request(
    state: &mut State,
    place: &Place,
    seen: Seen,
    url: &Url,
    p: &[(String, String)],
    out: &mut Outcome,
) -> Option<Pending> {
    let client = get(p, "client_id").map(ToOwned::to_owned);
    let redirect = redirect_base(p);
    let state_hash = get(p, "state").map(hash);
    let pkce = Pkce::of(p);
    // The browser following the application's redirect to it: the same
    // authorization. Anything else is an authorization of its own.
    let print = url_print(url);
    if seen == Seen::Request
        && let Some(i) = state.follow(print, None)
    {
        state.auths[i].add_flow(place.flow);
        out.repeats += 1;
        return None;
    }
    let i = new_auth(state, out);
    if seen == Seen::Location {
        state.shown(print, i);
    }
    let a = &mut state.auths[i];
    a.add_flow(place.flow);
    a.client = client;
    a.redirect = redirect;
    a.state = state_hash;
    a.request = Some(Request {
        flow: place.flow,
        response_type: get(p, "response_type").unwrap_or("").to_owned(),
        state: state_hash.is_some(),
        pkce,
        target: shown(url),
    });
    if state_hash.is_some() {
        return None;
    }
    a.no_state_raised = true;
    let a = a.clone();
    Some(no_state_lead(
        place,
        &a,
        "An authorization request carries no state parameter, so the answer cannot be tied \
         to the browser that started it (login CSRF, an attacker's account linked to the \
         victim's)",
    ))
}

/// A redirect back (in a request's query, or a `Location`'s query or
/// fragment).
///
/// Its own evidence: the authorization that carried its code, when their
/// states agree (or either has none); else the newest with its `state`. A
/// `Location` belongs to the authorization of the flow carrying it (states
/// agreeing), else to its evidence. A request with no evidence is the
/// browser following the newest unfollowed `Location` with its whole URL
/// (module docs), and one with evidence that matches such a `Location` of
/// its authorization is too. Otherwise, with no `state`, it links to the
/// newest authorization whose `redirect_uri` it goes to and that has no
/// redirect back yet; when there is none, a request can be the browser asking
/// again for a `Location` it followed ([`State::asked_again`]). A redirect
/// back whose `state` differs is never joined
/// by its code or its redirect URI. One with no `state` is a no-state lead
/// on its flow, whatever the request or an earlier redirect back with the
/// same code sent, unless its authorization already has a no-state lead.
fn callback(
    state: &mut State,
    place: &Place,
    seen: Seen,
    url: &Url,
    p: &[(String, String)],
    out: &mut Outcome,
) -> Option<Pending> {
    let code = get(p, "code").map(hash);
    let what: &'static str = if code.is_some() { "a code" } else { "a token" };
    let st = get(p, "state").map(hash);
    let base = base_of(url);
    let print = url_print(url);
    let agrees = |a: &Authz| st.is_none() || a.state.is_none() || a.state == st;
    let by_code = code.and_then(|c| {
        state
            .auths
            .iter()
            .rposition(|a| a.code == Some(c) && agrees(a))
    });
    // Its own evidence: its code, else its state.
    let evidence = by_code.or_else(|| {
        st.and_then(|h| {
            state
                .auths
                .iter()
                .rposition(|a| a.request.is_some() && a.state == Some(h))
        })
    });
    let linked = match seen {
        // The authorization whose flow's response carries it.
        Seen::Location => state
            .auths
            .iter()
            .rposition(|a| a.flows.contains(&place.flow) && agrees(a))
            .or(evidence),
        // The browser following a Location: its own evidence first.
        Seen::Request => {
            if let Some(i) = state.follow(print, evidence) {
                state.auths[i].add_flow(place.flow);
                out.repeats += 1;
                return None;
            }
            evidence
        }
    };
    let linked = linked.or_else(|| {
        if st.is_some() {
            return None;
        }
        base.as_ref().and_then(|b| {
            state.auths.iter().rposition(|a| {
                a.callback.is_none() && a.request.is_some() && a.redirect.as_ref() == Some(b)
            })
        })
    });
    let i = if let Some(i) = linked {
        i
    } else {
        // It answers nothing that waits: the browser may ask for it again.
        if seen == Seen::Request && st.is_none() && state.asked_again(print) {
            out.repeats += 1;
            return None;
        }
        // Nothing to link to: a callback of its own only on a callback
        // path, or with a state (so `?code=` on a page is not one).
        if !(is_callback_path(url.path()) || st.is_some()) {
            return None;
        }
        let i = new_auth(state, out);
        let a = &mut state.auths[i];
        a.state = st;
        a.redirect = base;
        i
    };
    let a = &mut state.auths[i];
    a.add_flow(place.flow);
    a.code = a.code.or(code);
    if a.callback.is_none() {
        a.callback = Some((place.flow, what));
    }
    if seen == Seen::Location {
        state.shown(print, i);
    }
    let a = &mut state.auths[i];
    if st.is_some() || a.no_state_raised {
        return None;
    }
    a.no_state_raised = true;
    let why = if a.request.as_ref().is_some_and(|r| r.state) {
        "The authorization request sent a state parameter, but the redirect back carries \
         none: the client cannot check it, so nothing ties the answer to the browser that \
         asked for it (login CSRF)"
    } else {
        "A callback received an authorization answer with no state parameter, and no \
         request that started the flow was seen: nothing ties it to the browser that asked \
         for it"
    };
    let a = a.clone();
    Some(no_state_lead(place, &a, why))
}

/// A redirect's `Location`: an authorization request, or a redirect back,
/// and a token in it. `target`: the `Location` as a URL, when it is one.
fn location(
    state: &mut State,
    place: &Place,
    target: Option<&Url>,
    raw: &str,
    out: &mut Outcome,
) -> Vec<Pending> {
    let mut pending = Vec::new();
    let (query, fragment) = query_and_fragment(raw);
    // `raw` is within MAX_URL, so each part is read whole.
    let q = query.and_then(|q| params(q, MAX_URL)).unwrap_or_default();
    let f = fragment
        .and_then(|f| params(f, MAX_URL))
        .unwrap_or_default();
    if let Some(target) = target {
        if get(&q, "response_type").is_some() && get(&q, "client_id").is_some() {
            out.requests += 1;
            pending.extend(request(state, place, Seen::Location, target, &q, out));
        } else {
            // A redirect back: the query (code flow) or the fragment
            // (implicit, hybrid), read together.
            let mut both = q.clone();
            both.extend(f.iter().cloned());
            if get(&both, "code").is_some() || !tokens_in(&both).is_empty() {
                out.callbacks += 1;
                pending.extend(callback(state, place, Seen::Location, target, &both, out));
            }
        }
    }
    let in_query = tokens_in(&q);
    let in_fragment = tokens_in(&f);
    let mut names = in_query.clone();
    for n in &in_fragment {
        if !names.contains(n) {
            names.push(n);
        }
    }
    if !names.is_empty() {
        let part = match (in_query.is_empty(), in_fragment.is_empty()) {
            (false, true) => "query",
            (true, false) => "fragment",
            _ => "query and fragment",
        };
        pending.push(token_lead(
            place,
            PointClass::Header,
            "location",
            &format!(
                "The response redirects to a URL with `{}` in its {part}: the token lands in \
                 the browser's history and can leak through Referer, logs and scripts on the page",
                names.join("`, `")
            ),
        ));
    }
    pending
}

/// A token exchange.
///
/// A public client (no client secret, no client assertion, no Basic
/// authentication) is a lead when it sends no `code_verifier`, or when its
/// linked authorization request sent no `code_challenge`, a `plain` one, or
/// one with a method other than `S256`. An exchange with a verifier and no
/// linked request is not a lead: the method is unknown, and an
/// authorization request outside what was captured is the common case.
fn exchange(
    state: &mut State,
    place: &Place,
    p: &[(String, String)],
    headers: &Headers,
) -> Option<Pending> {
    let grant = get(p, "grant_type").unwrap_or("");
    if grant != "authorization_code" {
        return None;
    }
    // The scheme is the first word of the value.
    let basic = headers.get(b"authorization").is_some_and(|v| {
        v.split(|&b| b == b' ')
            .next()
            .is_some_and(|scheme| scheme.eq_ignore_ascii_case(b"basic"))
    });
    let client_auth =
        basic || get(p, "client_secret").is_some() || get(p, "client_assertion").is_some();
    let verifier = get(p, "code_verifier").is_some();
    let code = get(p, "code").map(hash);
    let client = get(p, "client_id").map(ToOwned::to_owned);
    let redirect = redirect_base(p);
    let linked = code
        .and_then(|c| state.auths.iter().rposition(|a| a.code == Some(c)))
        .or_else(|| {
            state.auths.iter().rposition(|a| {
                a.exchange.is_none()
                    && a.request.is_some()
                    && client.is_some()
                    && a.client == client
                    && redirect.is_some()
                    && a.redirect == redirect
            })
        });
    let x = Exchange {
        flow: place.flow,
        client_auth,
        verifier,
    };
    let a = if let Some(i) = linked {
        let a = &mut state.auths[i];
        a.add_flow(place.flow);
        if a.exchange.is_none() {
            a.exchange = Some(x);
        }
        a.clone()
    } else {
        // Standing alone: not kept (nothing later links to an exchange).
        let mut a = Authz {
            client,
            redirect,
            code,
            exchange: Some(x),
            ..Authz::default()
        };
        a.add_flow(place.flow);
        a
    };
    if client_auth {
        return None;
    }
    let pkce = a.request.as_ref().map(|r| r.pkce);
    let (title, why) = match (verifier, pkce) {
        (false, _) => (
            "A public OAuth client exchanges a code without PKCE",
            "A public client (it authenticated at the token endpoint by no secret, assertion \
             or Basic scheme) exchanged an authorization code without PKCE: a code \
             stolen on the way back (a malicious app on the same redirect scheme, a leaked \
             log) can be redeemed by anyone. Unless the client authenticates with a TLS \
             certificate",
        ),
        (true, Some(Pkce::Absent)) => (
            "A public OAuth client exchanges a code without PKCE",
            "A public client sent a code_verifier, but its authorization request sent no \
             code_challenge: the verifier binds nothing, and a stolen code can be redeemed \
             by anyone",
        ),
        (true, Some(Pkce::Plain)) => (
            "A public OAuth client uses plain PKCE",
            "A public client exchanged an authorization code with plain PKCE: the challenge \
             in the authorization request is the verifier itself, so whoever sees that \
             request can redeem the code. Use S256",
        ),
        (true, Some(Pkce::Other)) => (
            "A public OAuth client uses an unusual PKCE method",
            "A public client exchanged an authorization code whose request named a \
             code_challenge_method other than S256: a server that does not know it may treat \
             it as plain or ignore it. Use S256",
        ),
        (true, Some(Pkce::S256) | None) => return None,
    };
    Some(Pending {
        rule: PKCE_RULE,
        weight: PKCE_WEIGHT,
        place: place.clone(),
        lead: LeadOut {
            title: title.to_owned(),
            detail: format!("{why}. {}", summary(&a)),
            point: Some(LeadPoint {
                class: PointClass::Body,
                name: "code_verifier".to_owned(),
            }),
            follow_up: Some(format!("teapot flows show {}", place.flow)),
        },
        flows: a.flows,
        // A standalone exchange is not kept (id 0): its summary is final.
        auth: (a.id != 0).then_some((a.id, why)),
    })
}

fn no_state_lead(place: &Place, a: &Authz, why: &'static str) -> Pending {
    Pending {
        rule: NO_STATE_RULE,
        weight: NO_STATE_WEIGHT,
        place: place.clone(),
        lead: LeadOut {
            title: "An OAuth flow without a state parameter".to_owned(),
            detail: format!("{why}. {}", summary(a)),
            point: Some(LeadPoint {
                class: PointClass::Query,
                name: "state".to_owned(),
            }),
            follow_up: Some(format!("teapot flows show {}", place.flow)),
        },
        flows: a.flows.clone(),
        auth: Some((a.id, why)),
    }
}

fn token_lead(place: &Place, class: PointClass, name: &str, why: &str) -> Pending {
    Pending {
        rule: TOKEN_URL_RULE,
        weight: TOKEN_URL_WEIGHT,
        place: place.clone(),
        lead: LeadOut {
            title: "An OAuth token travels in a URL".to_owned(),
            detail: format!(
                "{why} (flow {}). No part of the token is shown here.",
                place.flow
            ),
            point: Some(LeadPoint {
                class,
                name: name.to_owned(),
            }),
            follow_up: Some(format!("teapot flows show {}", place.flow)),
        },
        flows: vec![place.flow],
        auth: None,
    }
}

fn raise(
    reader: &FlowReader,
    leads: &Leads,
    p: &Pending,
    out: &mut Outcome,
) -> Result<(), CrossError> {
    let point_id = p
        .lead
        .point
        .as_ref()
        .map(|pt| format!("{}:{}", pt.class.as_str(), pt.name));
    let known = store::get_by_key(
        reader.connection(),
        &lead_key(p.rule, &p.place.endpoint.shape_key, point_id.as_deref()),
    )
    .map_err(|e| text(&e))?
    .is_some();
    if known {
        out.known += 1;
        return Ok(());
    }
    let input = RaiseInput {
        origin: LeadOrigin {
            endpoint: &p.place.endpoint,
            rule: p.rule,
            weight: p.weight,
            source: LeadSource::Cross,
        },
        leads: std::slice::from_ref(&p.lead),
        flows: &p.flows,
    };
    let done = leads.raise(&input)?;
    out.raised += done.raised.len();
    out.capped += done.capped;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn params_are_decoded_read_whole_and_bounded_once() {
        let p = params("Client_ID=a%20b&state=&x&Access%5FToken=t", MAX_URL).expect("read");
        assert_eq!(get(&p, "client_id"), Some("a b"));
        assert_eq!(get(&p, "state"), None, "an empty value is no value");
        assert_eq!(tokens_in(&p), ["access_token"]);
        assert!(params(&"a".repeat(MAX_URL + 1), MAX_URL).is_none());
        // No pair count: the 201st pair is read like the first.
        let mut many: Vec<String> = (0..200).map(|i| format!("n{i}=1")).collect();
        many.push("state=s".to_owned());
        assert_eq!(
            get(&params(&many.join("&"), MAX_URL).expect("read"), "state"),
            Some("s")
        );
    }

    /// Review cr-35rlx8: two URLs print alike only when the whole URL is
    /// alike; absent, empty and NUL are apart, and so is every part.
    #[test]
    fn a_print_is_the_whole_url() {
        let fp = |u: &str| url_print(&Url::parse(u).expect("url"));
        let a = "https://app.example/cb?state=s#access_token=t";
        assert_eq!(
            fp(a),
            fp("https://APP.example:443/cb?state=s#access_token=t")
        );
        for other in [
            "http://app.example/cb?state=s#access_token=t",
            "https://app.example:8443/cb?state=s#access_token=t",
            "https://b.example/cb?state=s#access_token=t",
            "https://app.example/cb2?state=s#access_token=t",
            "https://app.example/cb?state=s#access_token=t&x=1",
            "https://app.example/cb?state=s&x=1#access_token=t",
            "https://app.example/cb?state=%00#access_token=t",
            "https://app.example/cb?state=#access_token=t",
            "https://app.example/cb?#access_token=t",
            "https://app.example/cb?state=s#",
            "https://app.example/cb?state=s",
            "https://app.example/cb?code_challenge=%00#access_token=t",
        ] {
            assert_ne!(fp(a), fp(other), "{other}");
        }
    }

    proptest::proptest! {
        /// [`canonical`] is one-to-one: equal encodings only for equal
        /// parts, over items built of separators, NUL and `=`/`&`, and any
        /// number of items (none included).
        #[test]
        fn canonical_is_one_to_one(
            a in proptest::collection::vec(
                proptest::collection::vec("[\\x00a&=\\x01]{0,3}", 0..3), 0..4),
            b in proptest::collection::vec(
                proptest::collection::vec("[\\x00a&=\\x01]{0,3}", 0..3), 0..4),
        ) {
            fn parts(v: &[Vec<String>]) -> Vec<Vec<&str>> {
                v.iter().map(|p| p.iter().map(String::as_str).collect()).collect()
            }
            proptest::prop_assert_eq!(canonical(&parts(&a)) == canonical(&parts(&b)), a == b);
        }
    }

    #[test]
    fn query_and_fragment_split() {
        assert_eq!(
            query_and_fragment("https://a/cb?x=1#access_token=t"),
            (Some("x=1"), Some("access_token=t"))
        );
        assert_eq!(query_and_fragment("/cb#a=1?b"), (None, Some("a=1?b")));
    }

    #[test]
    fn a_summary_never_quotes_a_value() {
        let a = Authz {
            flows: vec![FlowId(3), FlowId(4)],
            client: Some("client with spaces SECRETISH".to_owned()),
            request: Some(Request {
                flow: FlowId(3),
                response_type: "code".to_owned(),
                state: false,
                pkce: Pkce::S256,
                target: "idp.example/authorize".to_owned(),
            }),
            callback: Some((FlowId(4), "a code")),
            ..Authz::default()
        };
        let s = summary(&a);
        assert!(s.contains("flows 3, 4"), "{s}");
        assert!(s.contains("a client"), "{s}");
        assert!(!s.contains("SECRETISH"), "{s}");
        assert!(s.contains("PKCE S256") && s.contains("no state"), "{s}");
    }

    #[test]
    fn callback_paths() {
        assert!(is_callback_path("/oauth2/Callback"));
        assert!(is_callback_path("/signin-oidc"));
        assert!(!is_callback_path("/shop/redeem"));
    }
}
