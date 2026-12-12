//! Capturing a login: from a stored login flow (and the flows before it) to
//! a login macro with references, the secrets it refers to, and what the
//! session's jar learns.
//!
//! `sessions capture` (handler: `crate::commands::sessions_capture`) loads
//! the flows; [`build`] does the rest without I/O, so the rules below are
//! tested on built flows.
//!
//! # Which flows become steps
//!
//! The candidates are the flows before the login that [`is_candidate`]
//! accepts: captured through the proxy on the same listener, to the same
//! scheme, host and port, `GET` or `HEAD`, with a response; the handler
//! takes the [`MAX_EARLIER_FLOWS`] latest within [`MAX_SCAN`] IDs. A flow of
//! another origin (a `requests send`, a replay) is never taken implicitly
//! ([`is_near_miss`]); the handler says so when no candidate was found.
//! Correlation (`teapot_core::correlate`) runs over them and the login.
//! A candidate is kept when it explains a value of the login (a cookie
//! included: a pre-login session cookie the CSRF token is bound to), or a
//! value of a kept step, and so on back; kept steps stay in their order and
//! are written `state_changing = false`. The login is the last step,
//! `state_changing = true`.
//!
//! # Values
//!
//! A login field is a typed secret when it is password-like, or named by
//! `--hide-field`, or (credential-like or a sensitive name for the
//! redactor, and no earlier response explains it). Its value goes to
//! the session's secrets under the field's name, made a secret name
//! ([`secret_name`]); each occurrence in the request becomes
//! `{{secret:<session>.<name>}}` in place, and a `form:`, `query:` or
//! `json:` field also gets a substitution so the value is encoded when it
//! is sent (bn-3pn5): one per occurrence, `form#2:<name>` for the second of
//! a name sent twice, since `form:<name>` sets the first and drops the
//! rest. A sensitive value nothing explains is written the same way. A
//! secret holds one value (bn-373o, bn-1y09): a later
//! distinct value under the same name gets its own secret (`<name>_2`),
//! the same value sent again reuses its secret, and a reference that would
//! stand for another value than the one it replaces refuses the capture. A user
//! name is a secret only when its field name is credential-like
//! (`auth_user`) or `--hide-field` names it.
//!
//! An explained value becomes the variable correlation named, read by the
//! rule correlation made, written in place and substituted. A cookie is
//! never written: the session's jar sends cookies, and it learns the
//! `Set-Cookie`s of every kept step and the login through `Jar::learn`. A
//! credential header (`Authorization`, a sensitive name) is stored as a
//! secret and referred to. A bearer token in the login's JSON response
//! becomes the session's `Authorization: Bearer` header; the login step
//! gets a `json_pointer` rule that reads it (`// bn-k64x:` puts it into
//! the header on a fresh login).
//!
//! A value of a kept step that nothing explains and that is not a typed
//! secret is a [`ReplayGap`] (step, location, name, size, why; never the
//! value): the macro will probably not replay. When its name is sensitive
//! it is stored as a secret too, so the file still holds no literal. Every
//! send in a kept step is judged, not only the first (bn-373o): a value
//! first sent by a flow the capture leaves out and sent again by a kept
//! step is a gap of that step, in the secrecy set like any other.
//!
//! Before the macro is written, [`Capture::leaks`] checks its text for each
//! value the capture saw that must not be there (secrets, cookie values,
//! the bearer token, the values replaced by variables).
//!
//! One kind of value is not a secret (bn-u8x9, owner decision
//! 2026-12-04), decided here and nowhere else: a cookie value of 1-3 bytes
//! under a name that is not strict ([`plain_cookie`]). Every other value
//! stays in the secrecy set at every length.
//!
//! bn-1yqm (owner decision 2026-12-04): a redirect field (`next=`,
//! [`REDIRECT_FIELDS`]) is removed from the query and urlencoded body of
//! every flow before anything reads it, so its value never reaches the
//! macro; the capture is refused whenever teapot cannot prove no copy of
//! the value survives in a kept step (`redirect` module doc).
//!
//! Owner: bn-17hn (M4, notes/m4-layout.md).

use std::collections::{BTreeMap, BTreeSet, HashSet};

use base64::Engine as _;
use teapot_api::commands::sessions_capture::{
    CapturedSecret, CapturedStep, LoginIdentity, ReplayGap,
};
use teapot_core::cookie::{CookieRequest, Jar, parse_set_cookie};
use teapot_core::correlate::value::{Strength, is_credential_name, strength};
use teapot_core::correlate::{Exchange, Unexplained, Why, correlate};
use teapot_core::edit::json_path;
use teapot_core::flow::{Destination, Flow, FlowId, Headers, Origin};
use teapot_core::macros::{
    Body, Extract, ExtractFrom, HeaderLine, Macro, Piece, Reference, Step, StepRequest, Sub, SubAt,
    Template, escape,
};
use teapot_core::session::Secret;
use teapot_core::session::login::{Answer, Field, Login, Role, is_session_cookie_name, recognise};
use teapot_core::shape::{self, Input, Location, Param, Part};
use teapot_store::export::redact::Redactor;
use teapot_store::macros::{
    MIN_SECRET_LEN, SecretValue, canonical_toml, literal_forms, literal_holds, text_view,
};
use time::OffsetDateTime;

pub use redirect::{OverBudget, REDIRECT_FIELDS, RemovedCheck, WORK_BUDGET};
pub use teapot_api::commands::sessions_capture::MAX_EARLIER_FLOWS;

mod redirect;

/// Most flow IDs before the login read for candidates.
pub const MAX_SCAN: u64 = 500;

/// Most bytes of a request or response body read for a capture.
pub const MAX_BODY: usize = 1024 * 1024;

/// What a replay gap names instead of a field whose name fails the
/// disclosure gate (bn-oy72).
pub const HIDDEN_FIELD: &str = "a field";

/// What a captured step shows instead of a path that fails the disclosure
/// gate (bn-oy72).
pub const HIDDEN_PATH: &str = "(its path is not shown: part of it matches a value the login sends)";

/// The variable the bearer-token rule sets.
pub const BEARER_VARIABLE: &str = "bearer_token";

/// Request headers never written into a step: the sender sets them, or the
/// session's jar does (`Cookie`).
const DROPPED_HEADERS: &[&str] = &[
    "host",
    "content-length",
    "transfer-encoding",
    "connection",
    "proxy-connection",
    "keep-alive",
    "te",
    "trailer",
    "upgrade",
    "cookie",
];

/// A flow with its bodies, content-decoded.
#[derive(Debug, Clone)]
pub struct Loaded {
    /// The flow.
    pub flow: Flow,
    /// The request body (empty when none).
    pub request_body: Vec<u8>,
    /// True when the request body was content-decoded.
    pub request_decoded: bool,
    /// The response body (empty when none).
    pub response_body: Vec<u8>,
}

impl Loaded {
    /// The flow's ID.
    #[must_use]
    pub const fn id(&self) -> FlowId {
        self.flow.id
    }

    /// bn-y9m6: its method and path as a capture step shows them
    /// (`POST /app/login`); `None` with no parsed request.
    #[must_use]
    pub fn method_path(&self) -> Option<String> {
        let input = self.input()?;
        Some(format!(
            "{} {}",
            String::from_utf8_lossy(input.method),
            shape::analyze(&input).shape.template()
        ))
    }

    fn input(&self) -> Option<Input<'_>> {
        Input::from_request(
            self.flow.destination.as_ref()?,
            &self.flow.request,
            &self.request_body,
        )
    }

    fn exchange(&self) -> Option<Exchange<'_>> {
        Exchange::from_flow(
            self.flow.destination.as_ref()?,
            &self.flow.request,
            &self.request_body,
            self.flow
                .response
                .as_ref()
                .map(|r| (r, self.response_body.as_slice())),
        )
    }
}

/// Whether `flow` was captured through the proxy on the main listener
/// `listener` (a job's listener, a replay and teapot's own traffic are
/// not).
#[must_use]
pub fn on_listener(flow: &Flow, listener: Option<std::net::SocketAddr>) -> bool {
    flow.origin == Origin::Proxy && listener.is_some() && flow.connection.listener_addr == listener
}

/// Whether `other` (before `login`) may be a step before it (module doc).
#[must_use]
pub fn is_candidate(login: &Flow, other: &Flow) -> bool {
    let same_place = match (&login.destination, &other.destination) {
        (Some(a), Some(b)) => a == b,
        _ => false,
    };
    let safe = other.request.line.as_ref().is_some_and(|l| {
        l.method.0.eq_ignore_ascii_case(b"GET") || l.method.0.eq_ignore_ascii_case(b"HEAD")
    });
    same_place
        && safe
        && other.response.is_some()
        && on_listener(other, login.connection.listener_addr)
}

/// bn-hke6: whether `other` misses being a candidate only by origin.
///
/// The same destination, `GET` or `HEAD`, with a response, yet not
/// through the proxy on the login's listener (a `requests send`, a replay, a
/// crawl, another listener). Such a flow is never taken implicitly; the
/// person can name it with `macros create --from`.
#[must_use]
pub fn is_near_miss(login: &Flow, other: &Flow) -> bool {
    let same_place = match (&login.destination, &other.destination) {
        (Some(a), Some(b)) => a == b,
        _ => false,
    };
    let safe = other.request.line.as_ref().is_some_and(|l| {
        l.method.0.eq_ignore_ascii_case(b"GET") || l.method.0.eq_ignore_ascii_case(b"HEAD")
    });
    same_place
        && safe
        && other.response.is_some()
        && !on_listener(other, login.connection.listener_addr)
}

/// Recognises a login in a loaded flow.
#[must_use]
pub fn recognise_flow(flow: &Loaded) -> Option<Login> {
    let input = flow.input()?;
    let answer = flow.flow.response.as_ref().map(|r| Answer {
        status: r.line.as_ref().map(|l| l.status),
        headers: &r.headers,
        body: &flow.response_body,
    });
    recognise(&input, answer.as_ref())
}

/// Why a capture could not be built. No message holds a value.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CaptureError {
    /// The flow is not a login.
    #[error(
        "flow {0} is not a login: no password-like field, and no credential field whose response sets a session cookie or returns a token"
    )]
    NotALogin(FlowId),
    /// The flow has no destination or no parsed request line.
    #[error("flow {0} has no request teapot could parse, so it cannot be a macro step")]
    Unparsed(FlowId),
    /// A body or URL that a template cannot hold.
    #[error("flow {flow}: its {part} cannot be written as a macro step ({why})")]
    Unwritable {
        /// The flow.
        flow: FlowId,
        /// `URL`, `body`, `header <name>`.
        part: String,
        /// Why.
        why: String,
    },
    /// A field value at the bound of what is read.
    #[error(
        "flow {flow}: the {location} field `{name}` is longer than {max} bytes, more than a capture reads"
    )]
    TooLong {
        /// The flow.
        flow: FlowId,
        /// Where.
        location: &'static str,
        /// The field.
        name: String,
        /// The bound.
        max: usize,
    },
    /// The macro breaks a rule of the model.
    #[error("the login macro would not be valid: {0}")]
    Invalid(String),
}

/// A secret the capture stores.
#[derive(Debug, Clone)]
pub struct StoredSecret {
    /// Its name.
    pub name: String,
    /// Its value.
    pub value: Secret,
    /// Where it is sent, for the output.
    pub info: CapturedSecret,
}

/// What [`build`] made.
#[derive(Debug, Clone)]
pub struct Capture {
    /// The recognised login.
    pub login: Login,
    /// The login macro.
    pub mac: Macro,
    /// The secrets it refers to, in order of first use.
    pub secrets: Vec<StoredSecret>,
    /// The bearer token from the login's response, the whole header value
    /// (`Bearer <token>`).
    pub bearer: Option<Secret>,
    /// The login's scheme.
    pub scheme: String,
    /// The login's host.
    pub host: String,
    /// The login's port.
    pub port: u16,
    /// Values nothing explains (no values).
    pub gaps: Vec<ReplayGap>,
    /// The macro's steps, for the output.
    pub steps: Vec<CapturedStep>,
    /// Things to say (no values).
    pub notes: Vec<String>,
    /// bn-y9m6: who the login logs in as, when a field says so plainly.
    pub identity: Option<LoginIdentity>,
    learn: Vec<(Headers, CookieRequest)>,
    /// The session the macro's secret references name.
    session: String,
    forbidden: Vec<Secret>,
    /// bn-oy72: every value the capture parsed or learned that is not
    /// empty, with no filter by length or correlation strength: each
    /// request and response cookie of every kept step, passwords, hidden
    /// fields, tokens, `Authorization` values. bn-u8x9: but not a short
    /// value of a plain cookie ([`plain_cookie`]). bn-1yqm: and each
    /// removed redirect value of 4 bytes or more.
    seen: Vec<Secret>,
    /// bn-oy72: the credentials among them (passwords, hidden fields,
    /// tokens, `Authorization` values, explained values): none may be
    /// shorter than four bytes ([`Capture::short_credential`]).
    credentials: Vec<Secret>,
    /// bn-1yqm: the distinct removed redirect values of 4 bytes or more of
    /// the kept steps, and the capture's work budget.
    check: redirect::RemovedCheck,
    /// bn-1yqm (review th-3p9mvf): the work [`Capture::leaks`] was charged.
    leak_allowance: usize,
}

impl Capture {
    /// The login's origin, `scheme://host[:port]` (the port left out when
    /// it is the scheme's default).
    #[must_use]
    pub fn origin(&self) -> String {
        origin_text(&self.scheme, &self.host, self.port)
    }

    /// Learns the `Set-Cookie`s of the kept steps and the login, in order,
    /// into `jar`. Returns how many cookies were stored.
    pub fn learn_into(&self, jar: &mut Jar, now: OffsetDateTime) -> usize {
        self.learn
            .iter()
            .map(|(headers, request)| jar.learn(headers, request, now).stored)
            .sum()
    }

    /// Every value the capture parsed or learned that is not empty, however
    /// short or weak, but a short value of a plain cookie (bn-u8x9) (the
    /// secrecy set): no proposed probe page or rule may
    /// hold one (bn-oy72; `crate::sessions::expiry` fails closed on a short
    /// one), nor a step's path or query ([`Capture::leaks`]).
    #[must_use]
    pub fn seen(&self) -> &[Secret] {
        &self.seen
    }

    /// True when `value`, something the session will store or send outside
    /// the macro (a cookie of its jar, an extra header, a secret, its probe,
    /// rule or identity), holds a removed redirect value as it is or in any
    /// form the macro check reads, or is encoded past those forms (bn-1yqm,
    /// reviews th-3p9mvf, th-mfkfi6). Never true when nothing was removed.
    ///
    /// # Errors
    ///
    /// [`OverBudget`] when the capture's work budget is spent.
    pub fn sink_holds_removed(&self, value: &[u8]) -> Result<bool, OverBudget> {
        self.check.holds(value)
    }

    /// The removed values and the work budget, for a check where the
    /// session is written (review th-30yu3f).
    #[must_use]
    pub fn removed_check(&self) -> RemovedCheck {
        self.check.clone()
    }

    /// True when the capture removed a redirect value of 4 bytes or more.
    #[must_use]
    pub const fn removed_any(&self) -> bool {
        !self.check.matcher.is_empty()
    }

    /// True when a credential the capture saw is shorter than four bytes
    /// (bn-oy72): no check can prove so short a value is absent from the
    /// macro, so the capture is refused.
    #[must_use]
    pub fn short_credential(&self) -> bool {
        self.credentials
            .iter()
            .any(|v| (1..MIN_SECRET_LEN).contains(&v.len()))
    }

    /// True when `text` (the macro file's text) holds a value the capture
    /// saw that must not be written (module doc), or `mac` would store or
    /// send one of the secrecy set ([`Capture::seen`];
    /// [`teapot_store::macros::literal_holds`], bn-oy72): the macro and
    /// the capture's output would carry it.
    ///
    /// bn-1yqm (review th-3p9mvf): the macro's text view and literal forms
    /// are prepared once and searched for every value of 4 bytes or more in
    /// one pass ([`redirect::Matcher`]); only a value a secret holds (which
    /// may set a name aside, bn-39fr) or a shorter one (read as a whole
    /// word) is tested on its own. The work was charged to the capture's
    /// budget when it was built; past it, this is true: nothing is proved.
    #[must_use]
    pub fn leaks(&self, mac: &Macro, text: &[u8]) -> bool {
        let known = secret_values(&self.secrets, &self.session);
        if leak_cost(mac, text.len(), &self.forbidden, &self.seen, &known) > self.leak_allowance {
            return true;
        }
        let exempt = |v: &[u8]| known.iter().any(|s| s.value == v);
        // bn-39fr: the one place a value may stand (the name of a field the
        // macro sets by reference, DVWA's `password=`) is set aside, by
        // the macro's structure (`mask_exempt`), never by text pattern.
        let (own, shared): (Vec<&[u8]>, Vec<&[u8]>) = self
            .forbidden
            .iter()
            .map(|v| v.expose_secret().as_bytes())
            .filter(|v| !v.is_empty())
            .partition(|v| exempt(v));
        if !shared.is_empty() {
            count_leak_work(1, text.len());
            let plain = canonical_toml(&text_view(mac, b"", &[])).ok();
            // Not writable as text: nothing is exempt.
            let text = plain.as_ref().map_or(text, |t| t.as_bytes());
            if redirect::Matcher::new(&shared).found_in(text) {
                return true;
            }
        }
        for v in own {
            count_leak_work(1, text.len());
            let view = canonical_toml(&text_view(mac, v, &known)).ok();
            let text = view.as_ref().map_or(text, |t| t.as_bytes());
            if memchr::memmem::find(text, v).is_some() {
                return true;
            }
        }
        let (own, shared): (Vec<&[u8]>, Vec<&[u8]>) = self
            .seen
            .iter()
            .map(|v| v.expose_secret().as_bytes())
            .filter(|v| !v.is_empty())
            .partition(|v| exempt(v) || v.len() < MIN_SECRET_LEN);
        if !shared.is_empty() {
            let forms = literal_forms(mac);
            count_leak_work(1, forms.iter().map(Vec::len).sum());
            let matcher = redirect::Matcher::new(&shared);
            if forms.iter().any(|f| matcher.found_in(f)) {
                return true;
            }
        }
        own.into_iter().any(|v| {
            count_leak_work(1, 0);
            literal_holds(mac, &[v], &known)
        })
    }
}

/// The secrets of `list` as the macro's references name them in `session`.
fn secret_values(list: &[StoredSecret], session: &str) -> Vec<SecretValue> {
    list.iter()
        .map(|s| SecretValue {
            session: session.to_owned(),
            name: s.name.clone(),
            value: s.value.expose_secret().as_bytes().to_vec(),
        })
        .collect()
}

/// The bytes of every literal text of `mac` that [`literal_forms`] reads
/// (a base64 body counted twice: as stored and decoded).
fn literal_bytes(mac: &Macro) -> usize {
    mac.steps
        .iter()
        .map(|step| {
            let r = &step.request;
            let body = match &r.body {
                Some(Body::Text(t)) => t.masked("\0").len(),
                Some(Body::Base64(b)) => b.len().saturating_mul(2),
                None => 0,
            };
            r.method.len()
                + r.url.masked("\0").len()
                + r.headers
                    .iter()
                    .map(|HeaderLine(n, v)| n.len() + v.masked("\0").len())
                    .sum::<usize>()
                + body
                + step
                    .substitute
                    .iter()
                    .map(|s| s.value.masked("\0").len())
                    .sum::<usize>()
                + step.extract.iter().map(|e| e.expr.len()).sum::<usize>()
        })
        .sum()
}

/// Most [`literal_forms`] of each literal byte: as is, and up to three
/// percent rounds each with `+` kept and as a space.
const LITERAL_FORMS: usize = 7;

/// The bytes [`Capture::leaks`] prepares and scans for `mac` (its file text
/// `text_len` bytes) and the values `forbidden` and `seen`: the text once
/// and again per value a secret holds; the literal forms once and again
/// per value a secret holds or shorter than 4 bytes (review th-3p9mvf).
fn leak_cost(
    mac: &Macro,
    text_len: usize,
    forbidden: &[Secret],
    seen: &[Secret],
    known: &[SecretValue],
) -> usize {
    let exempt = |v: &Secret| {
        known
            .iter()
            .any(|s| s.value == v.expose_secret().as_bytes())
    };
    let own_text = forbidden.iter().filter(|v| exempt(v)).count();
    let own_forms = seen
        .iter()
        .filter(|v| exempt(v) || (1..MIN_SECRET_LEN).contains(&v.len()))
        .count();
    let forms = literal_bytes(mac).saturating_mul(LITERAL_FORMS);
    text_len
        .saturating_mul(own_text + 1)
        .saturating_add(forms.saturating_mul(own_forms + 1))
}

#[cfg(test)]
thread_local! {
    /// Test-only: what [`Capture::leaks`] did on this thread: how many
    /// times it prepared the macro's forms or text view, and how many bytes
    /// it searched.
    pub static LEAK_WORK: std::cell::Cell<(usize, usize)> = const { std::cell::Cell::new((0, 0)) };
}

#[cfg(test)]
fn count_leak_work(prepared: usize, bytes: usize) {
    LEAK_WORK.with(|w| {
        let (p, b) = w.get();
        w.set((p + prepared, b + bytes));
    });
}

#[cfg(not(test))]
const fn count_leak_work(_: usize, _: usize) {}

/// `scheme://host[:port]`.
#[must_use]
pub fn origin_text(scheme: &str, host: &str, port: u16) -> String {
    let host = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host.to_owned()
    };
    let default = matches!((scheme, port), ("http", 80) | ("https", 443));
    if default {
        format!("{scheme}://{host}")
    } else {
        format!("{scheme}://{host}:{port}")
    }
}

/// A field or header name made a secret name: letters, digits, `_` and
/// `-`, starting with a letter or digit, at most 64 bytes; `secret` when
/// nothing is left.
#[must_use]
pub fn secret_name(raw: &str) -> String {
    let mapped: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
                c
            } else {
                '_'
            }
        })
        .collect();
    let trimmed = mapped.trim_start_matches(|c: char| !c.is_ascii_alphanumeric());
    let mut out: String = trimmed.chars().take(60).collect();
    if out.is_empty() {
        "secret".clone_into(&mut out);
    }
    out
}

/// bn-u8x9 (owner decision 2026-12-04): true for a plain short cookie.
///
/// Its value is left out of the capture's secrecy set ([`Capture::seen`]):
/// it is 1, 2 or 3 bytes long and the cookie's name is not strict
/// ([`strict_cookie_name`]). So short a value is guessable and carries no
/// secrecy (`lang=en`, `consent=1`): it neither refuses a capture nor
/// withholds the automatic probe. The rule is by value class: it is asked
/// only of a cookie value. A password, hidden field, token or
/// `Authorization` value of any length stays in the set, and so does the
/// same bytes reached by any of those.
#[must_use]
pub fn plain_cookie(name: &str, value: &[u8]) -> bool {
    (1..MIN_SECRET_LEN).contains(&value.len()) && !strict_cookie_name(name)
}

/// bn-u8x9: a cookie name whose value stays in the secrecy set at every
/// length: a sensitive name for the redactor (`sid`, `session`, `token`,
/// `auth`), a session-like name (`teapot_core::session::login`), a
/// credential-like name for correlation, or no name at all.
fn strict_cookie_name(name: &str) -> bool {
    let name = name.trim();
    name.is_empty()
        || Redactor::standard().is_sensitive_name(name.as_bytes())
        || is_session_cookie_name(name)
        || is_credential_name(name)
}

/// What [`build`] is told.
#[derive(Debug, Clone, Copy)]
pub struct Options<'a> {
    /// The session the secrets belong to.
    pub session: &'a str,
    /// The macro's name.
    pub macro_name: &'a str,
    /// `--hide-field` names.
    pub secret_fields: &'a [String],
    /// bn-1yqm (review th-3p9mvf): the bytes the capture's checks may
    /// prepare and scan ([`WORK_BUDGET`] for a command; smaller in tests).
    pub work_budget: usize,
}

/// Why a step whose JSON body repeats a key is refused (bn-3pn5).
pub(crate) const DUPLICATE_JSON_KEY: &str = "its JSON body names one key twice in one object; servers differ on which value they read, and teapot reads only the last, so it cannot check the other value; send the login with each key once and capture it again";

const fn location_word(location: Location) -> &'static str {
    match location {
        Location::Query => "query",
        Location::Form => "form",
        Location::Json => "json",
        Location::Multipart => "multipart",
        Location::Cookie => "cookie",
        Location::Header => "header",
        Location::Path => "path",
        _ => "other",
    }
}

const fn why_word(why: Why) -> &'static str {
    match why {
        Why::NotFound => "not-found",
        Why::Encoded { .. } => "encoded",
        Why::NoRule { .. } => "no-rule",
        Why::NoSubstitution => "no-substitution",
        _ => "limit",
    }
}

/// One place in a request a reference goes, by parameter.
#[derive(Debug, Clone)]
struct Assign {
    location: Location,
    name: String,
    /// `None`: every occurrence.
    occurrence: Option<usize>,
    reference: Reference,
}

/// The work of one kept step.
#[derive(Debug, Default)]
struct Plan {
    assigns: Vec<Assign>,
    /// Header values set whole: lower-case name, occurrence, template.
    headers: Vec<(String, usize, Template)>,
    extract: Vec<Extract>,
    substitute: Vec<Sub>,
}

/// The secrets a capture stores. bn-373o (review th-38n06q, bn-1y09):
/// keyed by value, so a reference always resolves to the exact value of the
/// parameter it replaces: each distinct value gets its own secret (named
/// after the first place that sends it, `_2`, `_3` for a later distinct
/// value under the same name), and the same value sent again reuses its
/// secret.
struct Secrets<'a> {
    session: &'a str,
    list: Vec<StoredSecret>,
    by_value: BTreeMap<String, String>,
}

impl Secrets<'_> {
    /// False when `reference` is one of these secrets and holds another
    /// value than `value`; true for any other reference.
    fn holds(&self, reference: &Reference, value: &str) -> bool {
        let Reference::Secret { name, .. } = reference else {
            return true;
        };
        self.list
            .iter()
            .find(|s| &s.name == name)
            .is_none_or(|s| s.value.expose_secret() == value)
    }

    /// The secret holding `value`, made when new (its info names `step`,
    /// `location` and `name`).
    fn get(&mut self, step: u32, location: &str, name: &str, value: &str, why: &str) -> Reference {
        let secret = if let Some(found) = self.by_value.get(value) {
            found.clone()
        } else {
            let base = secret_name(name);
            let mut chosen = base.clone();
            let mut n = 2;
            while self.list.iter().any(|s| s.name == chosen) {
                chosen = format!("{base}_{n}");
                n += 1;
            }
            self.list.push(StoredSecret {
                name: chosen.clone(),
                value: Secret::new(value),
                info: CapturedSecret {
                    name: chosen.clone(),
                    step,
                    location: location.to_owned(),
                    field: name.to_owned(),
                    why: why.to_owned(),
                },
            });
            self.by_value.insert(value.to_owned(), chosen.clone());
            chosen
        };
        Reference::Secret {
            session: self.session.to_owned(),
            name: secret,
        }
    }
}

fn ref_template(reference: Reference) -> Template {
    Template::from_pieces(vec![Piece::Ref(reference)])
}

/// Builds the capture of `login` with the candidates `earlier` (oldest
/// first, each accepted by [`is_candidate`]). Pure.
///
/// # Errors
///
/// [`CaptureError`]; no message holds a value.
#[allow(clippy::too_many_lines)]
pub fn build(
    login: &Loaded,
    earlier: &[Loaded],
    options: Options<'_>,
) -> Result<Capture, CaptureError> {
    let id = login.id();
    // bn-1yqm: the redirect fields of every flow are removed before anything
    // reads them; what was removed, and why a flow cannot be proved free of
    // a redirect value (refused below when the flow is a kept step).
    //
    // bn-1yqm (reviews th-3p9mvf, th-jfo93b): one budget for the whole
    // capture, made first and charged before each piece of work, the
    // removal itself included.
    let budget = redirect::Budget::new(options.work_budget);
    let over_budget = || CaptureError::Unwritable {
        flow: id,
        part: "macro".to_owned(),
        why: "work budget: the capture is too large to check for every value it removed or saw"
            .to_owned(),
    };
    let mut dropped: BTreeMap<u64, Vec<redirect::Dropped>> = BTreeMap::new();
    let mut unchecked: BTreeMap<u64, redirect::Unchecked> = BTreeMap::new();
    let mut strip = |f: &Loaded| -> Result<Loaded, CaptureError> {
        let out = redirect::without_redirects(f, &budget).map_err(|_| over_budget())?;
        if !out.dropped.is_empty() {
            dropped.insert(f.id().0, out.dropped);
        }
        if let Some(why) = out.unchecked {
            unchecked.insert(f.id().0, why);
        }
        Ok(out.flow)
    };
    let login = &strip(login)?;
    let earlier: &[Loaded] = &earlier
        .iter()
        .map(&mut strip)
        .collect::<Result<Vec<_>, _>>()?;
    // A login whose body teapot cannot read is no login it can recognise;
    // it is refused for that reason, which names the part (bn-26rd, with the
    // one body gate: a doubted body reads no fields).
    let recognised = recognise_flow(login).ok_or_else(|| {
        unchecked
            .get(&id.0)
            .map_or(CaptureError::NotALogin(id), |why| {
                CaptureError::Unwritable {
                    flow: id,
                    part: why.part.clone(),
                    why: why.why.clone(),
                }
            })
    })?;
    let destination = login
        .flow
        .destination
        .clone()
        .ok_or(CaptureError::Unparsed(id))?;
    let flows: Vec<&Loaded> = earlier
        .iter()
        .filter(|f| f.exchange().is_some())
        .chain(std::iter::once(login))
        .collect();
    let exchanges: Vec<Exchange<'_>> = flows.iter().filter_map(|f| f.exchange()).collect();
    if exchanges.len() != flows.len() {
        return Err(CaptureError::Unparsed(id));
    }
    let last = flows.len() - 1;
    let correlation = correlate(&exchanges);
    let rules = Redactor::standard();
    // bn-u8x9 (review th-2rxtd5): the analysis, which says when a limit cut
    // it, not only its parameters.
    let analyses: Vec<shape::Analysis> = exchanges
        .iter()
        .map(|e| shape::analyze(&e.request))
        .collect();
    let truncated: Vec<bool> = analyses.iter().map(|a| a.truncated).collect();
    let params: Vec<Vec<Param>> = analyses.into_iter().map(|a| a.params).collect();
    let explained_at = |step: usize, location: Location, name: &str| {
        correlation
            .explained
            .iter()
            .any(|e| e.step == step && e.location == location && e.name == name)
    };

    // The typed secrets of the login.
    let named = |f: &Field| {
        options
            .secret_fields
            .iter()
            .any(|s| s.eq_ignore_ascii_case(&f.name) || s.eq_ignore_ascii_case(&f.leaf))
    };
    let typed: BTreeSet<(Location, String)> = recognised
        .fields
        .iter()
        .filter(|f| {
            f.role == Role::Password
                || named(f)
                || ((f.role == Role::Credential
                    || (f.role != Role::AntiForgery && rules.is_sensitive_name(f.leaf.as_bytes())))
                    && !explained_at(last, f.location, &f.name))
        })
        .map(|f| (f.location, f.name.clone()))
        .collect();
    let is_typed = |step: usize, location: Location, name: &str| {
        step == last && typed.contains(&(location, name.to_owned()))
    };
    let identity = identity_of(&params[last], |p| is_typed(last, p.location, &p.name));

    // The steps kept: the login, and back through what explains its values.
    let mut kept: BTreeSet<usize> = BTreeSet::from([last]);
    loop {
        let before = kept.len();
        for e in &correlation.explained {
            if kept.contains(&e.step) && !is_typed(e.step, e.location, &e.name) {
                kept.insert(e.source_step);
            }
        }
        if kept.len() == before {
            break;
        }
    }
    let order: Vec<usize> = kept.iter().copied().collect();
    // bn-1yqm: fail closed. A kept step that may hold a redirect value
    // teapot could not remove or check refuses the capture, naming the part
    // and the reason, never a value.
    if let Some((step, why)) = order
        .iter()
        .find_map(|&s| unchecked.get(&flows[s].id().0).map(|u| (s, u)))
    {
        return Err(CaptureError::Unwritable {
            flow: flows[step].id(),
            part: why.part.clone(),
            why: why.why.clone(),
        });
    }
    // bn-u8x9 (review th-2rxtd5): fail closed. A kept step whose parameter
    // analysis a limit cut (more than `MAX_PARAMS` parameters, a query or
    // body longer than is read, too many key names, a multipart disposition
    // read only in part) may hold a secret past what was read, which
    // nothing could check; the capture is refused, naming the reason and no
    // value.
    // bn-3pn5 (review cr-21i0w9): a JSON body that names one key twice is
    // read by its last member only, so an earlier value would be written
    // to the macro and checked by nothing. The redirect check above names
    // it for the bodies it judges; this holds for every kept step, before
    // the limit rule below (which `shape` also trips for it).
    if let Some(&step) = order
        .iter()
        .find(|&&s| shape::json_body_with_duplicate_key(&exchanges[s].request))
    {
        return Err(CaptureError::Unwritable {
            flow: flows[step].id(),
            part: "JSON body".to_owned(),
            why: DUPLICATE_JSON_KEY.to_owned(),
        });
    }
    if let Some(&step) = order.iter().find(|&&s| truncated[s]) {
        return Err(CaptureError::Unwritable {
            flow: flows[step].id(),
            part: "request".to_owned(),
            why: format!(
                "it holds more than {} parameters, or a longer query, body or more key names than a capture reads, so teapot cannot check every value in it",
                shape::MAX_PARAMS
            ),
        });
    }
    let number = |step: usize| -> u32 {
        u32::try_from(order.iter().position(|&s| s == step).unwrap_or(0) + 1).unwrap_or(u32::MAX)
    };

    let mut plans: BTreeMap<usize, Plan> = order.iter().map(|&s| (s, Plan::default())).collect();
    let mut forbidden: Vec<Secret> = Vec::new();
    // bn-oy72: the credentials (none may be short) and every other value
    // seen (cookies, a user name), unfiltered.
    let mut credentials: Vec<Secret> = Vec::new();
    let mut seen: Vec<Secret> = Vec::new();
    let mut secrets = Secrets {
        session: options.session,
        list: Vec::new(),
        by_value: BTreeMap::new(),
    };

    // Explained values: the variable, its rule and its substitution.
    let mut rules_used: BTreeSet<(usize, usize)> = BTreeSet::new();
    for e in &correlation.explained {
        if !kept.contains(&e.step) || is_typed(e.step, e.location, &e.name) || e.cookie_jar {
            continue;
        }
        if e.location == Location::Cookie {
            continue;
        }
        let Some(sub) = correlation
            .steps
            .get(e.step)
            .and_then(|s| s.substitute.get(e.substitute))
        else {
            continue;
        };
        if let Some(p) = params[e.step]
            .iter()
            .find(|p| p.location == e.location && p.name == e.name && p.occurrence == e.occurrence)
        {
            forbidden.push(Secret::new(p.value.as_str()));
            credentials.push(Secret::new(p.value.as_str()));
        }
        rules_used.insert((e.source_step, e.rule));
        let plan = plans.entry(e.step).or_default();
        if e.location == Location::Header {
            plan.headers
                .push((e.name.to_ascii_lowercase(), e.occurrence, sub.value.clone()));
        } else if e.location != Location::Path {
            plan.assigns.push(Assign {
                location: e.location,
                name: e.name.clone(),
                occurrence: Some(e.occurrence),
                reference: Reference::Var(e.variable.clone()),
            });
        }
        plan.substitute.push(sub.clone());
    }
    for (source, rule) in &rules_used {
        if let Some(rule) = correlation
            .steps
            .get(*source)
            .and_then(|s| s.extract.get(*rule))
            && let Some(plan) = plans.get_mut(source)
            && !plan.extract.contains(rule)
        {
            plan.extract.push(rule.clone());
        }
    }

    // Typed secrets of the login: every occurrence, each referring to the
    // secret that holds its own value (bn-373o, review th-38n06q).
    for (location, name) in &typed {
        let field = recognised
            .fields
            .iter()
            .find(|f| f.location == *location && &f.name == name);
        let why = match field.map(|f| f.role) {
            Some(Role::Password) => "password",
            Some(Role::User | Role::Other | Role::AntiForgery) if field.is_some_and(named) => {
                "user"
            }
            _ => "credential",
        };
        for p in params[last]
            .iter()
            .filter(|p| p.location == *location && &p.name == name)
        {
            if p.value.len() >= shape::MAX_VALUE {
                return Err(CaptureError::TooLong {
                    flow: id,
                    location: location_word(*location),
                    name: name.clone(),
                    max: shape::MAX_VALUE,
                });
            }
            forbidden.push(Secret::new(p.value.as_str()));
            // A user name is no credential; it is checked as a cookie is.
            if field.is_some_and(|f| f.role == Role::User) {
                seen.push(Secret::new(p.value.as_str()));
            } else {
                credentials.push(Secret::new(p.value.as_str()));
            }
            let reference =
                secrets.get(number(last), location_word(*location), name, &p.value, why);
            assign_encoded(plans.entry(last).or_default(), &params[last], p, reference);
        }
    }

    // Values nothing explains. bn-373o: every send in a kept step, not
    // only the first: correlation reports a value once, at its first
    // request, which may be a flow the capture does not keep; its resends
    // (`Correlation::resent`) are judged by the same rule.
    let mut unexplained: Vec<&Unexplained> = correlation
        .unexplained
        .iter()
        .chain(&correlation.resent)
        .collect();
    unexplained.sort_by_key(|u| u.step);
    let mut gaps = Vec::new();
    for u in unexplained {
        if !kept.contains(&u.step) || is_typed(u.step, u.location, &u.name) {
            continue;
        }
        let sensitive = u.credential_name || rules.is_sensitive_name(u.name.as_bytes());
        let counts = match u.location {
            Location::Cookie => sensitive || is_session_cookie_name(&u.name),
            // A credential header is stored below; other headers are the
            // client's own constant values.
            Location::Header => false,
            _ => true,
        };
        if !counts {
            continue;
        }
        gaps.push(ReplayGap {
            step: number(u.step),
            location: location_word(u.location).to_owned(),
            name: u.name.clone(),
            size: u.len() as u64,
            why: why_word(u.why).to_owned(),
        });
        forbidden.push(u.value().clone());
        if u.location == Location::Cookie {
            if !plain_cookie(&u.name, u.value().expose_secret().as_bytes()) {
                seen.push(u.value().clone());
            }
        } else {
            credentials.push(u.value().clone());
        }
        if sensitive
            && matches!(
                u.location,
                Location::Query | Location::Form | Location::Json | Location::Multipart
            )
        {
            let reference = secrets.get(
                number(u.step),
                location_word(u.location),
                &u.name,
                u.value().expose_secret(),
                "unexplained",
            );
            if let Some(p) = params[u.step].iter().find(|p| {
                p.location == u.location && p.name == u.name && p.occurrence == u.occurrence
            }) {
                assign_encoded(
                    plans.entry(u.step).or_default(),
                    &params[u.step],
                    p,
                    reference,
                );
            }
        }
    }

    // The bearer token.
    let mut bearer = None;
    if let Some(pointer) = &recognised.bearer
        && let Some(token) = serde_json::from_slice::<serde_json::Value>(&login.response_body)
            .ok()
            .and_then(|v| {
                v.pointer(pointer)
                    .and_then(|t| t.as_str().map(str::to_owned))
            })
    {
        forbidden.push(Secret::new(token.as_str()));
        credentials.push(Secret::new(token.as_str()));
        bearer = Some(Secret::new(format!("Bearer {token}")));
        // bn-k64x: a fresh login puts this variable into the session's
        // `Authorization` header.
        plans.entry(last).or_default().extract.push(Extract {
            name: BEARER_VARIABLE.to_owned(),
            from: ExtractFrom::JsonPointer,
            expr: pointer.clone(),
        });
    }

    // Each kept step written.
    let mut steps = Vec::new();
    let mut shown = Vec::new();
    let mut learn = Vec::new();
    for &step in &order {
        let flow = flows[step];
        let input = &exchanges[step].request;
        let plan = plans.remove(&step).unwrap_or_default();
        let request = write_request(
            flow,
            input,
            &params[step],
            &plan,
            number(step),
            &rules,
            &mut secrets,
            &mut credentials,
        )?;
        if let Some(response) = &flow.flow.response {
            if let Ok(cookie_request) = CookieRequest::new(
                &destination.scheme.to_string(),
                authority(&destination).as_bytes(),
                input.path,
            ) {
                learn.push((response.headers.clone(), cookie_request));
            }
            for line in response.headers.get_all(b"set-cookie") {
                if let Ok(c) = parse_set_cookie(line) {
                    // bn-oy72: secrecy is not length. bn-u8x9: but a
                    // short value of a plain cookie is no secret.
                    if !plain_cookie(&c.name, c.value.expose_secret().as_bytes()) {
                        seen.push(c.value.clone());
                    }
                    if c.value.len() >= 4 {
                        forbidden.push(c.value);
                    }
                }
            }
        }
        if let Some(cookies) = input.headers.map(|h| h.get_all(b"cookie")) {
            for line in cookies {
                for pair in String::from_utf8_lossy(line).split(';') {
                    if let Some((n, v)) = pair.split_once('=') {
                        // bn-oy72: secrecy is not correlation strength.
                        // bn-u8x9: a short value of a plain cookie is no
                        // secret.
                        if !plain_cookie(n, v.trim().as_bytes()) {
                            seen.push(Secret::new(v.trim()));
                        }
                        if strength(v.trim()) != Strength::Weak {
                            forbidden.push(Secret::new(v.trim()));
                        }
                    }
                }
            }
        }
        if let Some(auth) = input.headers.and_then(|h| h.get(b"authorization")) {
            let auth = String::from_utf8_lossy(auth);
            let auth = auth.trim();
            credentials.push(Secret::new(auth));
            if let Some((_, credential)) = auth.split_once(' ') {
                credentials.push(Secret::new(credential.trim()));
            }
        }
        shown.push(CapturedStep {
            step: number(step),
            flow: flow.id().0,
            method: String::from_utf8_lossy(input.method).into_owned(),
            path: shape::analyze(input).shape.template().to_owned(),
            state_changing: step == last,
            extracts: u32::try_from(plan.extract.len()).unwrap_or(u32::MAX),
            substitutes: u32::try_from(plan.substitute.len()).unwrap_or(u32::MAX),
        });
        steps.push(Step {
            state_changing: step == last,
            compute: None,
            request,
            extract: plan.extract,
            substitute: plan.substitute,
        });
    }
    forbidden.extend(credentials.iter().cloned());
    forbidden.extend(secrets.list.iter().map(|s| s.value.clone()));
    // bn-1yqm: every distinct removed redirect value of 4 bytes or more of
    // a kept step (review th-3p9mvf: only flows that become steps; a value
    // of a flow left out is never written) joins the secrecy set:
    // `Capture::leaks` (`literal_holds`) then refuses a copy of one anywhere
    // in the macro, raw or percent-decoded, and no probe page or rule holds
    // one. An empty value and `/` carry nothing; any other shorter value was
    // refused above. Past `MAX_REMOVED` values or `MAX_REMOVED_BYTES` bytes
    // the capture is refused: the checks below are bounded by them.
    let distinct: BTreeSet<&str> = order
        .iter()
        .filter_map(|&s| dropped.get(&flows[s].id().0))
        .flatten()
        .map(|d| d.value.expose_secret())
        .filter(|v| v.len() >= MIN_SECRET_LEN)
        .collect();
    if distinct.len() > redirect::MAX_REMOVED
        || distinct.iter().map(|v| v.len()).sum::<usize>() > redirect::MAX_REMOVED_BYTES
    {
        return Err(CaptureError::Unwritable {
            flow: id,
            part: "redirect fields".to_owned(),
            why: format!(
                "the kept steps send more than {} distinct redirect values or {} bytes of them, more than a capture checks",
                redirect::MAX_REMOVED,
                redirect::MAX_REMOVED_BYTES
            ),
        });
    }
    let removed: Vec<Secret> = distinct.into_iter().map(Secret::new).collect();
    forbidden.extend(removed.iter().cloned());
    // bn-1yqm (review th-3p9mvf): one automaton over every removed value,
    // so a text is scanned once whatever their number.
    seen.extend(forbidden.iter().cloned());
    seen.retain(|v| !v.is_empty());
    forbidden.retain(|v| v.len() >= 4);
    // bn-1yqm: the macro check reads percent escapes, not JSON's (`\/`,
    // `\u002f`): a kept step's JSON body is read key by key and string by
    // string through JSON's escapes, in the same forms.
    let searched: Vec<&[u8]> = removed
        .iter()
        .map(|v| v.expose_secret().as_bytes())
        .collect();
    let check = redirect::RemovedCheck {
        matcher: redirect::Matcher::new(&searched),
        budget: budget.clone(),
    };
    // bn-1yqm (review th-3p9mvf): the session keeps and sends more than the
    // macro: its stored secrets (passwords, `--hide-field`, sensitive
    // unexplained fields), the cookies learned into its jar, and its extra
    // `Authorization` header. A removed value in one of those, as it is or
    // in any form the macro check reads, refuses the capture; no secret
    // reference makes it exempt. (The session's origin and login macro name
    // are the macro's URL and name, which the macro check reads; its expiry
    // rules are checked against every value the capture saw.)
    let cookies = learn
        .iter()
        .flat_map(|(headers, _)| headers.get_all(b"set-cookie"));
    let sinks = secrets
        .list
        .iter()
        .map(|s| ("secret", s.value.expose_secret().as_bytes()))
        .chain(cookies.map(|line| ("cookie", line)))
        .chain(
            bearer
                .iter()
                .map(|b| ("header", b.expose_secret().as_bytes())),
        );
    for (kind, value) in sinks {
        if check.holds(value).map_err(|_| over_budget())? {
            return Err(CaptureError::Unwritable {
                flow: id,
                part: "redirect fields".to_owned(),
                why: format!(
                    "a redirect value was left out, and the session would store or send a copy of it in a {kind}"
                ),
            });
        }
    }
    for &step in &order {
        let Some(input) = flows[step].input() else {
            continue;
        };
        if !redirect::json_holds(&input, &check).map_err(|_| over_budget())? {
            continue;
        }
        return Err(CaptureError::Unwritable {
            flow: flows[step].id(),
            part: "JSON body".to_owned(),
            why: "read through JSON's escapes and the percent decodings the macro check reads, it holds a copy of a redirect value that was left out, or text encoded more deeply than teapot reads".to_owned(),
        });
    }
    // bn-oy72: a field name shown only when it passes the disclosure gate
    // against every value the capture saw.
    let values: Vec<Vec<u8>> = seen
        .iter()
        .map(|v| v.expose_secret().as_bytes().to_vec())
        .collect();
    let gated = |name: &str| {
        if super::expiry::disclosed_safely(name, &values) {
            name.to_owned()
        } else {
            HIDDEN_FIELD.to_owned()
        }
    };
    for gap in &mut gaps {
        gap.name = gated(&gap.name);
    }
    for secret in &mut secrets.list {
        secret.info.field = gated(&secret.info.field);
    }
    // bn-3pn5: a JSON secret is written again by a `json:` substitution,
    // escaped, so a quote or backslash in it needs no note.
    let mut notes: Vec<String> = Vec::new();
    // bn-1yqm: the redirect fields left out of a kept step, by name only.
    for &step in &order {
        let Some(left_out) = dropped.get(&flows[step].id().0) else {
            continue;
        };
        let fields: BTreeSet<String> = left_out
            .iter()
            .map(|d| format!("{} field `{}`", location_word(d.location), gated(d.name)))
            .collect();
        notes.push(format!(
            "step {}: the redirect {} was left out of the macro and its value is not stored; if the login needs it, the macro may not replay",
            number(step),
            fields.into_iter().collect::<Vec<_>>().join(", ")
        ));
    }
    // The steps shown: a method by the offer's label, a path only when it
    // passes the gate.
    for step in &mut shown {
        step.method = super::offer::method_label(&step.method, &values);
        if !super::expiry::disclosed_safely(&step.path, &values) {
            HIDDEN_PATH.clone_into(&mut step.path);
        }
    }

    let mac = Macro::new(options.macro_name, steps);
    mac.validate()
        .map_err(|p| CaptureError::Invalid(p.to_string()))?;
    // bn-1yqm: every literal of the macro, in its decoded forms and their
    // frontier (`+` as a space, one more percent round; review th-3k08yf),
    // prepared once and searched for every removed value (th-3p9mvf). A
    // copy refuses the capture, and so does a text still encoded past the
    // rounds read.
    if !check.matcher.is_empty() {
        budget
            .charge(literal_bytes(&mac).saturating_mul(redirect::FORMS_PER_BYTE))
            .map_err(|_| over_budget())?;
        let prepared = redirect::Prepared::new(literal_forms(&mac));
        if prepared.encoded || prepared.holds(&check.matcher) {
            return Err(CaptureError::Unwritable {
                flow: id,
                part: "macro".to_owned(),
                why: "a redirect value was left out, and a text of the macro holds a copy of it in a spelling teapot reads, or is encoded more deeply than teapot reads, so a copy could hide in it".to_owned(),
            });
        }
    }
    // bn-1yqm (review th-3p9mvf): each value once, and the final leak check
    // charged to the same budget now, before it runs.
    dedup_values(&mut forbidden);
    dedup_values(&mut seen);
    budget
        .charge(literal_bytes(&mac).saturating_mul(2))
        .map_err(|_| over_budget())?;
    let text = canonical_toml(&mac).map_err(|e| CaptureError::Invalid(e.to_string()))?;
    let known = secret_values(&secrets.list, options.session);
    let leak_allowance = leak_cost(&mac, text.len(), &forbidden, &seen, &known);
    budget.charge(leak_allowance).map_err(|_| over_budget())?;
    Ok(Capture {
        login: recognised,
        mac,
        secrets: secrets.list,
        bearer,
        scheme: destination.scheme.to_string(),
        host: destination.host.clone(),
        port: destination.port,
        gaps,
        steps: shown,
        notes,
        // bn-oy72: a name shown only when it overlaps no value the
        // capture saw.
        identity: identity.and_then(|i| {
            let mut values = identity_values(&params[last], &i, &flows[last].flow);
            values.extend(seen.iter().map(|v| v.expose_secret().as_bytes().to_vec()));
            clear_identity(i, &values)
        }),
        learn,
        session: options.session.to_owned(),
        forbidden,
        seen,
        credentials,
        check,
        leak_allowance,
    })
}

/// `values` with each value kept once, in order.
fn dedup_values(values: &mut Vec<Secret>) {
    let mut kept: HashSet<Vec<u8>> = HashSet::new();
    values.retain(|v| kept.insert(v.expose_secret().as_bytes().to_vec()));
}

/// The field names that name who logs in (bn-y9m6), compared ignoring case.
pub const IDENTITY_FIELDS: [&str; 4] = ["username", "user", "login", "email"];

/// The longest identity value shown; a longer one is not shown.
pub const MAX_IDENTITY: usize = 256;

/// bn-oy72: who `flow` logs in as, for the name a session offer suggests.
///
/// It is the name [`build`] would show, when the field is not
/// credential-like and the value overlaps (either way, raw or percent-decoded) none of the
/// login's other values: its other fields, its request's cookie and
/// `Authorization` values, the cookies its answer sets, and `extra` (a
/// token its answer gives).
#[must_use]
pub fn identity(flow: &Loaded, extra: &[Vec<u8>]) -> Option<LoginIdentity> {
    let input = flow.input()?;
    let params = shape::params(&input);
    let found = identity_of(&params, |p| is_credential_name(&p.name))?;
    let mut values = identity_values(&params, &found, &flow.flow);
    values.extend(extra.iter().cloned());
    clear_identity(found, &values)
}

/// The values of a login a name made from its identity field must not
/// overlap (bn-oy72): every other parameter's value, the request's cookie
/// and `Authorization` values, and the values of the `Set-Cookie`s of its
/// answer.
fn identity_values(params: &[Param], identity: &LoginIdentity, flow: &Flow) -> Vec<Vec<u8>> {
    let mut out: Vec<Vec<u8>> = params
        .iter()
        .filter(|p| {
            !(matches!(p.location, Location::Form | Location::Json)
                && p.name.trim_start_matches("$.") == identity.field)
        })
        .map(|p| p.value.as_bytes().to_vec())
        .collect();
    out.extend(super::expiry::request_values(&flow.request.headers));
    if let Some(response) = &flow.response {
        out.extend(
            response
                .headers
                .get_all(b"set-cookie")
                .filter_map(|line| parse_set_cookie(line).ok())
                .map(|c| c.value.expose_secret().as_bytes().to_vec()),
        );
    }
    out
}

/// `identity`, unless its value overlaps one of `values`
/// ([`teapot_store::macros::overlaps`]).
fn clear_identity(identity: LoginIdentity, values: &[Vec<u8>]) -> Option<LoginIdentity> {
    let gate: Vec<&[u8]> = values.iter().map(Vec::as_slice).collect();
    (!teapot_store::macros::overlaps(identity.value.as_bytes(), &gate)
        && super::expiry::disclosed_safely(&identity.value, values)
        && super::expiry::disclosed_safely(&identity.field, values))
    .then_some(identity)
}

/// Every value of a login (bn-oy72): its request's parameters, cookie and
/// `Authorization` values, and the cookies its answer sets.
#[must_use]
pub fn login_values(flow: &Loaded) -> Vec<Vec<u8>> {
    let mut out: Vec<Vec<u8>> = flow.input().map_or_default(|input| {
        shape::params(&input)
            .iter()
            .map(|p| p.value.as_bytes().to_vec())
            .collect()
    });
    out.extend(super::expiry::request_values(&flow.flow.request.headers));
    if let Some(response) = &flow.flow.response {
        out.extend(
            response
                .headers
                .get_all(b"set-cookie")
                .filter_map(|line| parse_set_cookie(line).ok())
                .map(|c| c.value.expose_secret().as_bytes().to_vec()),
        );
    }
    out
}

/// bn-y9m6: the first form or JSON field of the login request named one of
/// [`IDENTITY_FIELDS`], with its value, unless it is stored as a secret
/// (`secret`: a credential-like name or `--hide-field`). No other field,
/// and never the password, is ever looked at for its value.
fn identity_of(params: &[Param], secret: impl Fn(&Param) -> bool) -> Option<LoginIdentity> {
    let named = |p: &&Param| {
        let leaf = match p.location {
            Location::Form => p.name.as_str(),
            // `$.username`: a top-level field only.
            Location::Json => match p.name.strip_prefix("$.") {
                Some(leaf) if !leaf.contains(['.', '[']) => leaf,
                _ => return false,
            },
            _ => return false,
        };
        IDENTITY_FIELDS.iter().any(|f| f.eq_ignore_ascii_case(leaf))
    };
    let found = params.iter().find(named)?;
    if secret(found) || found.value.is_empty() || found.value.len() > MAX_IDENTITY {
        return None;
    }
    let field = match found.location {
        Location::Json => found.name.trim_start_matches("$.").to_owned(),
        _ => found.name.clone(),
    };
    Some(LoginIdentity {
        field,
        value: found.value.clone(),
    })
}

fn authority(destination: &Destination) -> String {
    let host = if destination.host.contains(':') && !destination.host.starts_with('[') {
        format!("[{}]", destination.host)
    } else {
        destination.host.clone()
    };
    format!("{host}:{}", destination.port)
}

/// Puts `reference` in place of parameter `p` of a step whose parameters
/// are `params`, and, where the location has one, the substitution that
/// writes its value again encoded when the step is sent (bn-3pn5): every
/// occurrence of a repeated form or query name gets its own
/// (`form#2:name`, [`SubAt::for_param`]), so no value is sent as written
/// in place. A JSON value gets `json:<path>`, so a quote or backslash in it
/// is escaped. A multipart part needs none: its value is sent as it is.
fn assign_encoded(plan: &mut Plan, params: &[Param], p: &Param, reference: Reference) {
    if matches!(
        p.location,
        Location::Form | Location::Query | Location::Json
    ) && let Some(at) = SubAt::for_param(params, p)
        && !plan.substitute.iter().any(|s| s.at == at)
    {
        plan.substitute.push(Sub {
            at,
            value: ref_template(reference.clone()),
        });
    }
    plan.assigns.push(Assign {
        location: p.location,
        name: p.name.clone(),
        occurrence: Some(p.occurrence),
        reference,
    });
}

/// A byte range of one part and the template text that replaces it.
type Replace = (usize, usize, String);

/// Template text for `bytes` with each range replaced (`None` when the
/// literal parts are not UTF-8 at the cuts).
fn spliced(bytes: &[u8], replaces: &mut [Replace]) -> Option<String> {
    let text = std::str::from_utf8(bytes).ok()?;
    replaces.sort_by_key(|r| r.0);
    let mut out = String::with_capacity(text.len());
    let mut at = 0;
    for (start, end, with) in replaces.iter() {
        if *start < at {
            continue;
        }
        out.push_str(&escape(text.get(at..*start)?));
        out.push_str(with);
        at = *end;
    }
    out.push_str(&escape(text.get(at..)?));
    Some(out)
}

#[allow(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "one step's URL, headers and body, each with its references, in one place"
)]
fn write_request(
    flow: &Loaded,
    input: &Input<'_>,
    params: &[Param],
    plan: &Plan,
    step: u32,
    rules: &Redactor,
    secrets: &mut Secrets<'_>,
    credentials: &mut Vec<Secret>,
) -> Result<StepRequest, CaptureError> {
    let id = flow.id();
    let unwritable = |part: &str, why: &str| CaptureError::Unwritable {
        flow: id,
        part: part.to_owned(),
        why: why.to_owned(),
    };
    let mut query: Vec<Replace> = Vec::new();
    let mut body: Vec<Replace> = Vec::new();
    for assign in &plan.assigns {
        let text = assign.reference.to_string();
        for p in params.iter().filter(|p| {
            p.location == assign.location
                && p.name == assign.name
                && assign.occurrence.is_none_or(|o| o == p.occurrence)
        }) {
            // bn-373o (review th-38n06q): a stored reference resolves to
            // the exact value it replaces, or the capture is refused.
            if !secrets.holds(&assign.reference, &p.value) {
                return Err(unwritable(
                    location_word(p.location),
                    "two different values would be sent as one stored secret, so the macro would not replay them",
                ));
            }
            if p.location == Location::Json {
                let Some(path) = &p.json_path else { continue };
                if let Ok(span) = json_path::locate(input.body, path) {
                    body.push((span.start, span.end, format!("\"{text}\"")));
                }
                continue;
            }
            match p.value_range {
                Some(r) if r.part == Part::Query => query.push((r.start, r.end, text.clone())),
                Some(r) if r.part == Part::Body => body.push((r.start, r.end, text.clone())),
                _ => {}
            }
        }
    }

    // URL.
    let destination = flow
        .flow
        .destination
        .as_ref()
        .ok_or(CaptureError::Unparsed(id))?;
    let base = origin_text(
        &destination.scheme.to_string(),
        &destination.host,
        destination.port,
    );
    let path = std::str::from_utf8(input.path).map_err(|_| unwritable("URL", "not UTF-8"))?;
    let mut url = escape(&base);
    url.push_str(&escape(if path.is_empty() { "/" } else { path }));
    if let Some(q) = input.query {
        url.push('?');
        url.push_str(&spliced(q, &mut query).ok_or_else(|| unwritable("URL", "not UTF-8"))?);
    }
    let url = Template::parse(&url).map_err(|e| unwritable("URL", &e.to_string()))?;

    // Headers.
    let mut headers = Vec::new();
    let mut seen: BTreeMap<String, usize> = BTreeMap::new();
    for h in &flow.flow.request.headers {
        let name = String::from_utf8_lossy(h.name()).into_owned();
        let lower = name.to_ascii_lowercase();
        let occurrence = {
            let n = seen.entry(lower.clone()).or_insert(0);
            *n += 1;
            *n - 1
        };
        if DROPPED_HEADERS.contains(&lower.as_str())
            || (lower == "content-encoding" && flow.request_decoded)
        {
            continue;
        }
        if let Some((_, _, t)) = plan
            .headers
            .iter()
            .find(|(n, o, _)| *n == lower && *o == occurrence)
        {
            headers.push(HeaderLine(name, t.clone()));
            continue;
        }
        let Some(value) = h.value_str() else {
            return Err(unwritable(&format!("header {name}"), "not text"));
        };
        let credential = lower == "authorization"
            || lower == "proxy-authorization"
            || rules.is_sensitive_name(lower.as_bytes())
            || is_credential_name(&lower);
        if credential {
            credentials.push(Secret::new(value));
            if let Some((_, token)) = value.split_once(' ') {
                credentials.push(Secret::new(token.trim()));
            }
            let reference = secrets.get(step, "header", &name, value, "header");
            headers.push(HeaderLine(name, ref_template(reference)));
        } else {
            headers.push(HeaderLine(name, Template::literal(value)));
        }
    }

    // Body.
    let body = if input.body.is_empty() {
        None
    } else if let Some(text) = spliced(input.body, &mut body) {
        Some(Body::Text(
            Template::parse(&text).map_err(|e| unwritable("body", &e.to_string()))?,
        ))
    } else if body.is_empty() {
        Some(Body::Base64(
            base64::engine::general_purpose::STANDARD.encode(input.body),
        ))
    } else {
        return Err(unwritable(
            "body",
            "it is not text, so a reference cannot stand in it",
        ));
    };
    Ok(StepRequest {
        http_version: flow.flow.request_http_version(),
        method: String::from_utf8_lossy(input.method).into_owned(),
        url,
        headers,
        body,
    })
}

#[cfg(test)]
mod tests;
