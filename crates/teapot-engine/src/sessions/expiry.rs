//! How a captured session tells it has stopped holding (bn-oy72, plan 4).
//!
//! `sessions capture` proposes a probe page and a logged-out rule, from the
//! stored flows alone. Pure: no I/O, no clock; the handler
//! (`crate::commands::sessions_capture`) loads the flows.
//!
//! # The probe page
//!
//! The page `sessions check` asks when it is given no `--url`
//! (`[sessions.<name>] probe`), the first of:
//!
//! 1. the login's redirect target ([`ProbeFrom::LoginRedirect`]): the
//!    `Location` of a `3xx` answer to the login, on the login's own origin,
//!    and not the login page again (that is where a failed login goes);
//! 2. the first authenticated `2xx` `GET` ([`ProbeFrom::FirstAuthenticatedGet`]):
//!    the flow itself when it is one (a header session), else the first
//!    later flow to the same origin that sends what the session holds (a
//!    cookie the login set, or its `Authorization` value) and is answered
//!    `2xx` with an HTML or JSON body (a page, not a public asset).
//!
//! The probe is a path with no query, and only a path that carries no
//! credential ([`path_is_safe`]): a candidate with a segment that holds a
//! value the capture saw (a cookie, the token, the password, a hidden
//! field), raw or percent-decoded, or that looks like a credential, is
//! passed over for the next. When no candidate is left, no probe is
//! proposed and [`Proposal::probe_withheld`] says why (never with the
//! path), so `sessions check` still needs `--url`.
//!
//! Fail closed: a captured value shorter than [`MIN_KNOWN`] bytes cannot
//! be told apart from ordinary text, so when there is one, no path is
//! proposed at all: no probe, and no rule that holds a path. A short value
//! of a plain cookie is no captured value (bn-u8x9,
//! [`capture::plain_cookie`]): it is left out of the marks and of the
//! cookies a candidate page's requests sent too. So it is no evidence of
//! the session either (review th-g0o1nx): a page whose request sends only
//! such cookies is not authenticated, so it is no probe page and no
//! answer with the session.
//!
//! # The rule
//!
//! When a stored flow asked the probe page WITHOUT the session (before the
//! login, or another client) and an authenticated answer to it is stored
//! too, the two answers are compared as `sessions check --infer` compares
//! them (`teapot_core::session::logged_out::infer`):
//! [`RuleFrom::AnonAnswer`]. Otherwise a rule from the login itself:
//! `status:3xx and res.header:location="<login page>"` for a login with a
//! page whose path is plain enough to be a literal and that passes
//! [`path_is_safe`] ([`RuleFrom::LoginPage`]), joined with
//! `status:401 and method:GET and <the probe origin> and path~/^<probe page>$/` (the page only) when the session was answered 2xx
//! at the probe page ([`RuleFrom::Status401`] when that is all). A 401 is
//! never proposed for any other URL: an endpoint that always answers 401
//! says nothing of a logout (bn-39fr). With neither, no rule. Every rule
//! passes [`rule_is_safe`] (no known value; with a short one, no literal at
//! all) and compiles, else there is none: a rule that would carry a value
//! (a password that is also a page word) is never printed. Nothing here is written: the
//! handler sets the rule and probe only on a session that has none, after
//! the same checks ([`url_is_safe`], [`rule_is_safe`]) once more.
//!
//! Owner: bn-oy72.

use teapot_core::cookie::parse_set_cookie;
use teapot_core::flow::{Destination, Flow, FlowId, Headers, Response};
use teapot_core::redact::Redactor;
use teapot_core::session::Secret;
use teapot_core::session::logged_out::{
    Answer, CompiledRule, LocationKind, MAX_BODY_PREFIX, exact_page_rule, infer, location_kind,
    resolve_location, url_path_query,
};

use super::capture::{self, Loaded, origin_text};

/// Longest login-page path used as a literal in a rule.
pub const MAX_PAGE_PATH: usize = 128;

/// Shortest known value looked for in a path (a shorter one matches by
/// chance).
pub const MIN_KNOWN: usize = 4;

/// Shortest run of a path segment that can look like a credential.
pub const MIN_CREDENTIAL_RUN: usize = 16;

/// Where the probe page came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProbeFrom {
    /// The `Location` of the login's redirect.
    LoginRedirect,
    /// The first authenticated `2xx` `GET`.
    FirstAuthenticatedGet,
}

impl ProbeFrom {
    /// The name in JSON and text output.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::LoginRedirect => "login-redirect",
            Self::FirstAuthenticatedGet => "first-authenticated-get",
        }
    }

    /// The words the advice uses.
    #[must_use]
    pub const fn words(self) -> &'static str {
        match self {
            Self::LoginRedirect => "the login's redirect target",
            Self::FirstAuthenticatedGet => "the first authenticated GET answered 2xx",
        }
    }
}

/// Where the rule came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuleFrom {
    /// The probe page's answers with and without the session compared.
    AnonAnswer,
    /// A `401`, or a redirect to the login page.
    LoginPage,
    /// A `401` only.
    Status401,
}

impl RuleFrom {
    /// The name in JSON and text output.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AnonAnswer => "anon-answer",
            Self::LoginPage => "login-page",
            Self::Status401 => "status-401",
        }
    }
}

/// The probe page chosen.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Probe {
    /// `scheme://host[:port]/path`, no query.
    pub url: String,
    /// The path.
    pub path: String,
    /// Where it came from.
    pub from: ProbeFrom,
    /// The stored authenticated answer to it, when there is one.
    pub flow: Option<FlowId>,
}

/// What [`propose`] proposes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Proposal {
    /// The probe page, when one was found.
    pub probe: Option<Probe>,
    /// The logged-out rule.
    pub rule: Option<String>,
    /// Where the rule came from.
    pub rule_from: Option<RuleFrom>,
    /// The flow that answered the probe page without the session, for
    /// [`RuleFrom::AnonAnswer`].
    pub anon_flow: Option<FlowId>,
    /// True when no probe was proposed because every candidate page's path
    /// may carry a credential.
    pub probe_withheld: bool,
}

/// What a request of the captured session sends: the cookies its login
/// set, and its `Authorization` value.
#[derive(Debug, Clone, Default)]
pub struct Marks {
    /// Cookie names and values.
    pub cookies: Vec<(String, Secret)>,
    /// The whole `Authorization` value (`Bearer <token>`).
    pub authorization: Option<Secret>,
}

impl Marks {
    /// The cookies `response` sets (named in `names`; every cookie it sets
    /// when `names` is empty), and `authorization`. bn-u8x9 (review
    /// th-g0o1nx): never a short value of a plain cookie
    /// ([`capture::plain_cookie`]): it is no secret, so it is no evidence
    /// of the session either, and a request that sends only such cookies
    /// carries none of the marks. With no other mark there is none, as for
    /// a login that sets no cookie.
    #[must_use]
    pub fn of(
        response: Option<&Response>,
        names: &[String],
        authorization: Option<Secret>,
    ) -> Self {
        let mut cookies = Vec::new();
        if let Some(response) = response {
            for line in response.headers.get_all(b"set-cookie") {
                if let Ok(c) = parse_set_cookie(line)
                    && !c.value.is_empty()
                    && (names.is_empty() || names.contains(&c.name))
                    && !capture::plain_cookie(&c.name, c.value.expose_secret().as_bytes())
                {
                    cookies.push((c.name, c.value));
                }
            }
        }
        Self {
            cookies,
            authorization,
        }
    }

    /// True when there is nothing to recognise the session by.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.cookies.is_empty() && self.authorization.is_none()
    }

    /// True when a request with `headers` sends one of the marks.
    #[must_use]
    pub fn carried_by(&self, headers: &Headers) -> bool {
        let cookie = headers.get_all(b"cookie").any(|line| {
            line.split(|&b| b == b';').any(|pair| {
                let pair = pair.trim_ascii();
                self.cookies.iter().any(|(name, value)| {
                    pair.strip_prefix(name.as_bytes())
                        .and_then(|rest| rest.strip_prefix(b"="))
                        == Some(value.expose_secret().as_bytes())
                })
            })
        });
        let authorization = self.authorization.as_ref().is_some_and(|want| {
            headers
                .get(b"authorization")
                .is_some_and(|got| got.trim_ascii() == want.expose_secret().as_bytes())
        });
        cookie || authorization
    }
}

/// What [`propose`] is given.
#[derive(Clone, Copy)]
pub struct Input<'a> {
    /// The login, or the flow that carries the token of a header session.
    pub flow: &'a Loaded,
    /// What the session sends.
    pub marks: &'a Marks,
    /// The login page's path (the login request's), for the fallback rule;
    /// `None` for a header session.
    pub login_page: Option<&'a str>,
    /// Flows before `flow` (any order), with their bodies.
    pub earlier: &'a [Loaded],
    /// Flows after `flow`, oldest first, heads only.
    pub later: &'a [Flow],
    /// The values the capture saw (passwords, hidden fields, cookies,
    /// tokens): no proposed path or rule may hold one. The marks are
    /// added.
    pub known: &'a [Secret],
}

/// The values a path or rule must not hold.
///
/// They are `known` and the marks, every one that is not empty; for an
/// `Authorization` value, its credential too. None is dropped but a short
/// value of a plain cookie (bn-u8x9, [`capture::plain_cookie`]): a value
/// shorter than [`MIN_KNOWN`] cannot be looked for as a substring, so it
/// makes every path unsafe ([`any_short`]) instead.
#[must_use]
pub fn known_values(known: &[Secret], marks: &Marks) -> Vec<Vec<u8>> {
    let mut out: Vec<Vec<u8>> = known
        .iter()
        .map(|v| v.expose_secret().as_bytes().to_vec())
        .collect();
    out.extend(
        marks
            .cookies
            .iter()
            .filter(|(n, v)| !capture::plain_cookie(n, v.expose_secret().as_bytes()))
            .map(|(_, v)| v.expose_secret().as_bytes().to_vec()),
    );
    if let Some(auth) = &marks.authorization {
        let auth = auth.expose_secret().trim();
        out.push(auth.as_bytes().to_vec());
        if let Some((_, credential)) = auth.split_once(' ') {
            out.push(credential.trim().as_bytes().to_vec());
        }
    }
    out.retain(|v| !v.is_empty());
    out
}

/// True when a value in `values` is shorter than [`MIN_KNOWN`]: it would
/// match almost any text, so nothing that holds a path is proposed (fail
/// closed).
#[must_use]
pub fn any_short(values: &[Vec<u8>]) -> bool {
    values.iter().any(|v| v.len() < MIN_KNOWN)
}

/// True when `text` holds one of the values of at least [`MIN_KNOWN`]
/// bytes (a shorter one is [`any_short`]'s).
fn holds_any(text: &[u8], values: &[Vec<u8>]) -> bool {
    values
        .iter()
        .filter(|v| v.len() >= MIN_KNOWN)
        .any(|v| text.windows(v.len()).any(|w| w == v.as_slice()))
}

/// True when `run` (a piece of a path segment between separators) looks
/// like a credential: at least [`MIN_CREDENTIAL_RUN`] bytes that are not a
/// plain word: letters mixed with digits, all hex digits, base64 padding
/// or `+`, or letter case that changes as often as in random text.
fn credential_like(run: &[u8]) -> bool {
    if run.len() < MIN_CREDENTIAL_RUN {
        return false;
    }
    let letters = run.iter().any(u8::is_ascii_alphabetic);
    let digits = run.iter().any(u8::is_ascii_digit);
    let hex = run.iter().all(u8::is_ascii_hexdigit);
    let base64 = run.iter().any(|b| matches!(b, b'+' | b'='));
    let flips = run
        .windows(2)
        .filter(|w| {
            w[0].is_ascii_alphabetic()
                && w[1].is_ascii_alphabetic()
                && w[0].is_ascii_uppercase() != w[1].is_ascii_uppercase()
        })
        .count();
    (letters && digits) || hex || base64 || flips * 3 >= run.len()
}

/// True when `segment` (one path segment, or a `;` parameter of one) may
/// hold a credential: a known value, a credential-like run, or a known
/// secret format (`teapot_core::redact`).
fn segment_unsafe(segment: &[u8], values: &[Vec<u8>], redactor: &Redactor) -> bool {
    holds_any(segment, values)
        || segment
            .split(|b| matches!(b, b'-' | b'_' | b'.' | b'~' | b',' | b':' | b'@'))
            .any(credential_like)
        || redactor.scrub(segment) != segment
}

/// True when `path` (no query) may be written down.
///
/// Never when a captured value is shorter than [`MIN_KNOWN`] ([`any_short`]).
/// Otherwise: no segment, raw or percent-decoded and split at `;`, holds one of
/// `values` or looks like a credential, and the whole path holds no value
/// either (one split across segments).
#[must_use]
pub fn path_is_safe(path: &str, values: &[Vec<u8>]) -> bool {
    if any_short(values) {
        return false;
    }
    let redactor = Redactor::standard();
    // bn-oy72: every form, decoded as often as a macro literal is.
    let forms = teapot_store::macros::decoded_forms(path.as_bytes());
    if forms.iter().any(|form| holds_any(form, values)) || !disclosed_safely(path, values) {
        return false;
    }
    forms.iter().all(|text| {
        text.split(|&b| b == b'/')
            .flat_map(|segment| segment.split(|&b| b == b';'))
            .all(|segment| !segment_unsafe(segment, values, &redactor))
    })
}

/// The one gate on a string this feature derives from a captured flow
/// (bn-oy72): [`teapot_store::macros::disclosure_safe`] against `values`.
#[must_use]
pub fn disclosed_safely(text: &str, values: &[Vec<u8>]) -> bool {
    let values: Vec<&[u8]> = values.iter().map(Vec::as_slice).collect();
    teapot_store::macros::disclosure_safe(text.as_bytes(), &values)
}

/// True when a probe URL (`scheme://host[:port]/path`) may be printed and
/// written: its path passes [`path_is_safe`], the whole URL holds none of
/// `values`, and the redactor finds nothing in it.
#[must_use]
pub fn url_is_safe(url: &str, values: &[Vec<u8>]) -> bool {
    let path = url
        .split_once("://")
        .and_then(|(_, rest)| rest.find('/').map(|at| &rest[at..]))
        .unwrap_or("/");
    let redactor = Redactor::standard();
    path_is_safe(path, values)
        && disclosed_safely(url, values)
        && teapot_store::macros::decoded_forms(url.as_bytes())
            .iter()
            .all(|form| !holds_any(form, values) && redactor.url(form) == form.as_slice())
}

/// True when a proposed logged-out rule may be printed and written.
///
/// It holds none of `values`, and when a captured value is shorter than
/// [`MIN_KNOWN`] it holds no literal at all, only `status:` terms joined
/// by `and`, `or`, `not` and parentheses (fail closed). The one check on
/// a rule before it is set, printed or written.
#[must_use]
pub fn rule_is_safe(rule: &str, values: &[Vec<u8>]) -> bool {
    let forms = teapot_store::macros::decoded_forms(rule.as_bytes());
    if forms.iter().any(|f| holds_any(f, values)) || !disclosed_safely(rule, values) {
        return false;
    }
    !any_short(values)
        || rule
            .split(|c: char| c.is_whitespace() || c == '(' || c == ')')
            .filter(|t| !t.is_empty())
            .all(|t| {
                matches!(t, "and" | "or" | "not")
                    || t.strip_prefix("status:").is_some_and(|code| {
                        code.len() == 3 && code.bytes().all(|b| b.is_ascii_digit() || b == b'x')
                    })
            })
}

fn status(response: Option<&Response>) -> Option<u16> {
    response.and_then(|r| r.line.as_ref()).map(|l| l.status)
}

fn is_get(flow: &Flow) -> bool {
    flow.request
        .line
        .as_ref()
        .is_some_and(|l| l.method.0.eq_ignore_ascii_case(b"GET"))
}

/// The path of a request target (no query, no fragment); `None` for one
/// that is not a path. A proxy is sent the absolute form
/// (`http://host/path`): its path is taken.
fn path_of(target: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(target).ok()?;
    let text = ["http://", "https://"]
        .iter()
        .find_map(|scheme| {
            let rest = text
                .get(..scheme.len())
                .filter(|p| p.eq_ignore_ascii_case(scheme))
                .map(|_| &text[scheme.len()..])?;
            // No path before a query: the path is `/`.
            Some(match rest.find(['/', '?', '#']) {
                Some(at) if rest[at..].starts_with('/') => &rest[at..],
                _ => "/",
            })
        })
        .unwrap_or(text);
    let path = text.split(['?', '#']).next()?;
    (path.starts_with('/') && path.len() <= teapot_core::session::MAX_PROBE_LEN / 2)
        .then(|| path.to_owned())
}

fn target_path(flow: &Flow) -> Option<String> {
    path_of(&flow.request.line.as_ref()?.target.0)
}

/// A page answer: HTML or JSON, not a script, style sheet or image.
fn is_page(response: &Response) -> bool {
    teapot_core::sniff::may_render_html(&response.headers)
        || response
            .headers
            .get(b"content-type")
            .is_some_and(|ct| ct.windows(4).any(|w| w.eq_ignore_ascii_case(b"json")))
}

fn authenticated_page(flow: &Flow, destination: &Destination, marks: &Marks) -> bool {
    flow.destination.as_ref() == Some(destination)
        && is_get(flow)
        && marks.carried_by(&flow.request.headers)
        && flow
            .response
            .as_ref()
            .is_some_and(|r| status(Some(r)).is_some_and(|s| (200..300).contains(&s)) && is_page(r))
}

/// The path a `Location` value names on `destination`, when it stays on
/// that origin.
fn redirect_path(location: &[u8], destination: &Destination, base: &str) -> Option<String> {
    let location = std::str::from_utf8(location).ok()?.trim();
    let origin = origin_text(
        &destination.scheme.to_string(),
        &destination.host,
        destination.port,
    );
    // Classified before it is read (RFC 3986 4.2): a URL is judged on its own
    // and never resolved against the page asked; every other reference goes
    // through the one resolver (RFC 3986 5.2).
    let resolved = match location_kind(location) {
        LocationKind::Absolute => {
            let rest = location.strip_prefix(&origin)?;
            if !(rest.is_empty() || rest.starts_with(['/', '?', '#'])) {
                return None;
            }
            url_path_query(location)?
        }
        LocationKind::NetworkPath => return None,
        LocationKind::AbsolutePath | LocationKind::Relative => resolve_location(location, base)?,
    };
    path_of(resolved.as_bytes())
}

fn probe_url(destination: &Destination, path: &str) -> String {
    format!(
        "{}{path}",
        origin_text(
            &destination.scheme.to_string(),
            &destination.host,
            destination.port
        )
    )
}

/// A path safe to write into a rule as a literal: printable, no quote, no
/// generated-looking run of digits, and more than `/`.
fn plain_page(path: &str) -> bool {
    let mut digits = 0usize;
    let mut longest = 0usize;
    for b in path.bytes() {
        if b.is_ascii_digit() {
            digits += 1;
            longest = longest.max(digits);
        } else {
            digits = 0;
        }
    }
    path.len() > 1
        && path.len() <= MAX_PAGE_PATH
        && path.starts_with('/')
        && longest < 4
        && path
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"/._~-".contains(&b))
}

fn compiles(rule: &str) -> bool {
    CompiledRule::parse_session(rule).is_ok()
}

/// The rule from comparing the probe page's stored answers with and
/// without the session, and the flow of the one without.
fn compared_rule(
    input: &Input<'_>,
    destination: &Destination,
    p: &Probe,
    body: impl FnOnce(&Flow) -> Option<Vec<u8>>,
) -> Option<(String, FlowId)> {
    let flow = &input.flow.flow;
    let id = p.flow?;
    let (authed, authed_body) = if id == flow.id {
        (flow, input.flow.response_body.clone())
    } else {
        let f = input.later.iter().find(|f| f.id == id)?;
        (f, body(f).unwrap_or_default())
    };
    let anon = input.earlier.iter().rev().find(|e| {
        e.flow.destination.as_ref() == Some(destination)
            && is_get(&e.flow)
            && e.flow.response.is_some()
            && !input.marks.carried_by(&e.flow.request.headers)
            && target_path(&e.flow).as_deref() == Some(p.path.as_str())
    })?;
    let a = authed.response.as_ref()?;
    let b = anon.flow.response.as_ref()?;
    let cut = |v: &[u8]| {
        v.get(..MAX_BODY_PREFIX.min(v.len()))
            .unwrap_or_default()
            .to_vec()
    };
    let (ab, bb) = (cut(&authed_body), cut(&anon.response_body));
    let inferred = infer(
        Answer {
            response: a,
            body: &ab,
            has_body: !ab.is_empty(),
        },
        Answer {
            response: b,
            body: &bb,
            has_body: !bb.is_empty(),
        },
        Some(&p.url),
    );
    let proposal = inferred.proposal.ok()?;
    Some((proposal.rule.text().to_owned(), anon.id()))
}

/// A 401 for the probe page, when the session was answered 2xx there
/// (`ok_path`); and a redirect to the login page when its path is plain
/// and carries no credential. `None` when neither holds: a 401 of any
/// other URL says nothing (bn-39fr), so there is no rule to propose.
fn fallback_rule(
    destination: &Destination,
    login_page: Option<&str>,
    ok_path: Option<&str>,
    values: &[Vec<u8>],
) -> Option<(String, RuleFrom)> {
    let page = login_page.filter(|p| plain_page(p) && path_is_safe(p, values));
    let ok = ok_path.filter(|p| plain_page(p) && path_is_safe(p, values));
    let redirect = page.map(|p| format!("status:3xx and res.header:location=\"{p}\""));
    match (ok, redirect) {
        (Some(path), Some(redirect)) => Some((
            format!("({}) or ({redirect})", exact_page_rule(path, destination)),
            RuleFrom::LoginPage,
        )),
        (Some(path), None) => Some((exact_page_rule(path, destination), RuleFrom::Status401)),
        (None, Some(redirect)) => Some((redirect, RuleFrom::LoginPage)),
        (None, None) => None,
    }
}

/// Proposes a probe page and a logged-out rule (module docs). `body` reads
/// a later flow's decoded response body (for the comparison); it is asked
/// at most once.
#[must_use]
pub fn propose(input: Input<'_>, body: impl FnOnce(&Flow) -> Option<Vec<u8>>) -> Proposal {
    let flow = &input.flow.flow;
    let Some(destination) = flow.destination.as_ref() else {
        return Proposal {
            probe: None,
            rule: None,
            rule_from: None,
            anon_flow: None,
            probe_withheld: false,
        };
    };
    let values = known_values(input.known, input.marks);
    let mut withheld = false;
    let login_path = target_path(flow);
    let later_answer = |path: &str| {
        input.later.iter().find(|f| {
            authenticated_page(f, destination, input.marks)
                && target_path(f).as_deref() == Some(path)
        })
    };

    // The probe page: the first candidate whose path carries no credential.
    let redirected = status(flow.response.as_ref()).is_some_and(|s| (300..400).contains(&s));
    let mut probe = if input.login_page.is_some()
        && redirected
        && let Some(location) = flow
            .response
            .as_ref()
            .and_then(|r| r.headers.get(b"location"))
        && let Some(path) =
            redirect_path(location, destination, login_path.as_deref().unwrap_or("/"))
        && Some(path.as_str()) != login_path.as_deref()
        && Some(path.as_str()) != input.login_page
    {
        let answer = later_answer(&path).map(|f| f.id);
        let values = candidate_values(&values, &path, &input);
        candidate(
            destination,
            path,
            ProbeFrom::LoginRedirect,
            answer,
            &values,
            &mut withheld,
        )
    } else {
        None
    };
    let itself = (input.login_page.is_none() && authenticated_page(flow, destination, input.marks))
        .then_some(flow);
    let pages = itself.into_iter().chain(
        input
            .later
            .iter()
            .filter(|f| authenticated_page(f, destination, input.marks)),
    );
    for found in pages {
        if probe.is_some() {
            break;
        }
        if let Some(path) = target_path(found) {
            let values = candidate_values(&values, &path, &input);
            probe = candidate(
                destination,
                path,
                ProbeFrom::FirstAuthenticatedGet,
                Some(found.id),
                &values,
                &mut withheld,
            );
        }
    }

    // The rule: the probe page's two answers compared, when both are
    // stored; else from the login page. Neither may hold a known value,
    // nor one the probe page's own requests sent.
    let values = match &probe {
        Some(p) => candidate_values(&values, &p.path, &input),
        None => values,
    };
    let compared = probe
        .as_ref()
        .and_then(|p| compared_rule(&input, destination, p, body))
        .filter(|(text, _)| rule_is_safe(text, &values));
    let anon_flow = compared.as_ref().map(|(_, id)| *id);
    let rule = compared
        .map(|(text, _)| (text, RuleFrom::AnonAnswer))
        .or_else(|| {
            // A 401 only for a probe page the session was answered 2xx at.
            let ok_path = probe
                .as_ref()
                .filter(|p| p.flow.is_some())
                .map(|p| p.path.as_str());
            fallback_rule(destination, input.login_page, ok_path, &values)
        });
    let rule = rule.filter(|(text, _)| compiles(text) && rule_is_safe(text, &values));
    Proposal {
        // A short captured value withholds every path, found or not.
        probe_withheld: probe.is_none() && (withheld || any_short(&values)),
        probe,
        rule_from: rule.as_ref().map(|(_, from)| *from),
        rule: rule.map(|(text, _)| text),
        anon_flow,
    }
}

/// The values a candidate page at `path`, and a rule inferred from its
/// answers, may not hold (bn-oy72): the capture's `values`, and every
/// non-empty `Cookie` value and every `Authorization` (and
/// `Proxy-Authorization`) value, with its credential, of each request for
/// that path (the earlier flows', the login's and the later flows'),
/// however short or weak; a short one withholds the page. The one value
/// left out is a short value of a plain cookie (bn-u8x9,
/// [`capture::plain_cookie`]).
fn candidate_values(values: &[Vec<u8>], path: &str, input: &Input<'_>) -> Vec<Vec<u8>> {
    let mut out = values.to_vec();
    let earlier = input.earlier.iter().map(|l| &l.flow);
    for f in earlier
        .chain(std::iter::once(&input.flow.flow))
        .chain(input.later)
    {
        if target_path(f).as_deref() == Some(path) {
            out.extend(request_values_but(
                &f.request.headers,
                capture::plain_cookie,
            ));
        }
    }
    out
}

/// Every non-empty `Cookie` value and `Authorization` or
/// `Proxy-Authorization` value (and its credential) of a request.
pub(crate) fn request_values(headers: &Headers) -> Vec<Vec<u8>> {
    request_values_but(headers, |_, _| false)
}

/// [`request_values`] without the cookie values `skip` (name, value) says.
fn request_values_but(headers: &Headers, skip: impl Fn(&str, &[u8]) -> bool) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    for line in headers.get_all(b"cookie") {
        for pair in line.split(|&b| b == b';') {
            let mut parts = pair.splitn(2, |&b| b == b'=');
            let name = String::from_utf8_lossy(parts.next().unwrap_or_default().trim_ascii());
            let value = parts.next().unwrap_or_default().trim_ascii();
            if !value.is_empty() && !skip(&name, value) {
                out.push(value.to_vec());
            }
        }
    }
    for name in [&b"authorization"[..], b"proxy-authorization"] {
        for line in headers.get_all(name) {
            let line = line.trim_ascii();
            if line.is_empty() {
                continue;
            }
            out.push(line.to_vec());
            if let Some(at) = line.iter().position(|&b| b == b' ') {
                let credential = line[at..].trim_ascii();
                if !credential.is_empty() {
                    out.push(credential.to_vec());
                }
            }
        }
    }
    out
}

/// `path` as the probe, when it and its URL carry no credential; else
/// `None`, noted in `withheld`.
fn candidate(
    destination: &Destination,
    path: String,
    from: ProbeFrom,
    flow: Option<FlowId>,
    values: &[Vec<u8>],
    withheld: &mut bool,
) -> Option<Probe> {
    let url = probe_url(destination, &path);
    if path_is_safe(&path, values) && url_is_safe(&url, values) {
        Some(Probe {
            url,
            path,
            from,
            flow,
        })
    } else {
        *withheld = true;
        None
    }
}

#[cfg(test)]
mod tests;
