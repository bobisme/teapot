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
//! redactor, and no earlier response explains it). Its first value goes to
//! the session's secrets under the field's name, made a secret name
//! ([`secret_name`]); every occurrence in the request becomes
//! `{{secret:<session>.<name>}}` in place, and a `form:` or `query:` field
//! also gets a substitution so the value is encoded when it is sent. A user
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
//! it is stored as a secret too, so the file still holds no literal.
//!
//! Before the macro is written, [`Capture::leaks`] checks its text for each
//! value the capture saw that must not be there (secrets, cookie values,
//! the bearer token, the values replaced by variables).
//!
//! Owner: bn-17hn (M4, notes/m4-layout.md).

use std::collections::{BTreeMap, BTreeSet};

use base64::Engine as _;
use teapot_api::commands::sessions_capture::{
    CapturedSecret, CapturedStep, LoginIdentity, ReplayGap,
};
use teapot_core::cookie::{CookieRequest, Jar, parse_set_cookie};
use teapot_core::correlate::value::{Strength, is_credential_name, strength};
use teapot_core::correlate::{Exchange, Why, correlate};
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
use time::OffsetDateTime;

pub use teapot_api::commands::sessions_capture::MAX_EARLIER_FLOWS;

/// Most flow IDs before the login read for candidates.
pub const MAX_SCAN: u64 = 500;

/// Most bytes of a request or response body read for a capture.
pub const MAX_BODY: usize = 1024 * 1024;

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
    forbidden: Vec<Secret>,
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

    /// True when `text` holds a value the capture saw that must not be
    /// written (module doc).
    #[must_use]
    pub fn leaks(&self, text: &[u8]) -> bool {
        self.forbidden.iter().any(|v| {
            let v = v.expose_secret().as_bytes();
            !v.is_empty() && text.windows(v.len()).any(|w| w == v)
        })
    }
}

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

/// What [`build`] is told.
#[derive(Debug, Clone, Copy)]
pub struct Options<'a> {
    /// The session the secrets belong to.
    pub session: &'a str,
    /// The macro's name.
    pub macro_name: &'a str,
    /// `--hide-field` names.
    pub secret_fields: &'a [String],
}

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

struct Secrets<'a> {
    session: &'a str,
    list: Vec<StoredSecret>,
    by_place: BTreeMap<(String, String), String>,
}

impl Secrets<'_> {
    /// The secret for `(location, name)` at `step`, made when new.
    fn get(&mut self, step: u32, location: &str, name: &str, value: &str, why: &str) -> Reference {
        let key = (location.to_owned(), name.to_owned());
        let secret = if let Some(found) = self.by_place.get(&key) {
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
            self.by_place.insert(key, chosen.clone());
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
    let recognised = recognise_flow(login).ok_or(CaptureError::NotALogin(id))?;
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
    let params: Vec<Vec<Param>> = exchanges
        .iter()
        .map(|e| shape::params(&e.request))
        .collect();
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
    let number = |step: usize| -> u32 {
        u32::try_from(order.iter().position(|&s| s == step).unwrap_or(0) + 1).unwrap_or(u32::MAX)
    };

    let mut plans: BTreeMap<usize, Plan> = order.iter().map(|&s| (s, Plan::default())).collect();
    let mut forbidden: Vec<Secret> = Vec::new();
    let mut notes: Vec<String> = Vec::new();
    let mut secrets = Secrets {
        session: options.session,
        list: Vec::new(),
        by_place: BTreeMap::new(),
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

    // Typed secrets of the login: the first value, every occurrence.
    for (location, name) in &typed {
        let Some(first) = params[last]
            .iter()
            .find(|p| p.location == *location && &p.name == name)
        else {
            continue;
        };
        if first.value.len() >= shape::MAX_VALUE {
            return Err(CaptureError::TooLong {
                flow: id,
                location: location_word(*location),
                name: name.clone(),
                max: shape::MAX_VALUE,
            });
        }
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
            forbidden.push(Secret::new(p.value.as_str()));
        }
        let reference = secrets.get(
            number(last),
            location_word(*location),
            name,
            &first.value,
            why,
        );
        let plan = plans.entry(last).or_default();
        plan.assigns.push(Assign {
            location: *location,
            name: name.clone(),
            occurrence: None,
            reference: reference.clone(),
        });
        match location {
            Location::Form | Location::Query => {
                if let Ok(at) = SubAt::parse(&format!("{}:{name}", location_word(*location))) {
                    plan.substitute.push(Sub {
                        at,
                        value: ref_template(reference),
                    });
                }
            }
            Location::Json
                if first
                    .value
                    .chars()
                    .any(|c| c == '"' || c == '\\' || c.is_control()) =>
            {
                notes.push(format!(
                    "the JSON field `{name}` holds a quote, backslash or control character: the macro writes its secret inside a JSON string as it is, so check the step before relying on it"
                ));
            }
            _ => {}
        }
    }

    // Values nothing explains.
    let mut gaps = Vec::new();
    for u in &correlation.unexplained {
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
            plans.entry(u.step).or_default().assigns.push(Assign {
                location: u.location,
                name: u.name.clone(),
                occurrence: Some(u.occurrence),
                reference,
            });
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
            &mut forbidden,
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
                if let Ok(c) = parse_set_cookie(line)
                    && c.value.len() >= 4
                {
                    forbidden.push(c.value);
                }
            }
        }
        if let Some(cookies) = input.headers.map(|h| h.get_all(b"cookie")) {
            for line in cookies {
                for pair in String::from_utf8_lossy(line).split(';') {
                    if let Some((_, v)) = pair.split_once('=')
                        && strength(v.trim()) != Strength::Weak
                    {
                        forbidden.push(Secret::new(v.trim()));
                    }
                }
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
    forbidden.extend(secrets.list.iter().map(|s| s.value.clone()));
    forbidden.retain(|v| v.len() >= 4);

    let mac = Macro::new(options.macro_name, steps);
    mac.validate()
        .map_err(|p| CaptureError::Invalid(p.to_string()))?;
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
        identity,
        learn,
        forbidden,
    })
}

/// The field names that name who logs in (bn-y9m6), compared ignoring case.
pub const IDENTITY_FIELDS: [&str; 4] = ["username", "user", "login", "email"];

/// The longest identity value shown; a longer one is not shown.
pub const MAX_IDENTITY: usize = 256;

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
    forbidden: &mut Vec<Secret>,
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
            forbidden.push(Secret::new(value));
            if let Some((_, token)) = value.split_once(' ') {
                forbidden.push(Secret::new(token.trim()));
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
