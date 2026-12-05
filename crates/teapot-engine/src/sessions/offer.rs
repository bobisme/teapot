//! Session offers (bn-oy72, plan 4).
//!
//! A login, or a bearer token, seen on an in-scope request that no session
//! holds yet is offered as a session, with the one command that saves it. `flows list` gives the offer as advice
//! (type [`ADVICE`]), `flows tail` as an `advice` item, and the TUI shows it
//! on the offer bar with one key.
//!
//! # What is offered
//!
//! A flow captured through the proxy (not a replay, a job or teapot's own
//! traffic), finished, to an in-scope destination (the caller checks scope),
//! that is either
//!
//! - a login (`teapot_core::session::login::recognise`) that was not
//!   refused and whose answer set a session-like cookie or returned a
//!   token: [`OfferKind::Login`], saved by `sessions capture NAME --from ID`;
//! - otherwise, a request that sends `Authorization: Bearer <token>`
//!   (`teapot_core::session::login::bearer_token`): [`OfferKind::Bearer`],
//!   saved as a header session by the same command.
//!
//! # Not nagging
//!
//! An offer is not made when a session holds it already: a session's jar
//! holds a cookie the login set with that value, a session sends that
//! `Authorization` value, or a session whose origins cover the flow was
//! made after the flow was seen. A caller offers each [`Offer::subject`]
//! once ([`Scanner`] keeps them). The subject names a login by method and
//! origin only ([`login_subject`]; a path can hold a credential), and a
//! token by its fingerprint and origin, never by value. It does not change
//! from one flow of the same login or token to the next: it is what the
//! TUI keys a dismissal on. When a second login endpoint is seen on the same
//! origin and method, its subject adds the flow it was first seen on
//! (`login at POST https://app, flow 412`), not its path. The advice
//! message starts with the subject, then `: flow N ...`.
//!
//! Every piece of an offer taken from the flow passes one gate
//! (`teapot_store::macros::disclosure_safe`) against the login's values (its
//! fields, its request's cookies and `Authorization`, the cookies and token
//! its answer gives) or is replaced: a method that is not a standard one, or
//! fails, is [`OTHER_METHOD`]; an origin that fails is [`OTHER_ORIGIN`]; a
//! user name that fails is `flow-N`.
//!
//! Owner: bn-oy72.

use std::collections::{BTreeMap, BTreeSet};
use teapot_api::registry::{ArgClass, CommandLine};

use teapot_api::registry::{Advice, AdviceLevel};
use teapot_core::flow::{Flow, FlowId, Origin};
use teapot_core::session::login::{Flag, bearer_token, bearer_value, fingerprint};
use teapot_core::session::{Secret, Session, SessionName};
use teapot_store::annotate::Connection;
use teapot_store::query::{BodyRead, Decoding, FlowReader};
use teapot_store::record::MessageKind;
use time::OffsetDateTime;

use super::capture::{self, Loaded, MAX_BODY, origin_text};

/// The advice type of an offer.
pub const ADVICE: &str = "session-offer";

/// Most offers one answer gives.
pub const MAX_OFFERS: usize = 3;

/// Most rows of one `flows list` page looked at for an offer.
pub const MAX_ROWS: usize = 100;

/// What is offered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OfferKind {
    /// A login.
    Login,
    /// A bearer token a request sends.
    Bearer,
}

/// One offer. No value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Offer {
    /// What.
    pub kind: OfferKind,
    /// The flow it was seen on.
    pub flow: FlowId,
    /// The stable name of what is offered (module docs).
    pub subject: String,
    /// The session name the command suggests.
    pub name: String,
}

impl Offer {
    /// The command that saves it.
    #[must_use]
    pub fn command(&self) -> CommandLine {
        CommandLine::with_classed(
            "teapot sessions capture {} --from {}",
            &[
                (ArgClass::Filter, &self.name),
                (ArgClass::Filter, &self.flow),
            ],
        )
    }

    /// The advice line.
    #[must_use]
    pub fn advice(&self) -> Advice {
        let message = match self.kind {
            OfferKind::Login => format!(
                "{}: flow {} logged in and no session holds it yet; save it as a session (cookies, and a login macro that logs in again)",
                self.subject, self.flow
            ),
            OfferKind::Bearer => format!(
                "{}: flow {} sends it in Authorization and no session holds it yet; save it as a header session",
                self.subject, self.flow
            ),
        };
        Advice::new(AdviceLevel::Info, ADVICE, message).with_command(self.command())
    }
}

/// What the stored sessions hold, to tell an offer is taken (module docs).
#[derive(Debug, Default)]
struct Held {
    sessions: Vec<Session>,
}

impl Held {
    /// The sessions of the store `conn` reads; none when it cannot be read.
    fn load(conn: &Connection) -> Self {
        let names: Vec<SessionName> = teapot_store::sessions::list(conn)
            .map_or_default(|rows| rows.into_iter().map(|s| s.name).collect());
        let sessions = names
            .iter()
            .filter_map(|n| teapot_store::sessions::load(conn, n).ok().flatten())
            .collect();
        Self { sessions }
    }

    fn has_name(&self, name: &str) -> bool {
        self.sessions.iter().any(|s| s.name.as_str() == name)
    }

    fn holds_cookie(&self, name: &str, value: &Secret) -> bool {
        self.sessions.iter().any(|s| {
            s.jar
                .iter()
                .any(|c| c.name == name && c.value.expose_secret() == value.expose_secret())
        })
    }

    fn holds_authorization(&self, token: &[u8]) -> bool {
        self.sessions.iter().any(|s| {
            s.headers().iter().any(|h| {
                h.name().eq_ignore_ascii_case("authorization")
                    && bearer_value(h.value().expose_secret().as_bytes()) == Some(token)
            })
        })
    }

    /// A session covering the flow's origin, made after the flow started,
    /// that holds what `kind` gives (cookies for a login, an
    /// `Authorization` header for a token).
    fn made_after(&self, flow: &Flow, kind: OfferKind) -> bool {
        let Some(d) = &flow.destination else {
            return false;
        };
        let at: OffsetDateTime = flow.request.timing.start;
        self.sessions.iter().any(|s| {
            let holds = match kind {
                OfferKind::Login => holds_session_cookie(
                    s.jar
                        .iter()
                        .map(|c| (c.name.as_str(), c.value.expose_secret().as_bytes())),
                ),
                OfferKind::Bearer => s
                    .headers()
                    .iter()
                    .any(|h| h.name().eq_ignore_ascii_case("authorization")),
            };
            holds
                && s.created_at >= at
                && s.sends_credentials_to(&d.scheme.to_string(), &d.host, d.port)
        })
    }
}

/// bn-u8x9 (review th-g0o1nx): true when one of `cookies` is evidence of a
/// session. A short value of a plain cookie ([`capture::plain_cookie`]) is
/// no secret, so it is no evidence: a session whose jar holds only such
/// cookies holds no login.
fn holds_session_cookie<'a>(cookies: impl IntoIterator<Item = (&'a str, &'a [u8])>) -> bool {
    cookies
        .into_iter()
        .any(|(name, value)| !capture::plain_cookie(name, value))
}

/// The methods a subject may name; any other is [`OTHER_METHOD`].
pub const METHODS: [&str; 7] = ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"];

/// What a subject says for a method it may not name.
pub const OTHER_METHOD: &str = "other";

/// What a subject says for an origin it may not name.
pub const OTHER_ORIGIN: &str = "an origin";

/// `method` as a subject names it (bn-oy72): a standard method that
/// passes the disclosure gate against `values`, else [`OTHER_METHOD`].
pub(crate) fn method_label(method: &str, values: &[Vec<u8>]) -> String {
    if METHODS.contains(&method) && super::expiry::disclosed_safely(method, values) {
        method.to_owned()
    } else {
        OTHER_METHOD.to_owned()
    }
}

/// `origin` as a subject names it (bn-oy72): as is when it passes the
/// disclosure gate against `values`, else [`OTHER_ORIGIN`].
fn origin_label(origin: &str, values: &[Vec<u8>]) -> String {
    if super::expiry::disclosed_safely(origin, values) {
        origin.to_owned()
    } else {
        OTHER_ORIGIN.to_owned()
    }
}

/// Most subjects a [`Scanner`] remembers; past it, it starts over.
const MAX_SEEN: usize = 1024;

/// The subject of a login offer: method and origin, no path; `flow` when
/// another login endpoint on the same origin and method has the plain one.
#[must_use]
pub fn login_subject(method: &str, origin: &str, flow: Option<FlowId>) -> String {
    flow.map_or_else(
        || format!("login at {method} {origin}"),
        |flow| format!("login at {method} {origin}, flow {flow}"),
    )
}

/// Finds offers among flows, each login endpoint or token once. The
/// sessions are read again for each new one, so a session saved meanwhile
/// counts.
#[derive(Debug, Default)]
pub struct Scanner {
    /// What was offered or passed over: a login endpoint as method, origin
    /// and the fingerprint of its path (in memory only), or a token's
    /// subject.
    seen: BTreeSet<String>,
    /// The fingerprint of the path of the first login endpoint seen for a
    /// method and origin.
    endpoints: BTreeMap<String, String>,
}

impl Scanner {
    /// A scanner that has offered nothing.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// The offer for `flow` (already known to be in scope), unless it was
    /// made by this scanner already, or a session holds it.
    pub fn check(&mut self, reader: &FlowReader, flow: &Flow) -> Option<Offer> {
        if flow.origin != Origin::Proxy || !flow.state.is_final() {
            return None;
        }
        if self.seen.len() >= MAX_SEEN {
            self.seen.clear();
            self.endpoints.clear();
        }
        let destination = flow.destination.as_ref()?;
        let line = flow.request.line.as_ref()?;
        let origin = origin_text(
            &destination.scheme.to_string(),
            &destination.host,
            destination.port,
        );
        let method = String::from_utf8_lossy(&line.method.0).into_owned();
        let safe = method.eq_ignore_ascii_case("GET") || method.eq_ignore_ascii_case("HEAD");
        let has_query = line.target.0.contains(&b'?');

        if !safe || has_query {
            let loaded = load(reader, flow.clone())?;
            if let Some(login) = capture::recognise_flow(&loaded)
                && !login.has(Flag::Refused)
                && !login.has(Flag::NoResponse)
                && (!login.session_cookies.is_empty() || login.bearer.is_some())
            {
                let path = loaded
                    .method_path()
                    .and_then(|mp| mp.split_once(' ').map(|(_, p)| p.to_owned()))
                    .unwrap_or_default();
                // The path stays here: it can hold a credential.
                let print = fingerprint(path.as_bytes());
                if !self.seen.insert(format!("login {method} {origin} {print}")) {
                    return None;
                }
                let first = self
                    .endpoints
                    .entry(format!("{method} {origin}"))
                    .or_insert_with(|| print.clone());
                let second = (*first != print).then_some(flow.id);
                let held = Held::load(reader.connection());
                let marks =
                    super::expiry::Marks::of(flow.response.as_ref(), &login.session_cookies, None);
                let token = login.bearer.as_ref().and_then(|pointer| {
                    serde_json::from_slice::<serde_json::Value>(&loaded.response_body)
                        .ok()?
                        .pointer(pointer)?
                        .as_str()
                        .map(str::to_owned)
                });
                let held_already = marks.cookies.iter().any(|(n, v)| held.holds_cookie(n, v))
                    || token
                        .as_deref()
                        .is_some_and(|t| held.holds_authorization(t.as_bytes()))
                    || held.made_after(flow, OfferKind::Login);
                if held_already {
                    return None;
                }
                // bn-oy72: a user name that overlaps no value of the
                // login, else `flow-N`; the method and origin shown only
                // when they pass the same gate.
                let extra: Vec<Vec<u8>> = token.iter().map(|t| t.as_bytes().to_vec()).collect();
                let mut values = capture::login_values(&loaded);
                values.extend(extra.iter().cloned());
                let subject = login_subject(
                    &method_label(&method, &values),
                    &origin_label(&origin, &values),
                    second,
                );
                let name = capture::identity(&loaded, &extra)
                    .map(|i| i.value)
                    .filter(|v| usable_name(v) && !held.has_name(v))
                    .unwrap_or_else(|| format!("flow-{}", flow.id));
                return Some(Offer {
                    kind: OfferKind::Login,
                    flow: flow.id,
                    subject,
                    name,
                });
            }
        }

        self.bearer(reader, flow, &origin)
    }

    /// The bearer-token offer for `flow`, if it sends one no session holds.
    fn bearer(&mut self, reader: &FlowReader, flow: &Flow, origin: &str) -> Option<Offer> {
        let token = bearer_token(&flow.request.headers)?;
        let print = fingerprint(token);
        if !self
            .seen
            .insert(format!("bearer token {print} on {origin}"))
        {
            return None;
        }
        let values = super::expiry::request_values(&flow.request.headers);
        let subject = format!("bearer token {print} on {}", origin_label(origin, &values));
        let held = Held::load(reader.connection());
        if held.holds_authorization(token) || held.made_after(flow, OfferKind::Bearer) {
            return None;
        }
        let name = format!("bearer-{print}");
        let name = if held.has_name(&name) {
            format!("flow-{}", flow.id)
        } else {
            name
        };
        Some(Offer {
            kind: OfferKind::Bearer,
            flow: flow.id,
            subject,
            name,
        })
    }
}

/// A user name that can be a session name as it is (`sessions capture`
/// names the macro `login-<name>`, at most 64 bytes).
fn usable_name(value: &str) -> bool {
    value.len() <= 58
        && SessionName::new(value).is_ok()
        && !["flow", "bearer"].iter().any(|p| value.starts_with(p))
}

/// `flow` with its bodies, decoded; `None` when a body is larger than a
/// capture reads, or cannot be read.
fn load(reader: &FlowReader, flow: Flow) -> Option<Loaded> {
    let read = BodyRead {
        decode: true,
        max_bytes: MAX_BODY,
    };
    let (request_body, request_decoded) =
        match reader.read_body(flow.id, MessageKind::Request, read).ok()? {
            Some(b) if b.cut => return None,
            Some(b) => (b.bytes, matches!(b.decoding, Decoding::Decoded { .. })),
            None => (Vec::new(), false),
        };
    let response_body = reader
        .read_body(flow.id, MessageKind::Response, read)
        .ok()?
        .map_or_else(Vec::new, |b| b.bytes);
    Some(Loaded {
        flow,
        request_body,
        request_decoded,
        response_body,
    })
}

#[cfg(test)]
mod evidence_tests {
    use super::holds_session_cookie;

    /// bn-u8x9 (review th-g0o1nx): a jar of only short plain cookies holds
    /// no login; a long cookie, or a short one under a strict name, does.
    #[test]
    fn only_short_plain_cookies_are_no_session() {
        let pairs = |list: &'static [(&'static str, &'static str)]| {
            list.iter().map(|(n, v)| (*n, v.as_bytes()))
        };
        assert!(!holds_session_cookie(pairs(&[])));
        assert!(!holds_session_cookie(pairs(&[
            ("lang", "en"),
            ("consent", "1")
        ])));
        assert!(holds_session_cookie(pairs(&[
            ("lang", "en"),
            ("k", "Qm9vbGVhbi1vcGFxdWU")
        ])));
        assert!(holds_session_cookie(pairs(&[("sid", "ab")])));
        assert!(holds_session_cookie(pairs(&[("lang", "enus")])));
    }
}
