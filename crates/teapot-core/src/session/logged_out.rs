//! Logged-out rules (plan 9.3).
//!
//! A [`LoggedOutRule`] is filter-language text over the response
//! (`status:401 or res.header:location=/login`). [`CompiledRule`] parses and
//! lowers it once (the engine keeps one per session and compiles again only
//! when the rule text changes), refuses a rule that cannot be judged on a
//! response, and evaluates it on a response head and a bounded, decoded body
//! prefix. [`infer`] proposes a rule from the answers to one request sent as
//! the session and as `anon`. A challenged response is never logged-out: it
//! is blocked (`crate::challenge`); the engine checks the verdict before it
//! asks a rule.
//!
//! # What a rule may say
//!
//! Only terms about the response: `status:`, `res.header:`, `res.body:`
//! (plain or `~/regex/`) and `type:` (the response `Content-Type`), joined
//! with `and`, `or`, `not`, `-` and parentheses. A session's own rule
//! ([`CompiledRule::compile_session`]) may also name the page asked:
//! `path:` (a segment prefix, as in every filter) and `method:`, so it can
//! hold for one page only. It is judged where the request is known
//! ([`CompiledRule::matches_at`]); with no request the whole rule fails
//! closed, `not path:/x` included. Every other rule ([`CompiledRule::parse`]:
//! finding reproduction, fuzz success, race, minimise) is response-only and
//! refuses those terms when it is compiled.
//!
//! A relative `Location` (`login.php`) is made a path against the request
//! URL before a rule reads it ([`resolve_location`]), so
//! `res.header:location="/app/login.php"` matches `Location: login.php`
//! from `/app/index.php`. It is still a contains match on that path. Everything else is refused
//! with the reason ([`RuleError::NotAResponseTerm`]): a term about the
//! request (`method:`, `host:`, `url:`, `port:`, `scheme:`,
//! `req.header:`, `req.body:`, `req.size:`), a term that reads the request too
//! (`header:`, `body:` and a bare word: write `res.header:` or `res.body:`),
//! and a term about the flow rather than the response (`is:`, `has:`,
//! `state:`, `proto:`, `noise:`, `tag:`, `session:`, `in:scope`, `time:`, `size:`, which
//! is not known while a body is still read).
//!
//! # Bounds and cost
//!
//! The text is at most [`crate::session::MAX_RULE_LEN`] bytes, and the filter
//! language's own limits hold (nesting depth, regex length and compiled
//! size, `crate::filter::parser`). Evaluating a rule copies the response's
//! status line and headers once and runs the lowered filter over them; a
//! rule with no `res.body:` term never looks at the body
//! ([`CompiledRule::needs_body`]). A body term reads at most the first
//! [`MAX_BODY_PREFIX`] bytes of the decoded body (16 KiB, the challenge
//! classifier's prefix), so text past it is never found, and a prefix that
//! sniffs as binary is not searched.
//!
//! # Inference
//!
//! [`infer`] takes the authenticated answer and the `anon` answer (each a
//! response head and its decoded body prefix), compares them with the core
//! diff (`crate::diff`) and tries, in this order, keeping the first that
//! matches the `anon` answer and NOT the authenticated one:
//!
//! 1. `status:401 and method:GET and scheme:S and host~/^H$/ and port:P and path~/^<url path>$/` (the exact page of the origin proved,
//!    never a prefix), when only the `anon` answer is a 401 and the
//!    authenticated answer is a `2xx` (an endpoint that always answers 401
//!    gives no rule); needs the request URL;
//! 2. `status:3xx and res.header:location="<path>"`, when the `anon` answer
//!    redirects: the path of its `Location` without query or fragment, cut
//!    before the first segment that looks generated (a cut path ends in
//!    `/` and holds for every path under it; a whole one holds for that
//!    path only);
//! 3. `res.body:"<marker>"`: a phrase of the `anon` body that names signing
//!    in, logging in, a password, an expired session or a refusal
//!    (`unauthorized`), and is not in the authenticated body.
//!
//! Status and redirect location come before body text. A literal that looks
//! generated (a token, an id, a timestamp: the correlate module's tiers,
//! `crate::correlate::value::strength`, or any word with a digit) is never
//! used, so the rule does not depend on a value of one response. Every literal
//! is printable ASCII from a small set (letters, digits, space and
//! `/._~-,.!?'`), so a rule printed from a hostile response carries no
//! control byte and no quote. Nothing is proposed when no candidate holds;
//! the answer says why.
//!
//! Owner: bn-2pcb (M4, notes/m4-layout.md); relative `Location`, `path:` and
//! the 401 scope: bn-39fr.

use std::borrow::Cow;

use crate::diff::{DiffOptions, NoStore, diff_response};
use crate::filter::ast::{Expr, ExprKind, Side, StrField, Term};
use crate::filter::eval::{BodySide, BodyText, FlowContext, Matcher, is_binary_body};
use crate::flow::{
    Annotations, Body, ConnectionFacts, Destination, Flow, FlowId, FlowState, Headers, HttpVersion,
    Origin, Provenance, Request, RequestLine, Response, Scheme, Timing, WireBytes,
};
use crate::session::LoggedOutRule;

/// Most decoded body bytes a rule's body terms and [`infer`] read: the
/// challenge classifier's prefix (`crate::challenge::MAX_BODY_PREFIX`).
pub const MAX_BODY_PREFIX: usize = crate::challenge::MAX_BODY_PREFIX;

/// Longest body marker [`infer`] proposes, in bytes.
pub const MAX_MARKER_LEN: usize = 64;

/// Shortest body marker [`infer`] proposes, in bytes.
pub const MIN_MARKER_LEN: usize = 4;

/// Longest redirect path [`infer`] proposes, in bytes.
pub const MAX_LOCATION_LEN: usize = 128;

/// Most body markers [`infer`] tries.
const MAX_MARKERS: usize = 64;

/// Words that say a page is about signing in (compared without case).
const MARKER_WORDS: &[&str] = &[
    "sign in",
    "sign-in",
    "signin",
    "log in",
    "log-in",
    "login",
    "logon",
    "logged out",
    "signed out",
    "password",
    "credentials",
    "expired",
    "unauthorized",
    "unauthorised",
    "unauthenticated",
    "authenticat",
];

/// Why a rule cannot be used.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum RuleError {
    /// The text is empty or longer than [`crate::session::MAX_RULE_LEN`].
    #[error("the logged-out rule is empty or longer than {bound} bytes")]
    Length {
        /// The bound.
        bound: usize,
    },
    /// The text is not a filter expression.
    #[error("the logged-out rule is not a filter expression: {0}")]
    Parse(String),
    /// A term cannot be judged on a response alone.
    #[error("the term `{term}` of the logged-out rule cannot be judged on a response: {why}")]
    NotAResponseTerm {
        /// The term as written, cut to 64 characters.
        term: String,
        /// Why, and what to write instead.
        why: &'static str,
    },
    /// The rule has no term at all.
    #[error("the logged-out rule has no term")]
    Empty,
}

/// A logged-out rule parsed, checked and lowered for evaluation.
#[derive(Debug, Clone)]
pub struct CompiledRule {
    text: String,
    matcher: Matcher,
    needs_body: bool,
    /// True when a term reads the request (`path:`, `method:`): such a rule
    /// is judged only where the request is known ([`CompiledRule::matches_at`]).
    needs_request: bool,
    /// True when a `res.header:location=/path` term was lowered to a path
    /// comparison ([`LOCATION_PATH`]).
    location_path: bool,
}

/// The request a response answers, for the terms that read it.
#[derive(Debug, Clone, Copy)]
pub struct RequestAt<'a> {
    /// The method.
    pub method: &'a str,
    /// The URL or request target.
    pub target: &'a str,
    /// Where it was sent. `None` reads the origin from an absolute `target`;
    /// with neither, a rule that names an origin does not match.
    pub origin: Option<&'a Destination>,
}

impl<'a> RequestAt<'a> {
    /// A `GET` of `target`.
    #[must_use]
    pub const fn get(target: &'a str) -> Self {
        Self {
            method: "GET",
            target,
            origin: None,
        }
    }
}

/// The name of the header a path comparison on `Location` reads: the
/// `Location` path between two control bytes, so a value `/a` matches the
/// path `/a` and no longer path (`/a.bak`). A response's own header of this
/// name is dropped before the real one is set.
const LOCATION_PATH: &str = "x-teapot-location-path";

/// Delimits a path in [`LOCATION_PATH`].
const PATH_MARK: char = '\u{1}';

/// How much of an answer's body is there ([`CompiledRule::known`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BodyPart {
    /// All of it.
    Whole,
    /// What has arrived: more may come.
    Arriving,
    /// What was kept of it when its flow broke off: no more will come.
    Kept,
}

impl CompiledRule {
    /// Compiles a declared rule.
    ///
    /// # Errors
    ///
    /// [`RuleError`]: not a filter expression, or a term that is not about
    /// the response (module docs).
    pub fn compile(rule: &LoggedOutRule) -> Result<Self, RuleError> {
        Self::compile_with(rule, false)
    }

    /// Compiles a session's logged-out rule: as [`Self::compile`], and it
    /// may also read the request it answers (`path:`, `method:`), so it
    /// holds for one page only. Judge it with [`Self::matches_at`]; with no
    /// request it never matches.
    ///
    /// # Errors
    ///
    /// As [`Self::compile`], but for those two terms.
    pub fn compile_session(rule: &LoggedOutRule) -> Result<Self, RuleError> {
        Self::compile_with(rule, true)
    }

    fn compile_with(rule: &LoggedOutRule, session: bool) -> Result<Self, RuleError> {
        let text = rule.as_str();
        let mut filter = crate::filter::parse(text).map_err(|e| RuleError::Parse(e.to_string()))?;
        let root = filter.root.as_ref().ok_or(RuleError::Empty)?;
        let mut needs_body = false;
        let mut needs_request = false;
        let mut scope = Scope {
            session,
            needs_body: &mut needs_body,
            needs_request: &mut needs_request,
        };
        check(root, text, &mut scope)?;
        let mut location_path = false;
        if let Some(root) = filter.root.as_mut() {
            lower_locations(root, &mut location_path);
        }
        Ok(Self {
            text: text.to_owned(),
            matcher: Matcher::new(&filter),
            needs_body,
            needs_request,
            location_path,
        })
    }

    /// Checks `text` as a response-only rule and compiles it.
    ///
    /// # Errors
    ///
    /// [`RuleError::Length`], or as [`Self::compile`].
    pub fn parse(text: &str) -> Result<Self, RuleError> {
        Self::compile(&Self::declared(text)?)
    }

    /// Checks `text` as a session's logged-out rule and compiles it.
    ///
    /// # Errors
    ///
    /// [`RuleError::Length`], or as [`Self::compile_session`].
    pub fn parse_session(text: &str) -> Result<Self, RuleError> {
        Self::compile_session(&Self::declared(text)?)
    }

    fn declared(text: &str) -> Result<LoggedOutRule, RuleError> {
        LoggedOutRule::new(text).map_err(|_| RuleError::Length {
            bound: crate::session::MAX_RULE_LEN,
        })
    }

    /// True when a term reads the request (`path:`, `method:`).
    #[must_use]
    pub const fn needs_request(&self) -> bool {
        self.needs_request
    }

    /// The rule text.
    #[must_use]
    pub fn text(&self) -> &str {
        &self.text
    }

    /// True when a term reads the body: the caller decodes a prefix of at
    /// most [`MAX_BODY_PREFIX`] bytes only then.
    #[must_use]
    pub const fn needs_body(&self) -> bool {
        self.needs_body
    }

    /// True when `response` (its head) with `body`, the start of its
    /// DECODED body (content-coding undone; at most [`MAX_BODY_PREFIX`]
    /// bytes are read), matches the rule. `has_body` is false for a response
    /// with no body section. The caller has already set aside a challenged
    /// response: it is never logged-out.
    #[must_use]
    pub fn matches(&self, response: &Response, body: &[u8], has_body: bool) -> bool {
        self.matches_at(response, None, body, has_body)
    }

    /// As [`Self::matches`], for a response to `request`: a relative
    /// `Location` is made a path against its target ([`resolve_location`])
    /// and `path:` and `method:` terms read it. A rule with such a term
    /// never matches without a request (it fails closed as a whole, so
    /// `not path:/x` is no way round it).
    #[must_use]
    pub fn matches_at(
        &self,
        response: &Response,
        request: Option<RequestAt<'_>>,
        body: &[u8],
        has_body: bool,
    ) -> bool {
        self.judge(
            response,
            request,
            (has_body.then_some(body), BodyPart::Whole),
        ) == Some(true)
    }

    /// bn-31z5n: as [`Self::matches`], where only the start of the body may
    /// be there. `body` is `None` when none of it is, `part` is how much.
    ///
    /// `None` when the answer depends on what is not there
    /// ([`Matcher::on_partial_response`]). The rule reads
    /// [`MAX_BODY_PREFIX`] bytes at most, so a body that long is whole for
    /// it: a response that never ends does not stay unknown.
    #[must_use]
    pub fn known(&self, response: &Response, body: Option<&[u8]>, part: BodyPart) -> Option<bool> {
        self.judge(response, None, (body, part))
    }

    fn judge(
        &self,
        response: &Response,
        request: Option<RequestAt<'_>>,
        (body, part): (Option<&[u8]>, BodyPart),
    ) -> Option<bool> {
        if self.needs_request && request.is_none() {
            return Some(false);
        }
        let base = request.map(|r| r.target);
        let response = base.map_or(Cow::Borrowed(response), |b| {
            with_resolved_location(response, b)
        });
        let response = if self.location_path {
            Cow::Owned(with_location_path(&response, base))
        } else {
            response
        };
        let flow = view(&response, request);
        let prefix = body.and_then(|b| b.get(..MAX_BODY_PREFIX));
        let context = Prefix {
            body: prefix.or(body).filter(|_| self.needs_body),
        };
        if part == BodyPart::Whole || prefix.is_some() {
            Some(self.matcher.matches(&flow, &context))
        } else {
            self.matcher
                .on_partial_response(&flow, &context, part == BodyPart::Kept)
        }
    }
}

/// Makes a `res.header:location=<path>` term (a value that starts with `/`
/// and holds no query, fragment or control byte) compare paths: it reads
/// [`LOCATION_PATH`] for `<path>` between marks, so it holds when the
/// `Location` names that path, not when its text merely holds it. A `<path>`
/// that ends in `/` holds for every path under it.
fn lower_locations(expr: &mut Expr, lowered: &mut bool) {
    match &mut expr.kind {
        ExprKind::And(children) | ExprKind::Or(children) => {
            for child in children {
                lower_locations(child, lowered);
            }
        }
        ExprKind::Not(child) => lower_locations(child, lowered),
        ExprKind::Term(Term::Header(h)) => {
            if h.side == Side::Response
                && h.name == "location"
                && let Some(value) = h.value.as_deref()
                && value.starts_with('/')
                && !value.contains(['?', '#'])
                && !value.chars().any(char::is_control)
                && let Some(path) = resolve_location(value, "/")
            {
                LOCATION_PATH.clone_into(&mut h.name);
                // A value that ends in `/` is a prefix: no closing mark.
                let end = if path.ends_with('/') { "" } else { "\u{1}" };
                h.value = Some(format!("{PATH_MARK}{path}{end}"));
                *lowered = true;
            }
        }
        ExprKind::Term(_) => {}
    }
}

/// The path a `Location` value names, query and fragment dropped and dot
/// segments removed; a relative one is resolved against `base`, and with no
/// `base` it names none.
fn location_target_path(location: &str, base: Option<&str>) -> Option<String> {
    let location = location.trim();
    let resolved = match location_kind(location) {
        LocationKind::Absolute | LocationKind::NetworkPath => url_path_query(location)?,
        LocationKind::AbsolutePath => resolve_location(location, "/")?,
        LocationKind::Relative => resolve_location(location, base?)?,
    };
    let path = resolved.split('?').next().unwrap_or_default();
    (!path.chars().any(char::is_control)).then(|| path.to_owned())
}

/// `response` with [`LOCATION_PATH`] set from its `Location`.
fn with_location_path(response: &Response, base: Option<&str>) -> Response {
    let mut out = response.clone();
    out.headers.remove_all(LOCATION_PATH.as_bytes());
    if let Some(path) = response
        .headers
        .get(b"location")
        .and_then(|l| std::str::from_utf8(l).ok())
        .and_then(|l| location_target_path(l, base))
    {
        out.headers.set(
            LOCATION_PATH.as_bytes(),
            format!("{PATH_MARK}{path}{PATH_MARK}"),
        );
    }
    out
}

/// Checks every term of `expr` (module docs, "What a rule may say").
/// What [`check`] knows and learns about a rule.
struct Scope<'a> {
    /// True for a session's rule: it may read the request's path and method.
    session: bool,
    needs_body: &'a mut bool,
    needs_request: &'a mut bool,
}

fn check(expr: &Expr, source: &str, scope: &mut Scope<'_>) -> Result<(), RuleError> {
    let refuse = |why: &'static str| RuleError::NotAResponseTerm {
        // bn-13yf: never cut before the record.
        term: crate::redact::cut_for_message(expr.span.slice(source), 64),
        why,
    };
    match &expr.kind {
        ExprKind::And(children) | ExprKind::Or(children) => {
            for child in children {
                check(child, source, scope)?;
            }
            Ok(())
        }
        ExprKind::Not(child) => check(child, source, scope),
        ExprKind::Term(term) => match term {
            Term::Status(_) => Ok(()),
            Term::Str(s) if s.field == StrField::ContentType => Ok(()),
            Term::Str(s)
                if matches!(s.field, StrField::Path | StrField::Host | StrField::Scheme)
                    && scope.session =>
            {
                *scope.needs_request = true;
                Ok(())
            }
            Term::Method(_) | Term::Port(_) if scope.session => {
                *scope.needs_request = true;
                Ok(())
            }
            Term::Header(h) => match h.side {
                Side::Response => Ok(()),
                Side::Request => Err(refuse("it reads the request; a rule reads the response")),
                Side::Either => Err(refuse(
                    "`header:` reads the request too; write `res.header:`",
                )),
            },
            Term::Body(b) => match b.side {
                Side::Response => {
                    *scope.needs_body = true;
                    Ok(())
                }
                Side::Request => Err(refuse("it reads the request; a rule reads the response")),
                Side::Either => Err(refuse("`body:` reads the request too; write `res.body:`")),
            },
            Term::Text(_) => Err(refuse(
                "a bare word searches the URL and the request too; write `res.body:\"...\"`",
            )),
            Term::Str(_) | Term::Method(_) | Term::Port(_) | Term::Shape(_) | Term::Graphql(_) => {
                Err(refuse(
                    "it is about the request; a rule reads the response (only a session's logged-out rule may use `path:`, `method:`, `host:`, `scheme:` and `port:`)",
                ))
            }
            Term::Size(_) => Err(refuse(
                "the size of a body is not known while it is read; use `res.body:` or `res.header:content-length=`",
            )),
            Term::Time(_)
            | Term::Is(_)
            | Term::Has(_)
            | Term::State(_)
            | Term::Proto(_)
            | Term::Noise(_)
            | Term::Tag(_)
            | Term::Session(_)
            | Term::InScope => Err(refuse(
                "it is about the flow, not the response; use status:, res.header:, res.body: or type:",
            )),
        },
    }
}

/// The flow a rule sees: the response's status line and headers, and of the
/// request only its target, when `base` is given (the `path:` term).
fn view(response: &Response, request: Option<RequestAt<'_>>) -> Flow {
    let timing = Timing::starting(response.timing.start);
    Flow {
        http_version: None,
        h2_stream: None,
        id: FlowId(0),
        state: FlowState::Complete,
        origin: Origin::Replay,
        parent: None,
        provenance: Provenance::Originated,
        destination: request
            .and_then(|r| destination_of_url(r.target).or_else(|| r.origin.cloned())),
        connection: ConnectionFacts::default(),
        request: Request {
            // A target with no path (`*`, `host:443`, text) gives no request
            // line: a path term cannot match it.
            line: request.and_then(|r| {
                Some(RequestLine {
                    method: WireBytes::new(r.method.as_bytes().to_vec()),
                    target: WireBytes::new(request_target(r.target)?.into_bytes()),
                    version: HttpVersion::Http11,
                })
            }),
            headers: Headers::new(),
            body: None,
            trailers: None,
            raw_head: WireBytes::default(),
            anomalies: Vec::new(),
            timing,
        },
        request_sent: None,
        response: Some(Response {
            line: response.line.clone(),
            headers: response.headers.clone(),
            body: None,
            trailers: None,
            raw_head: WireBytes::default(),
            anomalies: Vec::new(),
            timing: response.timing.clone(),
        }),
        response_sent: None,
        tunnel: None,
        websocket: None,
        error: None,
        annotations: Annotations::default(),
    }
}

/// Answers body terms from the decoded prefix the caller has.
struct Prefix<'b> {
    body: Option<&'b [u8]>,
}

impl FlowContext for Prefix<'_> {
    fn body_text<'a>(&'a self, _flow: &'a Flow, side: BodySide, max: usize) -> BodyText<'a> {
        match (side, self.body) {
            (BodySide::Request, _) | (BodySide::Response, None) => BodyText::Absent,
            (BodySide::Response, Some(bytes)) => {
                if is_binary_body(bytes) {
                    BodyText::Binary
                } else {
                    let bytes = bytes.get(..max).unwrap_or(bytes);
                    BodyText::Text(String::from_utf8_lossy(bytes))
                }
            }
        }
    }
}

// ---- relative Location -----------------------------------------------------------

/// The rest of `text` after a leading `<scheme>://`, when `text` starts with
/// an RFC 3986 scheme (`ALPHA *( ALPHA / DIGIT / "+" / "-" / "." )`) and
/// `://`; else `None`. Never a search: a `://` further in is not a scheme.
fn after_scheme(text: &str) -> Option<&str> {
    let end = text.find(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.')))?;
    let rest = text[end..].strip_prefix("://")?;
    text.as_bytes()
        .first()
        .is_some_and(u8::is_ascii_alphabetic)
        .then_some(rest)
}

/// The origin an absolute `http` or `https` URL names, as a [`Destination`].
///
/// The host is in canonical form (lower case, no brackets) and the port is
/// the scheme's default when the URL writes none. `None` for anything else.
#[must_use]
pub fn destination_of_url(url: &str) -> Option<Destination> {
    let url = url::Url::parse(url.trim()).ok()?;
    let scheme = match url.scheme() {
        "http" => Scheme::Http,
        "https" => Scheme::Https,
        _ => return None,
    };
    let host = url
        .host_str()?
        .trim_start_matches('[')
        .trim_end_matches(']');
    Some(Destination {
        scheme,
        host: host.to_ascii_lowercase(),
        port: url.port_or_known_default()?,
    })
}

/// The origin-form target (`/a/b?q`) a request target or URL names, read by
/// its grammar (RFC 9112 3.2), never by looking for text inside it (bn-39fr).
///
/// - Origin-form starts with `/`: the target itself, fragment dropped.
/// - Absolute-form starts with a scheme and `://` and has a host: its path
///   and query, by the URL parser.
/// - Anything else (`*`, `host:443`, a relative reference, text) names no
///   path: `None`, so a rule about the path does not match.
///
/// This is the one reader of a request target here: the request a rule
/// sees ([`CompiledRule::matches_at`]), the base of [`resolve_location`],
/// and the page a 401 rule is made for.
fn request_target(base: &str) -> Option<String> {
    let base = base.trim();
    if base.starts_with('/') {
        return Some(base.split('#').next().unwrap_or_default().to_owned());
    }
    after_scheme(base)?;
    url_path_query(base)
}

/// What kind of reference a `Location` value is (RFC 3986 4.2). Read once,
/// before the value is resolved, so that a URL is never resolved against the
/// request (bn-39fr).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LocationKind {
    /// Starts with a scheme and `:` (`https://h/p`, `mailto:x`).
    Absolute,
    /// Starts with `//` (`//h/p`).
    NetworkPath,
    /// Starts with a single `/` (`/p?q`).
    AbsolutePath,
    /// Anything else (`p`, `../p`, `?q`, `#f`, the empty string).
    Relative,
}

/// The [`LocationKind`] of `location`.
#[must_use]
pub fn location_kind(location: &str) -> LocationKind {
    let location = location.trim();
    let scheme =
        location.find(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.')));
    if location.starts_with("//") {
        LocationKind::NetworkPath
    } else if location.starts_with('/') {
        LocationKind::AbsolutePath
    } else if scheme.is_some_and(|end| {
        end > 0 && location[end..].starts_with(':') && location.as_bytes()[0].is_ascii_alphabetic()
    }) {
        LocationKind::Absolute
    } else {
        LocationKind::Relative
    }
}

/// The path and query of an absolute or network-path reference.
///
/// Read as a URL on its own: a missing path is `/`, the fragment is dropped,
/// and the request is never a base. `None` for any other reference and for a
/// URL with no host.
#[must_use]
pub fn url_path_query(location: &str) -> Option<String> {
    let location = location.trim();
    let url = match location_kind(location) {
        LocationKind::Absolute => url::Url::parse(location).ok()?,
        LocationKind::NetworkPath => url::Url::parse(&format!("http:{location}")).ok()?,
        _ => return None,
    };
    url.has_host().then(|| {
        let mut out = if url.path().is_empty() {
            "/".to_owned()
        } else {
            url.path().to_owned()
        };
        if let Some(query) = url.query() {
            out.push('?');
            out.push_str(query);
        }
        out
    })
}

/// A relative or absolute-path `Location` (`login.php`, `../a`, `?x`, `#f`,
/// `/a`) made a path with its query.
///
/// The one resolver of a `Location` against the page asked, `base` (RFC
/// 3986 5.2, by [`url::Url::join`]): dot segments are removed, a query-only
/// reference keeps the base path with the new query, a fragment-only or
/// empty one is the base itself. `None` for a `Location` that is a URL
/// (with a scheme or `//host`). The fragment is dropped.
#[must_use]
pub fn resolve_location(location: &str, base: &str) -> Option<String> {
    let location = location.trim();
    let head = location.split(['/', '?', '#']).next().unwrap_or_default();
    if matches!(
        location_kind(location),
        LocationKind::Absolute | LocationKind::NetworkPath
    ) || head.contains(':')
    {
        return None;
    }
    let target = request_target(base)?;
    let url = url::Url::parse(&format!("http://base.invalid{target}"))
        .ok()?
        .join(location)
        .ok()?;
    let mut resolved = url.path().to_owned();
    if let Some(query) = url.query() {
        resolved.push('?');
        resolved.push_str(query);
    }
    Some(resolved)
}

/// `response` with a `Location` that is not a URL made a path against
/// `base` ([`resolve_location`]); any other response is borrowed.
fn with_resolved_location<'r>(response: &'r Response, base: &str) -> Cow<'r, Response> {
    let Some(location) = response.headers.get(b"location") else {
        return Cow::Borrowed(response);
    };
    let Some(resolved) = std::str::from_utf8(location)
        .ok()
        .and_then(|l| resolve_location(l, base))
    else {
        return Cow::Borrowed(response);
    };
    if resolved.as_bytes() == location {
        return Cow::Borrowed(response);
    }
    let mut out = response.clone();
    out.headers.set(b"location", resolved);
    Cow::Owned(out)
}

// ---- inference -------------------------------------------------------------------

/// One answer to the probe: the response head and the start of its decoded
/// body (at most [`MAX_BODY_PREFIX`] bytes are read).
#[derive(Debug, Clone, Copy)]
pub struct Answer<'a> {
    /// The response head.
    pub response: &'a Response,
    /// The decoded body prefix; empty for no body.
    pub body: &'a [u8],
    /// False when the response has no body section.
    pub has_body: bool,
}

impl Answer<'_> {
    fn status(&self) -> Option<u16> {
        self.response.status()
    }

    fn text(&self) -> Option<Cow<'_, str>> {
        let body = self.body.get(..MAX_BODY_PREFIX).unwrap_or(self.body);
        (self.has_body && !body.is_empty() && !is_binary_body(body))
            .then(|| String::from_utf8_lossy(body))
    }
}

/// What a proposed rule is keyed on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Basis {
    /// The status code (`status:401`).
    Status,
    /// The redirect's `Location` path.
    Redirect,
    /// A phrase of the body.
    Marker,
}

impl Basis {
    /// `status`, `redirect` or `marker`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Status => "status",
            Self::Redirect => "redirect",
            Self::Marker => "marker",
        }
    }
}

/// A rule [`infer`] proposes: it matches the `anon` answer and not the
/// authenticated one.
#[derive(Debug, Clone)]
pub struct Proposal {
    /// The rule.
    pub rule: CompiledRule,
    /// What it is keyed on.
    pub basis: Basis,
    /// Why, in one sentence (no value of a header or cookie).
    pub why: String,
}

/// What the core diff of the two answers says, for the result.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Compared {
    /// The authenticated answer's status.
    pub session_status: Option<u16>,
    /// The `anon` answer's status.
    pub anon_status: Option<u16>,
    /// Similarity of the two decoded body prefixes, 0 to 1 (`crate::diff`).
    pub body_similarity: f64,
    /// True when the diff found the answers the same in status, headers and
    /// body prefix.
    pub same: bool,
}

/// What [`infer`] found.
#[derive(Debug, Clone)]
pub struct Inferred {
    /// The comparison.
    pub compared: Compared,
    /// The rule, or why there is none.
    pub proposal: Result<Proposal, String>,
}

/// Proposes a logged-out rule from the answers to one GET sent as the
/// session (`session`) and as `anon` (module docs, "Inference").
#[must_use]
pub fn infer(session: Answer<'_>, anon: Answer<'_>, request_url: Option<&str>) -> Inferred {
    let resolve = |a: Answer<'_>| -> Option<Response> {
        let base = request_url?;
        match with_resolved_location(a.response, base) {
            Cow::Owned(r) => Some(r),
            Cow::Borrowed(_) => None,
        }
    };
    let (session_head, anon_head) = (resolve(session), resolve(anon));
    let session = Answer {
        response: session_head.as_ref().unwrap_or(session.response),
        ..session
    };
    let anon = Answer {
        response: anon_head.as_ref().unwrap_or(anon.response),
        ..anon
    };
    let diff = diff_response(
        &with_prefix(session),
        &with_prefix(anon),
        &NoStore,
        &DiffOptions::default(),
    );
    let compared = Compared {
        session_status: session.status(),
        anon_status: anon.status(),
        body_similarity: diff.body.similarity,
        same: diff.is_empty(),
    };
    let proposal = propose(session, anon, compared, request_url);
    Inferred { compared, proposal }
}

/// A copy of `answer` for the diff: the decoded prefix as a whole body,
/// `Content-Encoding` dropped (the prefix is decoded already).
fn with_prefix(answer: Answer<'_>) -> Response {
    let mut headers = answer.response.headers.clone();
    headers.remove_all(b"content-encoding");
    let body = answer.body.get(..MAX_BODY_PREFIX).unwrap_or(answer.body);
    Response {
        line: answer.response.line.clone(),
        headers,
        body: answer.has_body.then(|| Body::complete_bytes(body.to_vec())),
        trailers: None,
        raw_head: WireBytes::default(),
        anomalies: Vec::new(),
        timing: answer.response.timing.clone(),
    }
}

fn status_text(status: Option<u16>) -> String {
    status.map_or_else(|| "no status".to_owned(), |s| s.to_string())
}

fn propose(
    session: Answer<'_>,
    anon: Answer<'_>,
    compared: Compared,
    request_url: Option<&str>,
) -> Result<Proposal, String> {
    if anon.status().is_none() || session.status().is_none() {
        return Err("one of the two answers has no status line".to_owned());
    }
    let holds = |rule: &CompiledRule| {
        let at = |a: &Answer<'_>| {
            rule.matches_at(
                a.response,
                request_url.map(RequestAt::get),
                a.body,
                a.has_body,
            )
        };
        at(&anon) && !at(&session)
    };
    let session_said = status_text(session.status());
    // 1. A 401 only as anon, for this URL, and only when the session is
    // answered 2xx: a URL that always answers 401 says nothing of a login.
    if anon.status() == Some(401)
        && session.status().is_some_and(|s| (200..300).contains(&s))
        && let Some(url) = request_url
        && let Some(target) = request_target(url)
        && let path = target.split('?').next().unwrap_or("/").to_owned()
        && path_literal(&path)
        && let Some(origin) = destination_of_url(url)
        && let Ok(rule) = CompiledRule::parse_session(&exact_page_rule(&path, &origin))
        && holds(&rule)
    {
        return Ok(Proposal {
            rule,
            basis: Basis::Status,
            why: format!("as anon {path} answers 401, as the session {session_said}"),
        });
    }
    // 2. A redirect as anon, keyed on where it goes.
    if anon.status().is_some_and(|s| (300..400).contains(&s))
        && let Some(path) = anon
            .response
            .headers
            .get(b"location")
            .and_then(location_path)
    {
        let text = format!("status:3xx and res.header:location=\"{path}\"");
        if let Ok(rule) = CompiledRule::parse(&text)
            && holds(&rule)
        {
            return Ok(Proposal {
                rule,
                basis: Basis::Redirect,
                why: format!(
                    "as anon the URL redirects to {path}, as the session it answers {session_said}"
                ),
            });
        }
    }
    // 3. A phrase only the anon page has.
    if let Some(anon_text) = anon.text() {
        let session_text = session.text().map(|t| t.to_ascii_lowercase());
        for marker in markers(&anon_text) {
            let lower = marker.to_ascii_lowercase();
            if session_text.as_deref().is_some_and(|t| t.contains(&lower)) {
                continue;
            }
            let text = format!("res.body:\"{marker}\"");
            if let Ok(rule) = CompiledRule::parse(&text)
                && holds(&rule)
            {
                return Ok(Proposal {
                    rule,
                    basis: Basis::Marker,
                    why: format!(
                        "as anon the page says \"{marker}\", as the session ({session_said}) it does not"
                    ),
                });
            }
        }
    }
    Err(if compared.same {
        "the two answers are the same: the session may be logged out already, or the URL \
         answers anyone alike; check a URL only a logged-in session may see"
            .to_owned()
    } else {
        format!(
            "the answers differ (as the session {session_said}, as anon {}) but not by a 401, \
             a redirect or a sign-in phrase teapot can key on; set a rule with `sessions set \
             --logged-out`",
            status_text(anon.status())
        )
    })
}

/// The 401 rule for one page, exactly (bn-39fr).
///
/// It reads `status:401 and method:GET and scheme:<scheme> and
/// host~/^<host>$/ and port:<port> and path~/^<path>$/`: bound to the
/// origin of the 2xx proof, so a 401 of the same path at another allowed
/// origin (or scheme, or port) does not match. The filter
/// language's plain `path:` is a segment prefix, which would also take
/// `/api/me/child`. `path` is plain bytes ([`path_literal`]): only `/` and
/// `.` need escaping.
#[must_use]
pub fn exact_page_rule(path: &str, origin: &Destination) -> String {
    let escaped: String = path
        .chars()
        .flat_map(|c| match c {
            '/' | '.' => vec!['\\', c],
            c => vec![c],
        })
        .collect();
    let host: String = origin
        .host
        .chars()
        .flat_map(|c| if c == '.' { vec!['\\', c] } else { vec![c] })
        .collect();
    format!(
        "status:401 and method:GET and scheme:{} and host~/^{host}$/ and port:{} and path~/^{escaped}$/",
        origin.scheme, origin.port
    )
}

/// True when `path` may be written in a rule as a literal: plain bytes,
/// no segment that looks generated or holds a digit run.
fn path_literal(path: &str) -> bool {
    path.len() <= MAX_LOCATION_LEN
        && path.starts_with('/')
        && path.split('/').skip(1).all(|segment| {
            segment.bytes().all(path_byte)
                && !segment.bytes().any(|b| b.is_ascii_digit())
                && !generated(segment)
        })
}

/// A path byte a proposed literal may hold.
const fn path_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'~' | b'-')
}

/// The path of a `Location` value, query and fragment dropped, cut before
/// the first segment that is not plain or looks generated; `None` when
/// nothing is left.
fn location_path(value: &[u8]) -> Option<String> {
    let value = std::str::from_utf8(value).ok()?.trim();
    // An absolute URL or `//host/path`, by its start; a target that starts
    // with `/` is a path whatever it holds (bn-39fr).
    let url_path;
    let path = match location_kind(value) {
        LocationKind::Absolute | LocationKind::NetworkPath => {
            url_path = url_path_query(value)?;
            url_path.as_str()
        }
        _ => value,
    };
    let path = path.split(['?', '#']).next().unwrap_or_default();
    let path = path.strip_prefix('/')?;
    let mut kept: Vec<&str> = Vec::new();
    let total = path.split('/').count();
    for segment in path.split('/') {
        if segment.is_empty()
            || !segment.bytes().all(path_byte)
            || segment.bytes().any(|b| b.is_ascii_digit())
            || generated(segment)
        {
            break;
        }
        kept.push(segment);
    }
    // A path cut short is a prefix, written with a trailing `/` (the rule
    // reads it as one: [`lower_locations`]); a whole path is exact.
    let cut = if kept.len() == total { "" } else { "/" };
    let out = format!("/{}{cut}", kept.join("/"));
    (!kept.is_empty() && out.len() <= MAX_LOCATION_LEN).then_some(out)
}

/// True when the correlate module would treat `value` as a generated value
/// (a token, an id): anything stronger than [`Strength::Weak`].
///
/// [`Strength::Weak`]: crate::correlate::value::Strength::Weak
fn generated(value: &str) -> bool {
    crate::correlate::value::strength(value) != crate::correlate::value::Strength::Weak
}

/// A byte of a body marker.
const fn marker_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b' ' | b'.' | b',' | b'!' | b'?' | b'\'' | b'-')
}

/// The phrases of `text` (tags dropped) that may key a rule, best first:
/// those that name signing in, without a word that looks generated, longest
/// first. At most [`MAX_MARKERS`].
fn markers(text: &str) -> Vec<String> {
    let mut found: Vec<String> = Vec::new();
    let mut in_tag = false;
    let mut start: Option<usize> = None;
    let bytes = text.as_bytes();
    for (i, &b) in bytes.iter().enumerate() {
        if in_tag {
            if b == b'>' {
                in_tag = false;
            }
            continue;
        }
        if marker_byte(b) {
            start.get_or_insert(i);
            continue;
        }
        if let Some(from) = start.take() {
            consider(&text[from..i], &mut found);
        }
        if b == b'<' {
            in_tag = true;
        }
    }
    if let Some(from) = start.take() {
        consider(&text[from..], &mut found);
    }
    // Longest first; the order of the page breaks ties (a stable sort).
    found.sort_by_key(|m| std::cmp::Reverse(m.len()));
    found
}

/// Adds `run` (a run of marker bytes) to `found` when it may key a rule.
fn consider(run: &str, found: &mut Vec<String>) {
    if found.len() >= MAX_MARKERS {
        return;
    }
    let phrase = run.trim_matches(|c: char| !c.is_ascii_alphanumeric());
    if phrase.len() < MIN_MARKER_LEN || phrase.len() > MAX_MARKER_LEN || phrase.contains("  ") {
        return;
    }
    let lower = phrase.to_ascii_lowercase();
    if !MARKER_WORDS.iter().any(|w| lower.contains(w)) {
        return;
    }
    if phrase
        .split(' ')
        .any(|w| w.bytes().any(|b| b.is_ascii_digit()) || generated(w))
    {
        return;
    }
    if !found.iter().any(|f| f.eq_ignore_ascii_case(phrase)) {
        found.push(phrase.to_owned());
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;
    use time::macros::datetime;

    use super::*;
    use crate::flow::{HttpVersion, StatusLine};

    fn response(status: u16, headers: &[(&str, &str)]) -> Response {
        Response {
            line: Some(StatusLine {
                version: HttpVersion::Http11,
                status,
                reason: "R".into(),
            }),
            headers: headers.iter().copied().collect(),
            body: None,
            trailers: None,
            raw_head: WireBytes::default(),
            anomalies: vec![],
            timing: Timing::starting(datetime!(2026-11-21 10:00 UTC)),
        }
    }

    fn answer<'a>(response: &'a Response, body: &'a str) -> Answer<'a> {
        Answer {
            response,
            body: body.as_bytes(),
            has_body: true,
        }
    }

    #[test]
    fn response_terms_compile_and_the_rest_are_refused_with_the_reason() {
        for good in [
            "status:401",
            "status:3xx and res.header:location=/login",
            "res.body:\"Please sign in\" or status:401",
            "not type:json and res.body~/sign\\s+in/i",
            "(status:401 or status:403) -res.header:x-ok",
        ] {
            assert!(CompiledRule::parse(good).is_ok(), "{good}");
        }
        for (bad, word) in [
            ("method:get", "request"),
            ("status:401 or url:/login", "request"),
            ("header:location=/login", "res.header"),
            ("body:\"sign in\"", "res.body"),
            ("login", "bare word"),
            ("req.header:cookie", "request"),
            ("is:challenge", "flow"),
            ("tag:x", "flow"),
            ("session:alice", "flow"),
            ("in:scope", "flow"),
            ("shape:s1-0123456789abcdef0123456789abcdef", "request"),
            ("size:>10", "size"),
            ("time:>2s", "flow"),
        ] {
            let e = CompiledRule::parse(bad).expect_err(bad);
            assert!(e.to_string().contains(word), "{bad}: {e}");
        }
        assert!(matches!(
            CompiledRule::parse("status:"),
            Err(RuleError::Parse(_))
        ));
        assert!(matches!(
            CompiledRule::parse(""),
            Err(RuleError::Length { .. })
        ));
        assert!(matches!(
            CompiledRule::parse(&"status:401 or ".repeat(400)),
            Err(RuleError::Length { .. })
        ));
        // The filter language's own depth bound holds.
        let deep = format!("{}status:401{}", "(".repeat(40), ")".repeat(40));
        assert!(matches!(
            CompiledRule::parse(&deep),
            Err(RuleError::Parse(_))
        ));
    }

    #[test]
    fn a_rule_with_no_body_term_never_reads_the_body() {
        let rule = CompiledRule::parse("status:200 and res.body:secret").expect("rule");
        assert!(rule.needs_body());
        let head_only = CompiledRule::parse("status:401").expect("rule");
        assert!(!head_only.needs_body());
        let ok = response(200, &[]);
        assert!(rule.matches(&ok, b"a secret page", true));
        assert!(!rule.matches(&ok, b"a page", true));
        assert!(
            !rule.matches(&ok, b"a secret page", false),
            "no body section"
        );
        // Past the prefix nothing is found.
        let mut long = vec![b'a'; MAX_BODY_PREFIX];
        long.extend_from_slice(b" secret");
        assert!(!rule.matches(&ok, &long, true));
        // A binary prefix is not searched.
        assert!(!rule.matches(&ok, b"secret\0\0\0\x01\x02", true));
    }

    #[test]
    fn the_three_testbed_shapes_give_a_rule_that_matches_anon_only() {
        // HTML: 302 to the sign-in page as anon, the page as the session.
        let auth = response(200, &[("Content-Type", "text/html")]);
        let anon = response(
            302,
            &[(
                "Location",
                "/app/login?next=%2Fapp%2Faccount%3Fcsrf%3Dcsrf-0007",
            )],
        );
        let got = infer(
            answer(&auth, "<p>Signed in as alice</p>"),
            answer(&anon, ""),
            None,
        );
        let p = got.proposal.expect("proposal");
        assert_eq!(p.basis, Basis::Redirect);
        assert_eq!(
            p.rule.text(),
            "status:3xx and res.header:location=\"/app/login\""
        );
        assert!(p.why.contains("/app/login"), "{}", p.why);
        assert!(!p.why.contains("csrf"), "{}", p.why);
        // JSON: 401 as anon.
        let auth = response(200, &[("Content-Type", "application/json")]);
        let anon = response(401, &[("Content-Type", "application/json")]);
        let got = infer(
            answer(&auth, r#"{"user":"alice"}"#),
            answer(&anon, r#"{"error":"unauthorized"}"#),
            Some("http://h.example/api/me"),
        );
        let p = got.proposal.expect("proposal");
        assert_eq!(
            (p.basis, p.rule.text()),
            (
                Basis::Status,
                "status:401 and method:GET and scheme:http and host~/^h\\.example$/ and port:80 and path~/^\\/api\\/me$/"
            )
        );
        // 200 with the sign-in page.
        let auth = response(200, &[("Content-Type", "text/html")]);
        let anon = response(200, &[("Content-Type", "text/html")]);
        let page = "<h1>Sign in</h1>\n<p class=\"notice\">Please sign in</p>\n<form><input type=\"hidden\" name=\"csrf_token\" value=\"csrf-0012\"><label>Password <input></label><button>Sign in</button></form>";
        let got = infer(
            answer(&auth, "<h1>Messages</h1><p>Signed in as alice</p>"),
            answer(&anon, page),
            None,
        );
        let p = got.proposal.expect("proposal");
        assert_eq!(p.basis, Basis::Marker);
        assert_eq!(p.rule.text(), "res.body:\"Please sign in\"");
        assert!(got.compared.body_similarity < 1.0);
    }

    #[test]
    fn a_literal_that_looks_generated_or_is_in_the_authenticated_answer_is_never_proposed() {
        // The only redirect path segment after /sso is a token.
        let auth = response(200, &[]);
        let anon = response(
            302,
            &[("Location", "https://idp.example/sso/Zk3q9XbL2mVt8RwQ/x")],
        );
        let got = infer(answer(&auth, "ok"), answer(&anon, ""), None);
        let p = got.proposal.expect("proposal");
        assert_eq!(
            p.rule.text(),
            "status:3xx and res.header:location=\"/sso/\""
        );
        // A cut path is a prefix of whole segments.
        let at = |l: &str| {
            p.rule
                .matches(&response(302, &[("Location", l)]), b"", false)
        };
        assert!(at("https://idp.example/sso/Zk3q9XbL2mVt8RwQ/x"));
        assert!(at("/sso/other"));
        assert!(!at("/sso"));
        assert!(!at("/ssox/y"));
        // Every segment generated: no redirect rule.
        let anon = response(302, &[("Location", "/Zk3q9XbL2mVt8RwQ")]);
        assert!(
            infer(answer(&auth, "ok"), answer(&anon, ""), None)
                .proposal
                .is_err()
        );
        // The same redirect as the session: not a rule.
        let both = response(302, &[("Location", "/app/login")]);
        assert!(
            infer(answer(&both, ""), answer(&both, ""), None)
                .proposal
                .is_err()
        );
        // A marker also on the authenticated page is skipped; a phrase with a
        // number is never used.
        let auth = response(200, &[]);
        let anon = response(200, &[]);
        let got = infer(
            answer(&auth, "<a>Log in</a> welcome back"),
            answer(&anon, "<a>Log in</a><p>Login attempt 3 failed</p>"),
            None,
        );
        assert!(got.proposal.is_err(), "{:?}", got.proposal);
        // A 401 for both is not a rule either.
        let both = response(401, &[]);
        let got = infer(answer(&both, "x"), answer(&both, "x"), None);
        assert!(got.compared.same);
        assert!(got.proposal.expect_err("none").contains("the same"));
    }

    #[test]
    fn a_relative_location_is_resolved_against_the_request_url() {
        // bn-39fr: DVWA answers `Location: login.php` from /dvwa/index.php.
        let auth = response(200, &[("Content-Type", "text/html")]);
        let anon = response(302, &[("Location", "login.php")]);
        let url = Some("http://h.example/dvwa/index.php");
        let p = infer(answer(&auth, "<p>Welcome</p>"), answer(&anon, ""), url)
            .proposal
            .expect("proposal");
        assert_eq!(
            p.rule.text(),
            "status:3xx and res.header:location=\"/dvwa/login.php\""
        );
        // Without the URL a relative Location gives no rule.
        assert!(
            infer(answer(&auth, "<p>Welcome</p>"), answer(&anon, ""), None)
                .proposal
                .is_err()
        );
        // The rule, read where the request is known, matches the relative
        // form and an absolute one; it is still not a substring match.
        let rule = &p.rule;
        let on = |location: &str, at: &str| {
            rule.matches_at(
                &response(302, &[("Location", location)]),
                Some(RequestAt::get(at)),
                b"",
                false,
            )
        };
        assert!(on("login.php", "http://h.example/dvwa/index.php"));
        assert!(on("login.php?x=1", "/dvwa/index.php?y=2"));
        assert!(on("../login.php", "/dvwa/sub/index.php"));
        assert!(on("/dvwa/login.php", "/dvwa/index.php"));
        assert!(on("http://h.example/dvwa/login.php", "/dvwa/index.php"));
        assert!(!on("login.php", "/other/index.php"));
        assert!(!on("login.php.bak", "/dvwa/index.php"));
        assert!(!on("relogin.php", "/dvwa/index.php"));
        assert!(!rule.matches(&response(302, &[("Location", "login.php")]), b"", false));
        // Query-only and dot references.
        assert_eq!(
            resolve_location("?a=1", "/p/q?z").as_deref(),
            Some("/p/q?a=1")
        );
        assert_eq!(resolve_location("", "/p/q").as_deref(), Some("/p/q"));
        assert_eq!(resolve_location("./", "/p/q").as_deref(), Some("/p/"));
        assert_eq!(resolve_location("//evil/x", "/p"), None);
        assert_eq!(resolve_location("javascript:x", "/p"), None);
    }

    #[test]
    fn a_401_is_proposed_only_for_a_url_the_session_got_2xx_from() {
        // bn-39fr: an endpoint that always answers 401 is not a logged-out signal.
        let url = Some("http://h.example/api/me");
        let ok = response(200, &[]);
        let unauthorised = response(401, &[]);
        let p = infer(answer(&ok, "{}"), answer(&unauthorised, "no"), url)
            .proposal
            .expect("proposal");
        assert_eq!(
            p.rule.text(),
            "status:401 and method:GET and scheme:http and host~/^h\\.example$/ and port:80 and path~/^\\/api\\/me$/"
        );
        // The rule is for that URL: another path's 401 does not match.
        assert!(
            p.rule
                .matches_at(&unauthorised, url.map(RequestAt::get), b"", false)
        );
        // Exactly that page: no descendant, trailing slash, longer name,
        // other method, or encoded separator.
        let h = destination_of_url("http://h.example/").expect("origin");
        let on = |method: &str, target: &str| {
            p.rule.matches_at(
                &unauthorised,
                Some(RequestAt {
                    method,
                    target,
                    origin: Some(&h),
                }),
                b"",
                false,
            )
        };
        assert!(on("GET", "/api/me"));
        assert!(on("GET", "http://h.example/api/me?x=1"));
        for (method, target) in [
            ("GET", "/api/me/child"),
            ("GET", "/api/me/"),
            ("GET", "/api/mex"),
            ("GET", "/api/other"),
            ("GET", "/x/api/me"),
            ("GET", "/api%2Fme"),
            ("GET", "/apixme"),
            ("POST", "/api/me"),
        ] {
            assert!(!on(method, target), "{method} {target}");
        }
        assert!(!p.rule.matches(&unauthorised, b"", false));
        // The root path is an exact match too.
        let root = infer(
            answer(&ok, "{}"),
            answer(&unauthorised, "no"),
            Some("http://h.example/"),
        )
        .proposal
        .expect("root");
        let at = |target: &str| {
            root.rule.matches_at(
                &unauthorised,
                Some(RequestAt {
                    method: "GET",
                    target,
                    origin: Some(&h),
                }),
                b"",
                false,
            )
        };
        assert!(at("/") && at("/?q=1"));
        assert!(!at("/a") && !at("//"));
        // 401 as the session too (always-401), a 3xx or a 5xx as the
        // session, or no URL: nothing for 401.
        for session in [response(401, &[]), response(302, &[]), response(500, &[])] {
            let got = infer(answer(&session, "x"), answer(&unauthorised, "y"), url);
            assert!(got.proposal.is_err(), "{:?}", got.proposal);
        }
        let got = infer(answer(&ok, "{}"), answer(&unauthorised, "no"), None);
        assert!(got.proposal.is_err(), "{:?}", got.proposal);
    }

    /// bn-39fr: `path:` and `method:` are for a session's rule only. A
    /// response-only rule refuses them when it is compiled, and a session
    /// rule with one never matches where no request is known, `not` or
    /// `or` included.
    #[test]
    fn request_terms_belong_to_a_session_rule_and_fail_closed_without_a_request() {
        for text in [
            "path:/admin",
            "not path:/admin",
            "status:200 or not path:/admin",
            "method:GET and status:200",
            "path~/^\\/a$/",
        ] {
            let e = CompiledRule::parse(text).expect_err(text);
            assert!(e.to_string().contains("request"), "{text}: {e}");
            let rule = CompiledRule::parse_session(text).expect(text);
            assert!(rule.needs_request(), "{text}");
            let ok = response(200, &[]);
            // No request: the whole rule is false.
            assert!(!rule.matches(&ok, b"", false), "{text}");
            assert!(!rule.matches_at(&ok, None, b"", false), "{text}");
        }
        let ok = response(200, &[]);
        let at = |rule: &str, method: &str, target: &str| {
            CompiledRule::parse_session(rule).expect(rule).matches_at(
                &ok,
                Some(RequestAt {
                    method,
                    target,
                    origin: None,
                }),
                b"",
                false,
            )
        };
        assert!(at("path:/admin", "GET", "/admin/x"));
        assert!(!at("path:/admin", "GET", "/other"));
        assert!(!at("not path:/admin", "GET", "/admin"));
        assert!(at("not path:/admin", "GET", "/other"));
        assert!(at("status:200 or not path:/admin", "GET", "/admin"));
        assert!(at("method:POST", "POST", "/a"));
        assert!(!at("method:POST", "GET", "/a"));
        // A rule with no request term is the same either way.
        let plain = CompiledRule::parse("status:200").expect("rule");
        assert!(!plain.needs_request());
        assert!(plain.matches(&ok, b"", false));
    }

    /// bn-39fr review: a request target is read by its grammar. An
    /// origin-form target that holds `://` is a path, never a URL.
    #[test]
    fn a_request_target_is_read_by_its_grammar_not_by_searching_it() {
        let ok = response(200, &[]);
        let unauthorised = response(401, &[]);
        let rule = infer(
            answer(&ok, "{}"),
            answer(&unauthorised, "no"),
            Some("http://h.example/path"),
        )
        .proposal
        .expect("proposal")
        .rule;
        let h = destination_of_url("http://h.example/").expect("origin");
        let on = |target: &str| {
            rule.matches_at(
                &unauthorised,
                Some(RequestAt {
                    method: "GET",
                    target,
                    origin: Some(&h),
                }),
                b"",
                false,
            )
        };
        for yes in [
            "/path",
            "/path?x=1",
            "http://h.example/path",
            "HTTP://H.example:80/path?q",
        ] {
            assert!(on(yes), "{yes}");
        }
        for no in [
            "/relay/http://example.test/path",
            "/a/b://c/path",
            "/x?u=http://h/path",
            "http://h.example/relay/http://h2/path",
            "/relay/http://h2/path",
            "/x/http://h/http://h/path",
            "*",
            "h:443",
            "path",
            "",
            "http:/path",
            "1http://h/path",
            "http://h/path",
            "https://h.example/path",
            "http://h.example:8080/path",
        ] {
            assert!(!on(no), "{no}");
        }
        assert_eq!(
            request_target("http://h/relay/http://h2/path").as_deref(),
            Some("/relay/http://h2/path")
        );
        assert_eq!(request_target("http://h").as_deref(), Some("/"));
        assert_eq!(request_target("*"), None);
        assert_eq!(request_target("h:443"), None);
        // A redirect of an origin-form path that holds `://` is not an
        // absolute redirect, and a `Location` is resolved against a base
        // read the same way.
        assert_eq!(
            resolve_location("login", "/relay/http://h/page").as_deref(),
            Some("/relay/http://h/login")
        );
        assert_eq!(resolve_location("login", "*"), None);
        assert_eq!(
            location_path(b"/relay/http://h/login").as_deref(),
            Some("/relay/")
        );
        assert_eq!(
            location_path(b"http://h/app/login").as_deref(),
            Some("/app/login")
        );
    }

    /// bn-39fr review: a Location is classified before it is resolved; a URL
    /// never takes the request as its base.
    #[test]
    fn a_location_url_never_inherits_the_request_path() {
        let path = |l: &str| location_target_path(l, Some("/admin"));
        for url in [
            "https://other.test?x",
            "//other.test#f",
            "https://other.test",
            "//other.test",
            "https://other.test#f",
        ] {
            assert_eq!(path(url).as_deref(), Some("/"), "{url}");
        }
        for same in ["?x", "#f", "", "./admin"] {
            assert_eq!(path(same).as_deref(), Some("/admin"), "{same}");
        }
        assert_eq!(path("https://h/admin").as_deref(), Some("/admin"));
        assert_eq!(location_path(b"https://other.test?x"), None);
        assert_eq!(location_kind("https://h"), LocationKind::Absolute);
        assert_eq!(location_kind("//h"), LocationKind::NetworkPath);
        assert_eq!(location_kind("/h"), LocationKind::AbsolutePath);
        assert_eq!(location_kind("a:b"), LocationKind::Absolute);
        assert_eq!(location_kind("h/a:b"), LocationKind::Relative);
        // A rule for `/admin` does not hold for a redirect to another site.
        let ok = response(200, &[]);
        let redirect = response(302, &[("location", "https://other.test?x")]);
        let rule = infer(
            answer(&ok, "{}"),
            answer(&redirect, ""),
            Some("http://h.example/admin"),
        );
        if let Ok(p) = rule.proposal {
            assert!(
                !p.rule
                    .matches_at(&redirect, Some(RequestAt::get("/admin")), b"", false)
            );
        }
    }

    /// bn-39fr review: a relative reference resolves by RFC 3986 5.2; a
    /// query-only or fragment-only one keeps the page, never its directory.
    #[test]
    fn relative_locations_resolve_by_the_rfc() {
        let r = |l: &str, b: &str| resolve_location(l, b);
        let base = "/app/login?old=1";
        assert_eq!(r("?next=1", base).as_deref(), Some("/app/login?next=1"));
        assert_eq!(r("#done", base).as_deref(), Some("/app/login?old=1"));
        assert_eq!(r("", base).as_deref(), Some("/app/login?old=1"));
        assert_eq!(r("x", base).as_deref(), Some("/app/x"));
        assert_eq!(r("../y", base).as_deref(), Some("/y"));
        assert_eq!(r("?q", "/").as_deref(), Some("/?q"));
        assert_eq!(r("#f", "/").as_deref(), Some("/"));
        assert_eq!(r("x", "/").as_deref(), Some("/x"));
        assert_eq!(r("?q", "/app/").as_deref(), Some("/app/?q"));
        assert_eq!(r("#f", "/app/").as_deref(), Some("/app/"));
        assert_eq!(r("x", "/app/").as_deref(), Some("/app/x"));
        assert_eq!(r("../y", "/app/").as_deref(), Some("/y"));
        for l in ["?next=1", "#done", ""] {
            assert_eq!(
                location_target_path(l, Some("/app/login")).as_deref(),
                Some("/app/login"),
                "{l}"
            );
        }
    }

    /// bn-39fr review: a generated 401 rule is bound to the origin of its 2xx
    /// proof. The same method and path at another origin, scheme or port does
    /// not match; the proved origin does.
    #[test]
    fn a_generated_401_rule_is_bound_to_the_origin_it_was_proved_at() {
        let ok = response(200, &[]);
        let unauthorised = response(401, &[]);
        let rule = infer(
            answer(&ok, "{}"),
            answer(&unauthorised, "no"),
            Some("https://a.example/account"),
        )
        .proposal
        .expect("proposal")
        .rule;
        let at = |origin: &str, target: &str| {
            let d = destination_of_url(origin).expect(origin);
            rule.matches_at(
                &unauthorised,
                Some(RequestAt {
                    method: "GET",
                    target,
                    origin: Some(&d),
                }),
                b"",
                false,
            )
        };
        assert!(at("https://a.example/", "/account"));
        assert!(at("https://A.example:443/", "/account"));
        for other in [
            "https://b.example/",
            "http://a.example/",
            "https://a.example:8443/",
            "https://sub.a.example/",
            "https://aXexample/",
            "https://xa.example/",
        ] {
            assert!(!at(other, "/account"), "{other}");
        }
        // No origin at all: a bound rule does not match.
        assert!(!rule.matches_at(&unauthorised, Some(RequestAt::get("/account")), b"", false));
        // An absolute target carries its own origin.
        let abs = |u: &str| rule.matches_at(&unauthorised, Some(RequestAt::get(u)), b"", false);
        assert!(abs("https://a.example/account"));
        assert!(!abs("https://b.example/account"));
        // A rule written by hand, with no origin, keeps its meaning.
        let hand = CompiledRule::parse_session("status:401 and method:GET and path~/^\\/account$/")
            .expect("hand rule");
        let d = destination_of_url("https://b.example/").expect("origin");
        assert!(hand.matches_at(
            &unauthorised,
            Some(RequestAt {
                method: "GET",
                target: "/account",
                origin: Some(&d)
            }),
            b"",
            false
        ));
    }

    #[test]
    fn markers_are_plain_phrases_from_the_text_outside_tags() {
        let found = markers(
            "<title>Login</title><p>Your session expired.\nPlease log in again</p><input value=\"Sign in now\">",
        );
        assert_eq!(
            found,
            ["Your session expired", "Please log in again", "Login"]
        );
        assert!(
            markers("\u{1b}]0;Sign in\u{7}")
                .iter()
                .all(|m| m.bytes().all(marker_byte))
        );
    }

    fn arb_response() -> impl Strategy<Value = (u16, Option<String>, String)> {
        (
            prop_oneof![Just(200_u16), Just(302), Just(401), Just(403), 100_u16..600],
            proptest::option::of("[ -~]{0,80}"),
            "(\\PC|<|>|\"| |sign in|Please log in){0,40}",
        )
    }

    proptest! {
        /// bn-39fr: an origin-form target that holds `://` is read whole,
        /// whatever comes before or after it.
        #[test]
        fn an_origin_form_target_is_never_reduced(
            parts in proptest::collection::vec("[a-z0-9]{0,4}", 1..4),
            scheme in "[a-z]{1,5}",
            tail in "[a-z/]{0,6}",
            query in proptest::option::of("[a-z=:/]{0,6}"),
        ) {
            let mut target = format!("/{}/{scheme}://{}/{tail}", parts.join("/"), parts.join("/"));
            if let Some(q) = &query {
                target.push('?');
                target.push_str(q);
            }
            prop_assert_eq!(request_target(&target), Some(target.clone()));
            let ok = response(200, &[]);
            let unauthorised = response(401, &[]);
            let rule = infer(
                answer(&ok, "{}"),
                answer(&unauthorised, "no"),
                Some("http://h.example/page"),
            )
            .proposal
            .expect("proposal")
            .rule;
            prop_assert!(!rule.matches_at(
                &unauthorised,
                Some(RequestAt::get(&target)),
                b"",
                false
            ));
        }

        /// Hostile answers: inference never panics, a proposal always matches
        /// the anon answer and never the authenticated one, and its text has
        /// no control byte.
        #[test]
        fn a_proposal_matches_anon_and_never_the_session(
            (sa, sl, sb) in arb_response(),
            (aa, al, ab) in arb_response(),
        ) {
            let mk = |status: u16, location: Option<&str>| {
                let headers: Vec<(&str, &str)> =
                    location.map(|l| ("Location", l)).into_iter().collect();
                response(status, &headers)
            };
            let session = mk(sa, sl.as_deref());
            let anon = mk(aa, al.as_deref());
            let url = Some("http://h.example/app/page");
            let got = infer(answer(&session, &sb), answer(&anon, &ab), url);
            if let Ok(p) = got.proposal {
                prop_assert!(p.rule.matches_at(&anon, url.map(RequestAt::get), ab.as_bytes(), true));
                prop_assert!(!p.rule.matches_at(&session, url.map(RequestAt::get), sb.as_bytes(), true));
                prop_assert!(p.rule.text().bytes().all(|b| (b' '..=b'~').contains(&b)));
            }
        }
    }

    /// th-3hyfjh, th-1lgo6f: what the start of a body that is still arriving
    /// decides, the whole body never takes back, wherever the cut is and
    /// whatever comes (a NUL makes it binary); the whole decides everything.
    #[test]
    fn an_answer_known_from_the_start_of_a_body_is_the_answer() {
        let r = response(200, &[("content-type", "text/html")]);
        let bodies: [&[u8]; 2] = [
            b"<html>a secret and a token</html>",
            b"<html>a secret and a token</html>\0",
        ];
        let terms = [
            "status:200",
            "status:404",
            "res.body:secret",
            "res.body:nowhere",
            "res.body~/token<.html>$/",
        ];
        let mut rules: Vec<String> = Vec::new();
        for a in terms {
            for b in terms {
                rules.extend([
                    format!("{a} and {b}"),
                    format!("{a} or {b}"),
                    format!("{a} and not {b}"),
                    format!("not ({a} or not {b})"),
                ]);
            }
        }
        let mut decided = 0;
        for text in &rules {
            let rule = CompiledRule::parse(text).expect("rule");
            for body in bodies {
                let full = rule.matches(&r, body, true);
                let whole = rule.known(&r, Some(body), BodyPart::Whole);
                assert_eq!(whole, Some(full), "{text}");
                let cuts = (0..=body.len()).map(|at| Some(&body[..at]));
                for start in cuts.chain([None]) {
                    if let Some(known) = rule.known(&r, start, BodyPart::Arriving) {
                        assert_eq!(known, full, "{text} with {start:?}");
                        decided += 1;
                    }
                }
            }
        }
        assert!(decided > 0);
        // Only what a broken-off flow kept is settled.
        let rule = CompiledRule::parse("res.body:secret").expect("rule");
        let known = |body: &[u8], part| rule.known(&r, Some(body), part);
        assert_eq!(known(b"a secret", BodyPart::Arriving), None);
        assert_eq!(known(b"a secret", BodyPart::Kept), Some(true));
        assert_eq!(known(b"a secret\0", BodyPart::Kept), None);
        assert_eq!(known(b"a secret\0", BodyPart::Whole), Some(false));
    }

    /// A rule reads no further than its prefix, so a response that never
    /// ends is decided once that much is there.
    #[test]
    fn a_body_as_long_as_the_rule_reads_is_whole_for_it() {
        let r = response(200, &[]);
        let rule = CompiledRule::parse("not res.body~/secret/").expect("rule");
        let body = vec![b'a'; MAX_BODY_PREFIX];
        assert_eq!(rule.known(&r, Some(&body[1..]), BodyPart::Arriving), None);
        assert_eq!(rule.known(&r, Some(&body), BodyPart::Arriving), Some(true));
    }
}
