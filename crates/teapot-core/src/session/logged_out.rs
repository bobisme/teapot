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
//! with `and`, `or`, `not`, `-` and parentheses. Everything else is refused
//! with the reason ([`RuleError::NotAResponseTerm`]): a term about the
//! request (`method:`, `host:`, `path:`, `url:`, `port:`, `scheme:`,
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
//! 1. `status:401`, when only the `anon` answer is a 401;
//! 2. `status:3xx and res.header:location="<path>"`, when the `anon` answer
//!    redirects: the path of its `Location` without query or fragment, cut
//!    before the first segment that looks generated;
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
//! Owner: bn-2pcb (M4, notes/m4-layout.md).

use std::borrow::Cow;

use crate::diff::{DiffOptions, NoStore, diff_response};
use crate::filter::ast::{Expr, ExprKind, Side, StrField, Term};
use crate::filter::eval::{BodySide, BodyText, FlowContext, Matcher, is_binary_body};
use crate::flow::{
    Annotations, Body, ConnectionFacts, Flow, FlowId, FlowState, Headers, Origin, Provenance,
    Request, Response, Timing, WireBytes,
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
}

impl CompiledRule {
    /// Compiles a declared rule.
    ///
    /// # Errors
    ///
    /// [`RuleError`]: not a filter expression, or a term that is not about
    /// the response (module docs).
    pub fn compile(rule: &LoggedOutRule) -> Result<Self, RuleError> {
        let text = rule.as_str();
        let filter = crate::filter::parse(text).map_err(|e| RuleError::Parse(e.to_string()))?;
        let root = filter.root.as_ref().ok_or(RuleError::Empty)?;
        let mut needs_body = false;
        check(root, text, &mut needs_body)?;
        Ok(Self {
            text: text.to_owned(),
            matcher: Matcher::new(&filter),
            needs_body,
        })
    }

    /// Checks `text` as a rule and compiles it.
    ///
    /// # Errors
    ///
    /// [`RuleError::Length`], or as [`Self::compile`].
    pub fn parse(text: &str) -> Result<Self, RuleError> {
        let rule = LoggedOutRule::new(text).map_err(|_| RuleError::Length {
            bound: crate::session::MAX_RULE_LEN,
        })?;
        Self::compile(&rule)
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
        let flow = view(response);
        let body = body.get(..MAX_BODY_PREFIX).unwrap_or(body);
        let context = Prefix {
            body: (self.needs_body && has_body).then_some(body),
        };
        self.matcher.matches(&flow, &context)
    }
}

/// Checks every term of `expr` (module docs, "What a rule may say").
fn check(expr: &Expr, source: &str, needs_body: &mut bool) -> Result<(), RuleError> {
    let refuse = |why: &'static str| RuleError::NotAResponseTerm {
        term: expr.span.slice(source).chars().take(64).collect(),
        why,
    };
    match &expr.kind {
        ExprKind::And(children) | ExprKind::Or(children) => {
            for child in children {
                check(child, source, needs_body)?;
            }
            Ok(())
        }
        ExprKind::Not(child) => check(child, source, needs_body),
        ExprKind::Term(term) => match term {
            Term::Status(_) => Ok(()),
            Term::Str(s) if s.field == StrField::ContentType => Ok(()),
            Term::Header(h) => match h.side {
                Side::Response => Ok(()),
                Side::Request => Err(refuse("it reads the request; a rule reads the response")),
                Side::Either => Err(refuse(
                    "`header:` reads the request too; write `res.header:`",
                )),
            },
            Term::Body(b) => match b.side {
                Side::Response => {
                    *needs_body = true;
                    Ok(())
                }
                Side::Request => Err(refuse("it reads the request; a rule reads the response")),
                Side::Either => Err(refuse("`body:` reads the request too; write `res.body:`")),
            },
            Term::Text(_) => Err(refuse(
                "a bare word searches the URL and the request too; write `res.body:\"...\"`",
            )),
            Term::Str(_) | Term::Method(_) | Term::Port(_) | Term::Shape(_) | Term::Graphql(_) => {
                Err(refuse("it is about the request; a rule reads the response"))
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

/// The flow a rule sees: the response's status line and headers, nothing of
/// the request (no rule term reads it).
fn view(response: &Response) -> Flow {
    let timing = Timing::starting(response.timing.start);
    Flow {
        http_version: None,
        h2_stream: None,
        id: FlowId(0),
        state: FlowState::Complete,
        origin: Origin::Replay,
        parent: None,
        provenance: Provenance::Originated,
        destination: None,
        connection: ConnectionFacts::default(),
        request: Request {
            line: None,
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
    fn matches(&self, rule: &CompiledRule) -> bool {
        rule.matches(self.response, self.body, self.has_body)
    }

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
pub fn infer(session: Answer<'_>, anon: Answer<'_>) -> Inferred {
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
    let proposal = propose(session, anon, compared);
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

fn propose(session: Answer<'_>, anon: Answer<'_>, compared: Compared) -> Result<Proposal, String> {
    if anon.status().is_none() || session.status().is_none() {
        return Err("one of the two answers has no status line".to_owned());
    }
    let holds = |rule: &CompiledRule| anon.matches(rule) && !session.matches(rule);
    let session_said = status_text(session.status());
    // 1. A 401 only as anon.
    if anon.status() == Some(401)
        && let Ok(rule) = CompiledRule::parse("status:401")
        && holds(&rule)
    {
        return Ok(Proposal {
            rule,
            basis: Basis::Status,
            why: format!("as anon the URL answers 401, as the session {session_said}"),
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

/// A path byte a proposed literal may hold.
const fn path_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'~' | b'-')
}

/// The path of a `Location` value, query and fragment dropped, cut before
/// the first segment that is not plain or looks generated; `None` when
/// nothing is left.
fn location_path(value: &[u8]) -> Option<String> {
    let value = std::str::from_utf8(value).ok()?.trim();
    let path = match value.find("://") {
        Some(at) => {
            let rest = &value[at + 3..];
            &rest[rest.find('/')?..]
        }
        None => value,
    };
    let path = path.split(['?', '#']).next().unwrap_or_default();
    let path = path.strip_prefix('/')?;
    let mut kept: Vec<&str> = Vec::new();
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
    let out = format!("/{}", kept.join("/"));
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
            ("status:401 or path:/login", "request"),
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
        );
        let p = got.proposal.expect("proposal");
        assert_eq!((p.basis, p.rule.text()), (Basis::Status, "status:401"));
        // 200 with the sign-in page.
        let auth = response(200, &[("Content-Type", "text/html")]);
        let anon = response(200, &[("Content-Type", "text/html")]);
        let page = "<h1>Sign in</h1>\n<p class=\"notice\">Please sign in</p>\n<form><input type=\"hidden\" name=\"csrf_token\" value=\"csrf-0012\"><label>Password <input></label><button>Sign in</button></form>";
        let got = infer(
            answer(&auth, "<h1>Messages</h1><p>Signed in as alice</p>"),
            answer(&anon, page),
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
        let got = infer(answer(&auth, "ok"), answer(&anon, ""));
        let p = got.proposal.expect("proposal");
        assert_eq!(p.rule.text(), "status:3xx and res.header:location=\"/sso\"");
        // Every segment generated: no redirect rule.
        let anon = response(302, &[("Location", "/Zk3q9XbL2mVt8RwQ")]);
        assert!(
            infer(answer(&auth, "ok"), answer(&anon, ""))
                .proposal
                .is_err()
        );
        // The same redirect as the session: not a rule.
        let both = response(302, &[("Location", "/app/login")]);
        assert!(
            infer(answer(&both, ""), answer(&both, ""))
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
        );
        assert!(got.proposal.is_err(), "{:?}", got.proposal);
        // A 401 for both is not a rule either.
        let both = response(401, &[]);
        let got = infer(answer(&both, "x"), answer(&both, "x"));
        assert!(got.compared.same);
        assert!(got.proposal.expect_err("none").contains("the same"));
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
            let got = infer(answer(&session, &sb), answer(&anon, &ab));
            if let Ok(p) = got.proposal {
                prop_assert!(p.rule.matches(&anon, ab.as_bytes(), true));
                prop_assert!(!p.rule.matches(&session, sb.as_bytes(), true));
                prop_assert!(p.rule.text().bytes().all(|b| (b' '..=b'~').contains(&b)));
            }
        }
    }
}
