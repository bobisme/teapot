//! Evaluate a parsed filter against a flow, in memory.
//!
//! Owner: bn-3nu.
//!
//! This is the reference semantics of the filter language. `flows tail`,
//! intercept rules and Lua hook selection call it directly; the SQL compiler
//! in the store (bn-55p) is differentially tested against it.
//!
//! [`Matcher::new`] lowers a [`Filter`] once (patterns folded to lower case,
//! globs compiled, children ordered cheapest first) and [`Matcher::matches`]
//! runs it over many flows. Header, method, status, size, time and flag terms
//! do not allocate. A term that needs the URL builds it into a [`Scratch`]
//! buffer, which [`Matcher::matches_with`] lets a caller reuse.
//!
//! # What each term reads
//!
//! The message as received is used: `flow.request` and `flow.response`, not the
//! `*_sent` copies. A term that needs a part the flow does not have is false:
//! no response (a live flow), no request line, a non-UTF-8 target or host. It
//! is false under every operator, so `not status:200` is true for a live flow.
//!
//! - **Destination** (`scheme`, `host`, `port`, `url`): from `flow.destination`
//!   when set, else from the request target (absolute form), else the `Host`
//!   header; the port defaults from the scheme. The URL is the absolute-form
//!   target as sent, or `scheme://host[:port]target` with the port left out
//!   when it is the scheme's default.
//! - **`path`**: the target up to `?` or `#`; for an absolute URL with nothing
//!   after the host, the path the origin is sent (`/`, or `*` for OPTIONS).
//! - **`type`**: the response `Content-Type` up to the first `;`, trimmed.
//! - **`method`**: the request method, byte for byte (the parser upper-cases
//!   the filter side; methods are case-sensitive on the wire).
//! - **`size`**: observed length of the body when known, else the captured
//!   length. A message with no body is 0; a missing message has no size.
//! - **`time`**: response `body_done` minus request `start`; false until the
//!   response has finished.
//! - **`header`**: any header of the name (ASCII case-insensitive); with
//!   `=text`, a value containing the text without ASCII case. Works on raw
//!   bytes, so non-UTF-8 values are searched too. Trailers are not searched.
//! - **`is:`** `intercepted` is the flow state; `replay` is origin replay; `websocket` is a recorded WebSocket message
//!   list or a `101` response with `Upgrade: websocket`; `error` is state
//!   error or an error message; `tls` is an `https` destination or TLS facts;
//!   `noise` comes from the context.
//! - **`has:`** `response` is a response present; `body` a non-empty request or
//!   response body; `cookie` a `Cookie` request or `Set-Cookie` response
//!   header; `finding` comes from the context.
//! - **`tag:`** any tag; **`session:`** the session name; both whole-value
//!   globs without case ([`fields::NAME_RULES`]).
//!
//! # Body terms and the context
//!
//! Body text comes from [`FlowContext::body_text`], because decoding
//! (bn-3tf) and blob access are not this module's business. The evaluator asks
//! for at most [`MAX_BODY_TEXT`] bytes per body (the plan's 20 MB decode
//! output limit) and cuts anything longer it is handed, so one flow costs at
//! most two bounded scans. What the answer does to a term:
//!
//! - [`BodyText::Absent`] (no body): false.
//! - [`BodyText::Unavailable`] (not decodable, blob not at hand): false.
//! - [`BodyText::Binary`] (the body sniffs as binary, see below): false.
//! - [`BodyText::Text`]: searched; a body longer than the limit is searched up
//!   to the limit, so text past it is never found.
//!
//! **Binary bodies are not searched.** A body whose decoded bytes the sniffer
//! classes as binary or as an image ([`is_binary_body`]: magic numbers, a NUL,
//! or more than 1 in 20 control characters in the first 64 KiB, judged on the
//! bytes alone, not the declared `Content-Type`) never matches a bare word or a
//! `body:` term, plain or `~/regex/`, so `not body:x` is true for it. Lossy
//! UTF-8 of random bytes would make any short needle match somewhere, which is
//! noise, and it lets the store's full-text index, which holds no text for such
//! bodies, answer alone (bn-qui). `has:body` and `size:` still see the body.
//!
//! Evaluation is two-valued, so "unknown" is false and `not body:x` is true
//! for a body that could not be read. A caller for which that matters (a
//! rule that must not fire on unreadable bodies) checks the body first.
//!
//! The default context ([`DefaultContext`]) reads bodies stored inline
//! (`BodyRef::Bytes`), undoing their content coding with the decoders'
//! limits (bn-3tf, [`crate::decode`]), lossy as UTF-8; an unknown coding, a
//! body that decodes to nothing, and blob references are `Unavailable`, and a
//! body [`is_binary_body`] classes as binary is `Binary`. It answers "no" to `in:scope`,
//! `has:finding` and `is:noise`, and reads `session:` from the flow's
//! annotations. [`ScopedContext`] wraps any context to answer `in:scope` from
//! a scope snapshot ([`crate::scope`]: every wire name, the destination, the
//! ports, the scheme and the path of the request as received).
//!
//! The bare word searches the URL, header names and values of both messages,
//! then both bodies that are not binary, as plain text without case.

use std::borrow::Cow;

use memchr::memchr2;
use regex::Regex;

use super::ast::{
    BodyTerm, BodyTest, Compare, Expr, ExprKind, Filter, HasFlag, HeaderTerm, IsFlag, NoiseTerm,
    Pattern, Side, SizeTerm, StatusTest, StrField, StrTerm, StrTest, Term, TextTerm,
};
use super::fields::REFUSED_PREFIX;
use super::fields::{
    BODY_IGNORE_CASE, FIELDS, FieldKind, HEADER_VALUE_IGNORE_CASE, NAME_RULES, TextMatch, TextRules,
};
use super::glob::Glob;
use crate::codec::head::TargetForm;
use crate::flow::{
    Body, BodyRef, Destination, Flow, FlowProtocol, FlowState, Headers, Origin, Request, Response,
    Scheme,
};
use crate::noise::NoiseClass;

/// Most body bytes one body term looks at, per body per flow: the plan's
/// decode output limit (6.2).
pub const MAX_BODY_TEXT: usize = 20 * 1024 * 1024;

/// Which message a body belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BodySide {
    /// The request body.
    Request,
    /// The response body.
    Response,
}

/// What a [`FlowContext`] knows about a body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BodyText<'a> {
    /// The message has no body.
    Absent,
    /// There is a body but its text cannot be had here.
    Unavailable,
    /// The decoded body is binary ([`is_binary_body`]): text search does not
    /// look inside it.
    Binary,
    /// The decoded text.
    Text(Cow<'a, str>),
}

/// Data the evaluator cannot read from the flow itself.
///
/// The caller supplies it; every method has the answer [`DefaultContext`] gives, so an
/// implementation overrides only what it knows (M2: scope and session; M3:
/// findings and noise; bn-3tf: decoded bodies).
pub trait FlowContext {
    /// `in:scope`. Default: false.
    fn in_scope(&self, flow: &Flow) -> bool {
        let _ = flow;
        false
    }

    /// The session the flow was sent as, for `session:`. Default: the name in
    /// the flow's annotations.
    fn session<'a>(&'a self, flow: &'a Flow) -> Option<&'a str> {
        flow.annotations.session.as_deref()
    }

    /// `has:finding`. Default: false.
    fn has_finding(&self, flow: &Flow) -> bool {
        let _ = flow;
        false
    }

    /// The flow's noise class, for `noise:` and `is:noise`. Default: the one
    /// stored on the flow at capture (`flow.annotations.noise`).
    fn noise(&self, flow: &Flow) -> NoiseClass {
        flow.annotations.noise
    }

    /// Decoded text of a body, at most `max` bytes (a longer answer is cut by
    /// the evaluator). Default: [`inline_body_text`].
    ///
    /// An implementation that reads bodies from elsewhere answers
    /// [`BodyText::Binary`] where [`is_binary_body`] holds for the decoded
    /// bytes (the evaluator cannot tell from lossy text); [`inline_body_text`]
    /// over a copy of the message does both.
    fn body_text<'a>(&'a self, flow: &'a Flow, side: BodySide, max: usize) -> BodyText<'a> {
        inline_body_text(flow, side, max)
    }
}

/// The context that knows nothing: see the module docs for its answers.
#[derive(Debug, Clone, Copy, Default)]
pub struct DefaultContext;

impl FlowContext for DefaultContext {}

/// A context that answers `in:scope` from a scope snapshot
/// ([`crate::scope::Scope::contains_flow`]) and everything else from `inner`.
///
/// `flows tail`, intercept and rule filters, and the store's residual
/// evaluation wrap their context in this with the scope in force, so one
/// definition of `in:scope` holds everywhere (bn-1dh).
///
/// ```
/// use teapot_core::filter::eval::{DefaultContext, Matcher, ScopedContext};
/// use teapot_core::scope::Scope;
///
/// let scope = Scope::default();
/// let ctx = ScopedContext::new(&scope, &DefaultContext);
/// let matcher = Matcher::new(&teapot_core::filter::parse("in:scope")?);
/// # let _ = (&matcher, &ctx);
/// # Ok::<(), teapot_core::filter::ParseError>(())
/// ```
#[derive(Debug, Clone, Copy)]
pub struct ScopedContext<'a, C: ?Sized> {
    scope: &'a crate::scope::Scope,
    inner: &'a C,
}

impl<'a, C: FlowContext + ?Sized> ScopedContext<'a, C> {
    /// `inner`, with `in:scope` answered by `scope`.
    #[must_use]
    pub const fn new(scope: &'a crate::scope::Scope, inner: &'a C) -> Self {
        Self { scope, inner }
    }
}

impl<C: FlowContext + ?Sized> FlowContext for ScopedContext<'_, C> {
    fn in_scope(&self, flow: &Flow) -> bool {
        self.scope.contains_flow(flow)
    }

    fn session<'a>(&'a self, flow: &'a Flow) -> Option<&'a str> {
        self.inner.session(flow)
    }

    fn has_finding(&self, flow: &Flow) -> bool {
        self.inner.has_finding(flow)
    }

    fn noise(&self, flow: &Flow) -> NoiseClass {
        self.inner.noise(flow)
    }

    fn body_text<'a>(&'a self, flow: &'a Flow, side: BodySide, max: usize) -> BodyText<'a> {
        self.inner.body_text(flow, side, max)
    }
}

/// True when text search treats a decoded body as binary and does not look
/// inside it.
///
/// The sniffer ([`crate::sniff::sniff`]) classes the bytes as binary or as
/// an image, with no declared type: the bytes alone decide, so the answer
/// does not depend on which message headers a caller has.
///
/// This is the one definition: the evaluator applies it through
/// [`inline_body_text`], and the store's indexer uses it to decide which
/// bodies hold no text, so the index and the evaluator agree. The sniffer
/// reads at most [`crate::sniff::SNIFF_WINDOW`] bytes and whether there are
/// more, so a caller with a prefix of the body passes at least one byte more
/// than the window. An empty body is not binary.
#[must_use]
pub fn is_binary_body(decoded: &[u8]) -> bool {
    matches!(
        crate::sniff::sniff(None, decoded).kind,
        crate::sniff::Kind::Binary | crate::sniff::Kind::Image { .. }
    )
}

/// A body that is stored inline, content-decoded, as text.
///
/// At most `max` bytes of output, the other decode limits at their defaults.
/// A decode that
/// stops early still gives the text it produced; an unknown coding or one that
/// produced nothing is [`BodyText::Unavailable`], as is a blob reference; no
/// body is [`BodyText::Absent`]; decoded bytes that [`is_binary_body`] classes
/// as binary are [`BodyText::Binary`]. Invalid UTF-8 is replaced, not refused.
#[must_use]
pub fn inline_body_text(flow: &Flow, side: BodySide, max: usize) -> BodyText<'_> {
    let (body, headers) = match side {
        BodySide::Request => (flow.request.body.as_ref(), &flow.request.headers),
        BodySide::Response => match &flow.response {
            Some(r) => (r.body.as_ref(), &r.headers),
            None => return BodyText::Absent,
        },
    };
    let Some(body) = body else {
        return BodyText::Absent;
    };
    let BodyRef::Bytes(bytes) = &body.content else {
        return BodyText::Unavailable;
    };
    let bytes = bytes.as_bytes();
    let coded = headers.get_all(b"content-encoding").any(|v| {
        v.split(|&b| b == b',').any(|c| {
            !c.trim_ascii().eq_ignore_ascii_case(b"identity") && !c.trim_ascii().is_empty()
        })
    });
    if !coded {
        if is_binary_body(bytes) {
            return BodyText::Binary;
        }
        let bytes = bytes.get(..max).unwrap_or(bytes);
        return BodyText::Text(String::from_utf8_lossy(bytes));
    }
    let limits = crate::decode::Limits {
        max_output: max.min(crate::decode::DEFAULT_MAX_OUTPUT),
        ..crate::decode::Limits::default()
    };
    match crate::decode::decode_body(headers, bytes, &limits) {
        Ok(decoded) if is_binary_body(&decoded.data) => BodyText::Binary,
        Ok(decoded) if !decoded.data.is_empty() || decoded.is_complete() => BodyText::Text(
            Cow::Owned(String::from_utf8_lossy(&decoded.data).into_owned()),
        ),
        _ => BodyText::Unavailable,
    }
}

/// A reusable buffer for the one thing evaluation builds: the URL. Keep one
/// per thread and pass it to [`Matcher::matches_with`] to avoid allocating per
/// flow.
#[derive(Debug, Default)]
pub struct Scratch {
    url: String,
}

impl Scratch {
    /// An empty buffer.
    #[must_use]
    pub const fn new() -> Self {
        Self { url: String::new() }
    }
}

/// A filter lowered for repeated evaluation.
#[derive(Debug, Clone)]
pub struct Matcher {
    root: Option<Node>,
}

impl Filter {
    /// Lower this filter for evaluation; see [`Matcher`].
    #[must_use]
    pub fn matcher(&self) -> Matcher {
        Matcher::new(self)
    }
}

impl Matcher {
    /// Lower `filter`. An empty filter matches every flow.
    #[must_use]
    pub fn new(filter: &Filter) -> Self {
        Self {
            root: filter.root.as_ref().map(lower_expr),
        }
    }

    /// True when `flow` satisfies the filter.
    #[must_use]
    pub fn matches<C: FlowContext + ?Sized>(&self, flow: &Flow, ctx: &C) -> bool {
        self.matches_with(&mut Scratch::new(), flow, ctx)
    }

    /// [`matches`](Self::matches) with the [`DefaultContext`].
    #[must_use]
    pub fn matches_default(&self, flow: &Flow) -> bool {
        self.matches(flow, &DefaultContext)
    }

    /// [`matches`](Self::matches) reusing `scratch`.
    #[must_use]
    pub fn matches_with<C: FlowContext + ?Sized>(
        &self,
        scratch: &mut Scratch,
        flow: &Flow,
        ctx: &C,
    ) -> bool {
        let Some(root) = &self.root else {
            return true;
        };
        let mut view = View::new(flow, ctx, scratch);
        eval(root, &mut view)
    }

    /// bn-2476: the filter's answer for a request in hand, from its head
    /// alone, when the head decides it.
    ///
    /// `Some(answer)` means: every flow whose `request` is `request` (line
    /// and headers; trailers and body are not read), whose `destination` is
    /// `destination` and which has no response, gets `answer` from
    /// [`Matcher::matches`], whatever else it holds (state, origin, tags,
    /// bodies, connection facts) and whatever the context answers (scope,
    /// noise, findings, session, body text). `None` when the answer may
    /// depend on any of that.
    ///
    /// The head terms ([`HeadLeaf`]: `url`, `scheme`, `host`, `path`,
    /// `type`, `method`, `port`, `header`) are evaluated by the same code as
    /// in a full match, on the same parts; every other term is unknown. The
    /// tree is evaluated in three values (Kleene): `and` is false when one
    /// operand is false and true when all are true, `or` the other way,
    /// `not` swaps true and false and keeps unknown. A definite answer
    /// therefore holds under every value the unknown terms can take: the
    /// full two-valued evaluation, which gives each unknown term some value,
    /// reaches the same answer. An empty filter is `Some(true)`.
    #[must_use]
    pub fn on_request_head(
        &self,
        scratch: &mut Scratch,
        request: &Request,
        destination: Option<&Destination>,
    ) -> Option<bool> {
        let Some(root) = &self.root else {
            return Some(true);
        };
        let mut head = Head::new(request, None, destination, scratch);
        decide(root, &mut |leaf| match leaf {
            Leaf::Head(leaf) => Some(eval_head(leaf, &mut head)),
            _ => None,
        })
    }

    /// bn-31z5n: the filter's answer for a flow whose response body is there
    /// in part only, or not at all, when what is there decides it; `None`
    /// when it depends on the rest.
    ///
    /// Three values, as [`Self::on_request_head`] has them. The terms on the
    /// heads and the status are judged as in a full match, and every other
    /// term is unknown, with one exception: once the flow has `ended`, what
    /// was kept of the body is all there will be, and a text in it is found.
    /// One that is not in it may have been in the rest. A pattern stays
    /// unknown (`$` may match a cut).
    ///
    /// While the body is still arriving not even a text it holds counts
    /// (th-1lgo6f): a full match finds no text in a body it takes for binary,
    /// and a NUL that comes later makes it that.
    #[must_use]
    pub fn on_partial_response<C: FlowContext + ?Sized>(
        &self,
        flow: &Flow,
        ctx: &C,
        ended: bool,
    ) -> Option<bool> {
        let Some(root) = &self.root else {
            return Some(true);
        };
        let mut scratch = Scratch::new();
        let mut view = View::new(flow, ctx, &mut scratch);
        decide(root, &mut |leaf| match leaf {
            Leaf::Head(_) | Leaf::Status(_) => Some(eval_leaf(leaf, &mut view)),
            Leaf::Body {
                side: Side::Response,
                test: BodyCheck::Contains(_),
            } if ended => eval_leaf(leaf, &mut view).then_some(true),
            _ => None,
        })
    }
}

/// The three-valued evaluation over what `known` says of each term: `None`
/// is unknown.
fn decide(node: &Node, known: &mut dyn FnMut(&Leaf) -> Option<bool>) -> Option<bool> {
    match node {
        Node::And(items) => {
            let mut unknown = false;
            for item in items {
                match decide(item, known) {
                    Some(false) => return Some(false),
                    Some(true) => {}
                    None => unknown = true,
                }
            }
            (!unknown).then_some(true)
        }
        Node::Or(items) => {
            let mut unknown = false;
            for item in items {
                match decide(item, known) {
                    Some(true) => return Some(true),
                    Some(false) => {}
                    None => unknown = true,
                }
            }
            (!unknown).then_some(false)
        }
        Node::Not(inner) => decide(inner, known).map(|b| !b),
        Node::Leaf(leaf) => known(leaf),
    }
}

// ---------------------------------------------------------------------------
// Lowering

#[derive(Debug, Clone)]
enum Node {
    And(Vec<Self>),
    Or(Vec<Self>),
    Not(Box<Self>),
    Leaf(Leaf),
}

#[derive(Debug, Clone)]
enum Leaf {
    Text(Box<[u8]>),
    /// A term that reads the request head, the response head and the
    /// destination only ([`HeadLeaf`]).
    Head(HeadLeaf),
    Status(StatusTest),
    Size(SizeTerm),
    Time(Compare<u64>),
    Body {
        side: Side,
        test: BodyCheck,
    },
    Is(IsFlag),
    Has(HasFlag),
    State(FlowState),
    Proto(FlowProtocol),
    Noise(NoiseTerm),
    Tag(StrCheck),
    Session(StrCheck),
    InScope,
    /// bn-ybs6: the request's endpoint shape key.
    Shape(Box<str>),
    /// bn-drg4: the request's GraphQL operation label.
    Graphql(StrCheck),
}

/// bn-2476: the terms that read nothing but the request (line and
/// headers), the response head and the destination: `url`, `scheme`,
/// `host`, `path`, `type`, `method`, `port` and `header`. One evaluation
/// ([`eval_head`] over a [`Head`]) serves the full match and
/// [`Matcher::on_request_head`], so the two cannot read them differently.
#[derive(Debug, Clone)]
enum HeadLeaf {
    Str(StrField, StrCheck),
    Method(Box<[u8]>),
    Port(Compare<u16>),
    Header {
        side: Side,
        name: Box<[u8]>,
        value: Option<Box<[u8]>>,
    },
}

/// A text comparison lowered from a [`Pattern`] or regular expression.
#[derive(Debug, Clone)]
enum StrCheck {
    Plain {
        pattern: Box<str>,
        matching: TextMatch,
        ignore_case: bool,
    },
    Glob(Glob),
    Regex(Regex),
}

#[derive(Debug, Clone)]
enum BodyCheck {
    Contains(Box<[u8]>),
    Regex(Regex),
}

fn lower_expr(expr: &Expr) -> Node {
    match &expr.kind {
        ExprKind::And(items) => Node::And(sorted(items)),
        ExprKind::Or(items) => Node::Or(sorted(items)),
        ExprKind::Not(inner) => Node::Not(Box::new(lower_expr(inner))),
        ExprKind::Term(term) => Node::Leaf(lower_term(term)),
    }
}

/// Lower children and put the cheap ones first. Evaluation is pure, so order
/// changes cost, never the answer.
fn sorted(items: &[Expr]) -> Vec<Node> {
    let mut nodes: Vec<Node> = items.iter().map(lower_expr).collect();
    nodes.sort_by_key(cost);
    nodes
}

fn cost(node: &Node) -> u8 {
    match node {
        Node::And(items) | Node::Or(items) => items.iter().map(cost).max().unwrap_or(0),
        Node::Not(inner) => cost(inner),
        Node::Leaf(leaf) => match leaf {
            Leaf::Text(_) | Leaf::Body { .. } | Leaf::Shape(_) | Leaf::Graphql(_) => 3,
            Leaf::Head(HeadLeaf::Str(..) | HeadLeaf::Header { .. })
            | Leaf::Tag(_)
            | Leaf::Session(_) => 2,
            Leaf::InScope
            | Leaf::Is(_)
            | Leaf::Has(_)
            | Leaf::State(_)
            | Leaf::Proto(_)
            | Leaf::Noise(_) => 1,
            Leaf::Head(HeadLeaf::Method(_) | HeadLeaf::Port(_))
            | Leaf::Status(_)
            | Leaf::Size(_)
            | Leaf::Time(_) => 0,
        },
    }
}

fn lower_term(term: &Term) -> Leaf {
    match term {
        Term::Text(TextTerm { text, .. }) => Leaf::Text(fold_bytes(text, BODY_IGNORE_CASE)),
        Term::Str(StrTerm { field, test }) => {
            let rules = rules_for(*field);
            let check = match test {
                StrTest::Glob(pattern) => lower_pattern(pattern, rules),
                StrTest::Regex(re) => StrCheck::Regex(re.regex.clone()),
            };
            Leaf::Head(HeadLeaf::Str(*field, check))
        }
        Term::Method(m) => Leaf::Head(HeadLeaf::Method(m.as_bytes().into())),
        Term::Port(cmp) => Leaf::Head(HeadLeaf::Port(*cmp)),
        Term::Status(test) => Leaf::Status(*test),
        Term::Size(size) => Leaf::Size(*size),
        Term::Time(cmp) => Leaf::Time(*cmp),
        Term::Header(HeaderTerm { side, name, value }) => Leaf::Head(HeadLeaf::Header {
            side: *side,
            name: name.to_ascii_lowercase().into_bytes().into(),
            value: value
                .as_deref()
                .map(|v| fold_bytes(v, HEADER_VALUE_IGNORE_CASE)),
        }),
        Term::Body(BodyTerm { side, test }) => Leaf::Body {
            side: *side,
            test: match test {
                BodyTest::Contains(text) => BodyCheck::Contains(fold_bytes(text, BODY_IGNORE_CASE)),
                BodyTest::Regex(re) => BodyCheck::Regex(re.regex.clone()),
            },
        },
        Term::Is(flag) => Leaf::Is(*flag),
        Term::Has(flag) => Leaf::Has(*flag),
        Term::State(state) => Leaf::State(*state),
        Term::Proto(protocol) => Leaf::Proto(*protocol),
        Term::Noise(noise) => Leaf::Noise(*noise),
        Term::Tag(pattern) => Leaf::Tag(lower_pattern(pattern, NAME_RULES)),
        Term::Session(pattern) => Leaf::Session(lower_pattern(pattern, NAME_RULES)),
        Term::InScope => Leaf::InScope,
        Term::Shape(key) => Leaf::Shape(key.as_str().into()),
        Term::Graphql(pattern) => Leaf::Graphql(lower_pattern(
            pattern,
            TextRules {
                matching: TextMatch::Contains,
                ignore_case: true,
            },
        )),
    }
}

fn fold_bytes(text: &str, ignore_case: bool) -> Box<[u8]> {
    if ignore_case {
        text.to_ascii_lowercase().into_bytes().into()
    } else {
        text.as_bytes().into()
    }
}

fn lower_pattern(pattern: &Pattern, rules: TextRules) -> StrCheck {
    if pattern.has_wildcards {
        StrCheck::Glob(Glob::new(&pattern.text, rules.ignore_case))
    } else {
        StrCheck::Plain {
            pattern: if rules.ignore_case {
                pattern.text.to_ascii_lowercase().into()
            } else {
                pattern.text.as_str().into()
            },
            matching: rules.matching,
            ignore_case: rules.ignore_case,
        }
    }
}

/// The table's rules for a text field.
fn rules_for(field: StrField) -> TextRules {
    let kind = match field {
        StrField::Url => FieldKind::Url,
        StrField::Scheme => FieldKind::Scheme,
        StrField::Host => FieldKind::Host,
        StrField::Path => FieldKind::Path,
        StrField::ContentType => FieldKind::ContentType,
    };
    FIELDS
        .iter()
        .find(|f| f.kind == kind)
        .and_then(|f| f.text)
        .unwrap_or(TextRules {
            matching: TextMatch::Whole,
            ignore_case: false,
        })
}

// ---------------------------------------------------------------------------
// Evaluation

fn eval<C: FlowContext + ?Sized>(node: &Node, view: &mut View<'_, C>) -> bool {
    match node {
        Node::And(items) => items.iter().all(|n| eval(n, view)),
        Node::Or(items) => items.iter().any(|n| eval(n, view)),
        Node::Not(inner) => !eval(inner, view),
        Node::Leaf(leaf) => eval_leaf(leaf, view),
    }
}

/// Where the request is going and what it asks for, found once per flow.
#[derive(Debug, Default, Clone, Copy)]
struct Target<'a> {
    scheme: Option<&'a str>,
    host: Option<&'a str>,
    port: Option<u16>,
    path: Option<&'a str>,
    /// The target as sent when it is in absolute form.
    absolute: Option<&'a str>,
}

/// The parts the head terms read ([`HeadLeaf`]), with the target and URL
/// found once. A full match builds it from the flow; a head-only answer
/// ([`Matcher::on_request_head`]) from the request in hand.
struct Head<'a> {
    request: &'a Request,
    response: Option<&'a Response>,
    destination: Option<&'a Destination>,
    scratch: &'a mut Scratch,
    target: Option<Target<'a>>,
    /// True once the URL has been built into `scratch`.
    url_built: bool,
}

struct View<'a, C: ?Sized> {
    flow: &'a Flow,
    ctx: &'a C,
    head: Head<'a>,
}

impl<'a, C: FlowContext + ?Sized> View<'a, C> {
    const fn new(flow: &'a Flow, ctx: &'a C, scratch: &'a mut Scratch) -> Self {
        Self {
            flow,
            ctx,
            head: Head::new(
                &flow.request,
                flow.response.as_ref(),
                flow.destination.as_ref(),
                scratch,
            ),
        }
    }

    fn url(&mut self) -> Option<&str> {
        self.head.url()
    }

    const fn side_messages(&self, side: Side) -> (Option<&'a Request>, Option<&'a Response>) {
        self.head.side_messages(side)
    }

    /// Body text for a side, with the limit applied.
    fn body_text(&self, side: BodySide) -> BodyText<'a> {
        match self.ctx.body_text(self.flow, side, MAX_BODY_TEXT) {
            BodyText::Text(text) => BodyText::Text(cut(text, MAX_BODY_TEXT)),
            other => other,
        }
    }
}

impl<'a> Head<'a> {
    const fn new(
        request: &'a Request,
        response: Option<&'a Response>,
        destination: Option<&'a Destination>,
        scratch: &'a mut Scratch,
    ) -> Self {
        Self {
            request,
            response,
            destination,
            scratch,
            target: None,
            url_built: false,
        }
    }

    fn target(&mut self) -> Target<'a> {
        if let Some(t) = self.target {
            return t;
        }
        let t = find_target(self.request, self.destination);
        self.target = Some(t);
        t
    }

    fn url(&mut self) -> Option<&str> {
        let t = self.target();
        if let Some(abs) = t.absolute {
            return Some(abs);
        }
        let (scheme, host, path_and_query) = (t.scheme?, t.host?, origin_form(self.request)?);
        if !self.url_built {
            let url = &mut self.scratch.url;
            url.clear();
            url.push_str(scheme);
            url.push_str("://");
            if host.contains(':') && !host.starts_with('[') {
                url.push('[');
                url.push_str(host);
                url.push(']');
            } else {
                url.push_str(host);
            }
            if let Some(port) = t.port
                && Some(port) != default_port(scheme)
            {
                url.push(':');
                url.push_str(&port.to_string());
            }
            url.push_str(path_and_query);
            self.url_built = true;
        }
        Some(&self.scratch.url)
    }

    const fn side_messages(&self, side: Side) -> (Option<&'a Request>, Option<&'a Response>) {
        match side {
            Side::Request => (Some(self.request), None),
            Side::Response => (None, self.response),
            Side::Either => (Some(self.request), self.response),
        }
    }
}

fn cut(text: Cow<'_, str>, max: usize) -> Cow<'_, str> {
    if text.len() <= max {
        return text;
    }
    let end = text.floor_char_boundary(max);
    match text {
        Cow::Borrowed(s) => Cow::Borrowed(&s[..end]),
        Cow::Owned(mut s) => {
            s.truncate(end);
            Cow::Owned(s)
        }
    }
}

const fn default_port(scheme: &str) -> Option<u16> {
    match scheme.as_bytes() {
        b"http" => Some(80),
        b"https" => Some(443),
        _ => None,
    }
}

/// The request target as a `str`, if the request has a line and it is UTF-8.
fn target_str(request: &Request) -> Option<&str> {
    let line = request.line.as_ref()?;
    std::str::from_utf8(line.target.as_bytes()).ok()
}

/// The target when it is origin form (`/path?query`, or `*`).
fn origin_form(request: &Request) -> Option<&str> {
    target_str(request).filter(|t| t.starts_with('/') || *t == "*")
}

/// Split `host`, `host:port` and `[v6]:port`.
fn split_host_port(authority: &str) -> (&str, Option<u16>) {
    let authority = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
    if let Some(rest) = authority.strip_prefix('[') {
        return match rest.split_once(']') {
            Some((host, tail)) => (host, tail.strip_prefix(':').and_then(|p| p.parse().ok())),
            None => (authority, None),
        };
    }
    match authority.split_once(':') {
        Some((host, port)) if !port.contains(':') => (host, port.parse().ok()),
        _ => (authority, None),
    }
}

fn find_target<'a>(request: &'a Request, destination: Option<&'a Destination>) -> Target<'a> {
    let target = target_str(request);
    let mut t = Target::default();
    let mut authority = None;
    if let Some((target, line)) = target.zip(request.line.as_ref()) {
        // What the origin is sent, not an empty path (bn-sqkk7).
        t.path = TargetForm::path_and_query(line.method.as_bytes(), target).0;
        if let Some((scheme, rest)) = target.split_once("://")
            && !scheme.is_empty()
            && scheme
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'-' || b == b'.')
        {
            let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
            authority = Some(&rest[..end]);
            t.scheme = Some(scheme);
            t.absolute = Some(target);
        }
    }
    if let Some(authority) = authority {
        let (host, port) = split_host_port(authority);
        t.host = Some(host);
        t.port = port;
    }
    if let Some(dest) = destination {
        t.scheme = Some(dest.scheme.as_str());
        t.host = Some(dest.host.as_str());
        t.port = Some(dest.port);
    } else if t.host.is_none()
        && let Some(host) = request
            .headers
            .get(b"host")
            .and_then(|v| std::str::from_utf8(v).ok())
    {
        let (host, port) = split_host_port(host.trim());
        t.host = Some(host);
        t.port = port;
    }
    if t.port.is_none() {
        t.port = t.scheme.and_then(default_port);
    }
    t
}

fn eval_leaf<C: FlowContext + ?Sized>(leaf: &Leaf, view: &mut View<'_, C>) -> bool {
    let flow = view.flow;
    match leaf {
        Leaf::Text(needle) => eval_text(needle, view),
        Leaf::Head(leaf) => eval_head(leaf, &mut view.head),
        Leaf::Status(test) => flow
            .response
            .as_ref()
            .and_then(Response::status)
            .is_some_and(|code| test.test(code)),
        Leaf::Size(term) => {
            let (req, res) = view.side_messages(term.side);
            let size = |b: &Option<Body>| {
                b.as_ref()
                    .map_or(0, |b| b.observed_len.unwrap_or(b.captured_len))
            };
            req.is_some_and(|r| term.cmp.test(&size(&r.body)))
                || res.is_some_and(|r| term.cmp.test(&size(&r.body)))
        }
        Leaf::Time(cmp) => flow
            .response
            .as_ref()
            .and_then(|r| r.timing.body_done)
            .is_some_and(|end| {
                let micros = (end - flow.request.timing.start).whole_microseconds();
                cmp.test(&u64::try_from(micros.max(0)).unwrap_or(u64::MAX))
            }),
        Leaf::Body { side, test } => {
            let check = |text: BodyText<'_>| match text {
                BodyText::Text(text) => match test {
                    BodyCheck::Contains(needle) => contains_fold(text.as_bytes(), needle),
                    BodyCheck::Regex(re) => re.is_match(&text),
                },
                BodyText::Absent | BodyText::Unavailable | BodyText::Binary => false,
            };
            match side {
                Side::Request => check(view.body_text(BodySide::Request)),
                Side::Response => check(view.body_text(BodySide::Response)),
                Side::Either => {
                    check(view.body_text(BodySide::Request))
                        || check(view.body_text(BodySide::Response))
                }
            }
        }
        Leaf::Is(flag) => eval_is(*flag, view),
        Leaf::Has(flag) => eval_has(*flag, view),
        Leaf::State(state) => view.flow.state == *state,
        Leaf::Proto(protocol) => flow.protocol() == Some(*protocol),
        Leaf::Noise(term) => term.matches(view.ctx.noise(flow)),
        Leaf::Tag(check) => flow
            .annotations
            .tags
            .iter()
            .any(|tag| check_str(check, tag)),
        Leaf::Session(check) => view
            .ctx
            .session(flow)
            .is_some_and(|name| check_str(check, name)),
        Leaf::InScope => view.ctx.in_scope(flow),
        Leaf::Shape(key) => request_shape_key(view).is_some_and(|k| k == **key),
        Leaf::Graphql(check) => request_graphql_label(view).is_some_and(|l| check_str(check, &l)),
    }
}

/// bn-drg4: the GraphQL label of the flow's request body (`mutation Login`),
/// as the flow list shows it. A body that is not text, or not GraphQL, has
/// none.
fn request_graphql_label<C: FlowContext + ?Sized>(view: &View<'_, C>) -> Option<String> {
    let text = view.body_text(BodySide::Request);
    let BodyText::Text(text) = &text else {
        return None;
    };
    // No declared type: the list reads the same, from the bytes alone.
    crate::sniff::sniff(None, text.as_bytes())
        .kind
        .graphql_label()
}

/// bn-ybs6: the shape key of the flow's request, as the site map follower
/// reads it: the destination, the request line and headers, and the decoded
/// request body when it is text. A flow with no destination or request line
/// has none. A body that sniffs as binary, or that cannot be had, is read as
/// no body (the follower reads the bytes), so a flow whose key depends on
/// the names in a binary multipart body can differ from its node's key.
fn request_shape_key<C: FlowContext + ?Sized>(view: &View<'_, C>) -> Option<String> {
    let flow = view.flow;
    let destination = flow.destination.as_ref()?;
    let text = view.body_text(BodySide::Request);
    let body: &[u8] = match &text {
        BodyText::Text(text) => text.as_bytes(),
        BodyText::Absent | BodyText::Unavailable | BodyText::Binary => &[],
    };
    let input = crate::shape::Input::from_request(destination, &flow.request, body)?;
    Some(
        crate::shape::analyze(&input)
            .shape
            .key()
            .as_str()
            .to_owned(),
    )
}

fn eval_text<C: FlowContext + ?Sized>(needle: &[u8], view: &mut View<'_, C>) -> bool {
    let flow = view.flow;
    if view
        .url()
        .is_some_and(|url| contains_fold(url.as_bytes(), needle))
    {
        return true;
    }
    let any_header = |headers: &Headers| {
        headers
            .iter()
            .any(|h| contains_fold(h.name(), needle) || contains_fold(h.value(), needle))
    };
    if any_header(&flow.request.headers)
        || flow
            .response
            .as_ref()
            .is_some_and(|r| any_header(&r.headers))
    {
        return true;
    }
    [BodySide::Request, BodySide::Response]
        .into_iter()
        .any(|side| match view.body_text(side) {
            BodyText::Text(text) => contains_fold(text.as_bytes(), needle),
            BodyText::Absent | BodyText::Unavailable | BodyText::Binary => false,
        })
}

/// A head term (bn-2476): the one evaluation a full match and a head-only
/// answer share.
fn eval_head(leaf: &HeadLeaf, head: &mut Head<'_>) -> bool {
    match leaf {
        HeadLeaf::Str(field, check) => eval_str(*field, check, head),
        HeadLeaf::Method(method) => head.request.method().is_some_and(|m| m == method.as_ref()),
        HeadLeaf::Port(cmp) => head.target().port.is_some_and(|p| cmp.test(&p)),
        HeadLeaf::Header { side, name, value } => {
            let (req, res) = head.side_messages(*side);
            req.is_some_and(|r| header_matches(&r.headers, name, value.as_deref()))
                || res.is_some_and(|r| header_matches(&r.headers, name, value.as_deref()))
        }
    }
}

fn eval_str(field: StrField, check: &StrCheck, head: &mut Head<'_>) -> bool {
    match field {
        StrField::Url => head.url().is_some_and(|v| check_str(check, v)),
        StrField::Scheme => head.target().scheme.is_some_and(|v| check_str(check, v)),
        StrField::Host => head.target().host.is_some_and(|v| check_str(check, v)),
        StrField::Path => head.target().path.is_some_and(|v| check_str(check, v)),
        StrField::ContentType => head
            .response
            .and_then(|r| r.headers.get(b"content-type"))
            .and_then(|v| std::str::from_utf8(v).ok())
            .map(|v| v.split(';').next().unwrap_or("").trim())
            .is_some_and(|v| check_str(check, v)),
    }
}

fn eval_is<C: FlowContext + ?Sized>(flag: IsFlag, view: &View<'_, C>) -> bool {
    let flow = view.flow;
    match flag {
        IsFlag::Intercepted => flow.state == FlowState::Intercepted,
        IsFlag::Replay => matches!(flow.origin, Origin::Replay),
        IsFlag::Websocket => {
            flow.websocket.is_some()
                || flow.response.as_ref().is_some_and(|r| {
                    r.status() == Some(101)
                        && r.headers
                            .get_all(b"upgrade")
                            .any(|v| contains_fold(v, b"websocket"))
                })
        }
        IsFlag::Error => flow.state == FlowState::Error || flow.error.is_some(),
        IsFlag::Refused => flow
            .error
            .as_deref()
            .is_some_and(|e| e.starts_with(REFUSED_PREFIX)),
        IsFlag::Noise => view.ctx.noise(flow).is_noise(),
        IsFlag::Tls => {
            flow.destination
                .as_ref()
                .is_some_and(|d| d.scheme == Scheme::Https)
                || flow.connection.client_tls.is_some()
                || flow.connection.server_tls.is_some()
        }
        IsFlag::Challenge => flow
            .annotations
            .tags
            .iter()
            .any(|t| t == crate::challenge::CHALLENGE_TAG),
    }
}

fn eval_has<C: FlowContext + ?Sized>(flag: HasFlag, view: &View<'_, C>) -> bool {
    let flow = view.flow;
    let non_empty = |b: &Option<Body>| b.as_ref().is_some_and(|b| b.captured_len > 0);
    match flag {
        HasFlag::Finding => view.ctx.has_finding(flow),
        HasFlag::Response => flow.response.is_some(),
        HasFlag::Body => {
            non_empty(&flow.request.body)
                || flow.response.as_ref().is_some_and(|r| non_empty(&r.body))
        }
        HasFlag::Cookie => {
            flow.request.headers.contains(b"cookie")
                || flow
                    .response
                    .as_ref()
                    .is_some_and(|r| r.headers.contains(b"set-cookie"))
        }
    }
}

fn header_matches(headers: &Headers, name: &[u8], value: Option<&[u8]>) -> bool {
    headers.iter().any(|h| {
        h.is(name)
            && value.is_none_or(|needle| {
                if HEADER_VALUE_IGNORE_CASE {
                    contains_fold(h.value(), needle)
                } else {
                    memchr::memmem::find(h.value(), needle).is_some()
                }
            })
    })
}

// ---------------------------------------------------------------------------
// Text comparison

fn check_str(check: &StrCheck, value: &str) -> bool {
    match check {
        StrCheck::Plain {
            pattern,
            matching,
            ignore_case,
        } => plain_matches(*matching, pattern, value, *ignore_case),
        StrCheck::Glob(glob) => glob.matches(value),
        StrCheck::Regex(re) => re.is_match(value),
    }
}

/// [`TextMatch::plain_matches`] without allocating. `pattern` is already
/// lower-cased when `ignore_case` is set. A test holds the two to the same
/// answers.
fn plain_matches(matching: TextMatch, pattern: &str, value: &str, ignore_case: bool) -> bool {
    let (p, v) = (pattern.as_bytes(), value.as_bytes());
    let starts = |v: &[u8], p: &[u8]| {
        v.get(..p.len())
            .is_some_and(|head| eq_fold(head, p, ignore_case))
    };
    match matching {
        TextMatch::Whole => eq_fold(p, v, ignore_case),
        TextMatch::Contains => {
            if ignore_case {
                contains_fold(v, p)
            } else {
                memchr::memmem::find(v, p).is_some()
            }
        }
        TextMatch::Subdomain => {
            let p = p.trim_ascii_end_matches(b'.');
            let v = v.trim_ascii_end_matches(b'.');
            eq_fold(v, p, ignore_case)
                || (!p.is_empty()
                    && v.len() > p.len()
                    && eq_fold(&v[v.len() - p.len()..], p, ignore_case)
                    && v[v.len() - p.len() - 1] == b'.')
        }
        TextMatch::PathPrefix => {
            let p = p.trim_ascii_end_matches(b'/');
            starts(v, p) && (v.len() == p.len() || v[p.len()] == b'/')
        }
    }
}

trait TrimEnd {
    fn trim_ascii_end_matches(&self, byte: u8) -> &[u8];
}

impl TrimEnd for [u8] {
    fn trim_ascii_end_matches(&self, byte: u8) -> &[u8] {
        let mut end = self.len();
        while end > 0 && self[end - 1] == byte {
            end -= 1;
        }
        &self[..end]
    }
}

fn eq_fold(a: &[u8], b: &[u8], ignore_case: bool) -> bool {
    if ignore_case {
        a.eq_ignore_ascii_case(b)
    } else {
        a == b
    }
}

/// True when `hay` has `needle` in it, ASCII letters compared without case.
/// `needle` is already lower-cased.
fn contains_fold(hay: &[u8], needle: &[u8]) -> bool {
    let Some((&first, _)) = needle.split_first() else {
        return true;
    };
    let upper = first.to_ascii_uppercase();
    let mut from = 0;
    while let Some(at) = memchr2(first, upper, &hay[from..]) {
        let start = from + at;
        match hay.get(start..start + needle.len()) {
            Some(window) if window.eq_ignore_ascii_case(needle) => return true,
            Some(_) => from = start + 1,
            None => return false,
        }
    }
    false
}

#[cfg(test)]
mod tests;
