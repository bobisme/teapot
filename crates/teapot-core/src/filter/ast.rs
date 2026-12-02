//! The parsed filter tree.
//!
//! Owner: bn-ely. Read by bn-3nu (the in-memory predicate) and bn-55p (the SQL
//! compiler in the store).
//!
//! The tree is built so both consumers can `match` exhaustively with no
//! catch-all arm: every plan 6.4 term is its own [`Term`] variant with typed
//! operators and values, so adding a field later is a compile error in each
//! consumer until it decides what to do. Every [`Expr`] keeps the byte
//! [`Span`] of its source text.
//!
//! Which flow attribute each term reads, and the matching rules for it, are in
//! [`super::fields`].

use regex::Regex;

/// A half-open byte range `start..end` into the filter source text.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Span {
    /// First byte of the range.
    pub start: usize,
    /// One past the last byte of the range.
    pub end: usize,
}

impl Span {
    /// A span covering `start..end`.
    #[must_use]
    pub const fn new(start: usize, end: usize) -> Self {
        Self { start, end }
    }

    /// The smallest span that covers both `self` and `other`.
    #[must_use]
    pub fn to(self, other: Self) -> Self {
        Self {
            start: self.start.min(other.start),
            end: self.end.max(other.end),
        }
    }

    /// The source text this span covers, or `""` when the span is out of
    /// range or not on character boundaries.
    #[must_use]
    pub fn slice(self, source: &str) -> &str {
        source.get(self.start..self.end).unwrap_or("")
    }
}

/// A parsed filter: the source text and the expression, if there is one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Filter {
    /// The text that was parsed. All spans index into it.
    pub source: String,
    /// The expression. `None` for an empty or all-blank filter, which
    /// matches every flow.
    pub root: Option<Expr>,
}

/// A node of the expression tree with the source range it came from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Expr {
    /// Where this expression is in the source.
    pub span: Span,
    /// What it is.
    pub kind: ExprKind,
}

/// The boolean structure of a filter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExprKind {
    /// Every operand matches (`a b`, `a and b`). Two or more operands.
    And(Vec<Expr>),
    /// Any operand matches (`a or b`). Two or more operands.
    Or(Vec<Expr>),
    /// The operand does not match (`not a`, `-a`).
    Not(Box<Expr>),
    /// One condition on a flow.
    Term(Term),
}

/// A single condition on a flow. One variant per plan 6.4 term.
///
/// Whether a text comparison ignores case, matches the whole value or any part
/// of it, is in the field table ([`super::fields::FieldInfo`]), not here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Term {
    /// A bare word or quoted phrase: search the URL, headers and bodies.
    Text(TextTerm),
    /// `url:`, `scheme:`, `host:`, `path:`, `type:` with a glob or `~/re/`.
    Str(StrTerm),
    /// `method:post`. Stored upper-case.
    Method(String),
    /// `port:8443`, `port:>1024`.
    Port(Compare<u16>),
    /// `status:404`, `status:5xx`, `status:>=400`.
    Status(StatusTest),
    /// `size:>1mb`, `req.size:0`. The value is in bytes.
    Size(SizeTerm),
    /// `time:>2s`. The value is in microseconds.
    Time(Compare<u64>),
    /// `req.header:authorization`, `header:content-type=json`.
    Header(HeaderTerm),
    /// `body:"stack trace"`, `res.body~/user_id=\d+/`.
    Body(BodyTerm),
    /// `is:intercepted`.
    Is(IsFlag),
    /// `has:finding`.
    Has(HasFlag),
    /// `state:live`, `state:complete`: the flow's state, not an HTTP status.
    State(crate::flow::FlowState),
    /// `proto:h1`, `proto:h2`, `proto:ws`: the flow's protocol label.
    Proto(crate::flow::FlowProtocol),
    /// `noise:static`, `noise:any`: the noise class given at capture.
    Noise(NoiseTerm),
    /// `tag:todo`. Tags arrive in a later milestone; the node is final.
    Tag(Pattern),
    /// `session:admin`. Sessions arrive in a later milestone; the node is final.
    Session(Pattern),
    /// `in:scope`. Scope arrives in a later milestone; the node is final.
    InScope,
    /// `shape:s1-<32 hex>` (bn-ybs6): the flow's request has this endpoint
    /// shape key (`crate::shape`). The key is stored as written (lower case).
    Shape(String),
    /// `graphql:Login` (bn-drg4): the request body is GraphQL and its
    /// operation label (`mutation Login`) contains the text or matches the
    /// glob, without case.
    Graphql(Pattern),
}

/// Which side of an exchange a term looks at.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Side {
    /// The request only.
    Request,
    /// The response only.
    Response,
    /// Either the request or the response.
    Either,
}

/// A bare word (`login`) or a quoted phrase (`"stack trace"`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TextTerm {
    /// The text to find, with quotes and escapes removed. Matched as plain
    /// text: `*` is not a wildcard here.
    pub text: String,
    /// True when the text was quoted.
    pub phrase: bool,
}

/// A text attribute of a flow that takes a glob or a regular expression.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum StrField {
    /// The full URL.
    Url,
    /// `http` or `https`.
    Scheme,
    /// The host name or address, without the port.
    Host,
    /// The path, without the query string.
    Path,
    /// The response content type (`Content-Type` without parameters).
    ContentType,
}

/// A text-attribute condition.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StrTerm {
    /// The attribute tested.
    pub field: StrField,
    /// How it is tested.
    pub test: StrTest,
}

/// How a text attribute is tested.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StrTest {
    /// A glob (`*`) or plain text.
    Glob(Pattern),
    /// A regular expression (`host~/^api\./`).
    Regex(RegexTest),
}

/// Glob text as the user wrote it: `*` matches any run of characters. `?` is
/// an ordinary character, so a URL with a query string can be typed as is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pattern {
    /// The pattern text, with quotes and escapes removed.
    pub text: String,
    /// True when `text` has a `*`. When false it is plain text and a
    /// consumer can skip the glob matcher.
    pub has_wildcards: bool,
}

impl Pattern {
    /// Build a pattern, noting whether it has wildcards.
    #[must_use]
    pub fn new(text: String) -> Self {
        let has_wildcards = text.contains('*');
        Self {
            text,
            has_wildcards,
        }
    }
}

/// A comparison operator on a number.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CmpOp {
    /// Equal (no operator written, or `=`).
    Eq,
    /// `<`
    Lt,
    /// `<=`
    Le,
    /// `>`
    Gt,
    /// `>=`
    Ge,
}

impl CmpOp {
    /// Apply the operator: `lhs op rhs`.
    #[must_use]
    pub fn test<T: PartialOrd>(self, lhs: &T, rhs: &T) -> bool {
        match self {
            Self::Eq => lhs == rhs,
            Self::Lt => lhs < rhs,
            Self::Le => lhs <= rhs,
            Self::Gt => lhs > rhs,
            Self::Ge => lhs >= rhs,
        }
    }

    /// The operator as written in a filter (`""` for [`CmpOp::Eq`]) .
    #[must_use]
    pub const fn symbol(self) -> &'static str {
        match self {
            Self::Eq => "",
            Self::Lt => "<",
            Self::Le => "<=",
            Self::Gt => ">",
            Self::Ge => ">=",
        }
    }
}

/// An operator and the number it compares against.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Compare<T> {
    /// The operator.
    pub op: CmpOp,
    /// The right-hand side.
    pub value: T,
}

impl<T: PartialOrd> Compare<T> {
    /// True when `actual op value` holds.
    #[must_use]
    pub fn test(&self, actual: &T) -> bool {
        self.op.test(actual, &self.value)
    }
}

/// A condition on the response status code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StatusTest {
    /// `status:404`.
    Exact(u16),
    /// `status:5xx`. The leading digit, 1 to 5.
    Class(u8),
    /// `status:>=400`.
    Cmp(Compare<u16>),
}

impl StatusTest {
    /// True when `code` satisfies the test.
    #[must_use]
    pub fn test(&self, code: u16) -> bool {
        match self {
            Self::Exact(n) => code == *n,
            Self::Class(c) => code / 100 == u16::from(*c),
            Self::Cmp(cmp) => cmp.test(&code),
        }
    }
}

/// A body size condition.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SizeTerm {
    /// The request body, the response body (`size:` alone).
    pub side: Side,
    /// The comparison, in bytes.
    pub cmp: Compare<u64>,
}

/// A header condition: the header is present, or its value contains text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeaderTerm {
    /// The side whose headers are searched.
    pub side: Side,
    /// The header name, lower-cased. Header names are matched without case.
    pub name: String,
    /// When present, the header must have a value that contains this text.
    pub value: Option<String>,
}

/// A body condition.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BodyTerm {
    /// The side whose body is searched.
    pub side: Side,
    /// How it is searched.
    pub test: BodyTest,
}

/// How a body is searched.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BodyTest {
    /// The body contains this text.
    Contains(String),
    /// The body matches this regular expression.
    Regex(RegexTest),
}

/// A regular expression that was compiled, with its size limits, when the
/// filter was parsed. A consumer matches with [`RegexTest::regex`]; a consumer
/// that cannot (SQL) reads `source`.
#[derive(Debug, Clone)]
pub struct RegexTest {
    /// The pattern between the slashes.
    pub source: String,
    /// True for `/re/i`.
    pub case_insensitive: bool,
    /// The compiled expression. Already includes the `i` flag.
    pub regex: Regex,
}

impl PartialEq for RegexTest {
    fn eq(&self, other: &Self) -> bool {
        self.source == other.source && self.case_insensitive == other.case_insensitive
    }
}

impl Eq for RegexTest {}

/// The value of a `noise:` term (bn-272e).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NoiseTerm {
    /// `noise:any`: every class but `none` (what `is:noise` means).
    Any,
    /// `noise:none`, `noise:static`, `noise:telemetry`, `noise:browser`.
    Class(crate::noise::NoiseClass),
}

impl NoiseTerm {
    /// True when a flow of class `class` matches.
    #[must_use]
    pub const fn matches(self, class: crate::noise::NoiseClass) -> bool {
        match self {
            Self::Any => class.is_noise(),
            Self::Class(want) => want as u8 == class as u8,
        }
    }
}

/// `is:` flags: facts about how a flow came to be.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IsFlag {
    /// The flow was paused by an intercept rule.
    Intercepted,
    /// The flow was sent by replay (origin `replay`), not seen from a client.
    Replay,
    /// The flow is a WebSocket upgrade.
    Websocket,
    /// The flow ended in an error.
    Error,
    /// The gate or the browser guard refused to send it (its error text
    /// starts `refused (`). Every refused flow is also `is:error`.
    Refused,
    /// The flow was hidden as noise.
    Noise,
    /// The flow used TLS.
    Tls,
    /// The response was classed as a bot-protection challenge: the flow
    /// carries the tag `challenge` (bn-175c, plan 9.4).
    Challenge,
}

/// `has:` flags: things a flow carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HasFlag {
    /// At least one finding is attached.
    Finding,
    /// A response was received.
    Response,
    /// The request or response has a non-empty body.
    Body,
    /// The request or response sets or sends a cookie.
    Cookie,
}
