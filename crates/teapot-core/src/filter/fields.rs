//! The field table: names, value kinds, comparisons each field allows.
//!
//! Owner: bn-ely. Read by bn-3nu (evaluation) and bn-55p (SQL columns).
//!
//! [`FIELDS`] is the one list of `field:` names. The parser looks names up in
//! it, the error code suggests the nearest name from it, and the TUI can offer
//! completion from it. [`FieldKind`] says which [`Term`](super::ast::Term)
//! variant a field produces, so a consumer that matches on `Term` and one that
//! walks the table agree.
//!
//! The value parsers at the bottom (status, size, duration) are pure functions
//! so they can be tested on their own.

use crate::flow::{FlowProtocol, FlowState};
use crate::noise::NoiseClass;

use super::ast::{CmpOp, Compare, HasFlag, IsFlag, NoiseTerm, Side, StatusTest};

/// What kind of term a field name produces.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FieldKind {
    /// `url:` (text, [`StrField::Url`](super::ast::StrField::Url)).
    Url,
    /// `scheme:`.
    Scheme,
    /// `host:`.
    Host,
    /// `path:`.
    Path,
    /// `type:`: the response content type.
    ContentType,
    /// `method:`.
    Method,
    /// `port:`.
    Port,
    /// `status:`.
    Status,
    /// `size:`, `req.size:`, `res.size:`.
    Size(Side),
    /// `time:`: the exchange duration.
    Time,
    /// `header:`, `req.header:`, `res.header:`.
    Header(Side),
    /// `body:`, `req.body:`, `res.body:`.
    Body(Side),
    /// `is:`.
    Is,
    /// `has:`.
    Has,
    /// `state:`: the flow's state (`live`, `complete`, ...), not a status.
    State,
    /// `proto:`: HTTP/1, HTTP/2, or a recorded WebSocket upgrade.
    Proto,
    /// `noise:`: the noise class given at capture (`none`, `static`,
    /// `telemetry`, `browser`, `any`).
    Noise,
    /// `tag:`.
    Tag,
    /// `session:`.
    Session,
    /// `in:` (only `in:scope`).
    In,
    /// `shape:` (bn-ybs6): the endpoint shape key of the request.
    Shape,
    /// `graphql:` (bn-drg4): the GraphQL operation of the request body.
    Graphql,
}

/// How a text field compares a pattern with the flow's value.
///
/// A pattern with wildcards (`*`; see
/// [`Pattern::has_wildcards`](super::ast::Pattern::has_wildcards)) is always a
/// glob over the whole value, whatever the variant. The variants say what a
/// pattern with no wildcards means. [`TextMatch::plain_matches`] is that
/// meaning as code, so evaluation and SQL compilation can follow one rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TextMatch {
    /// Plain text equals the whole value (`scheme:https`).
    Whole,
    /// Plain text may appear anywhere in the value (`url:login`).
    Contains,
    /// Plain text equals the host or is a parent domain of it on a label
    /// boundary: `host:example.com` matches `example.com` and
    /// `api.example.com`, not `notexample.com`.
    Subdomain,
    /// Plain text is the path or a prefix of it ending on a segment boundary:
    /// `path:/admin` matches `/admin`, `/admin/` and `/admin/users`, not
    /// `/administrator`.
    PathPrefix,
}

impl TextMatch {
    /// Whether the wildcard-free `pattern` matches `value`. `ignore_case`
    /// compares ASCII letters without case.
    #[must_use]
    pub fn plain_matches(self, pattern: &str, value: &str, ignore_case: bool) -> bool {
        let fold = |s: &str| {
            if ignore_case {
                s.to_ascii_lowercase()
            } else {
                s.to_owned()
            }
        };
        let (p, v) = (fold(pattern), fold(value));
        match self {
            Self::Whole => p == v,
            Self::Contains => v.contains(&p),
            Self::Subdomain => {
                let p = p.trim_end_matches('.');
                let v = v.trim_end_matches('.');
                v == p
                    || v.strip_suffix(p)
                        .is_some_and(|head| !p.is_empty() && head.ends_with('.'))
            }
            Self::PathPrefix => {
                let p = p.trim_end_matches('/');
                v.strip_prefix(p)
                    .is_some_and(|tail| tail.is_empty() || tail.starts_with('/'))
            }
        }
    }
}

/// Matching rules the field table did not carry (added by bn-3nu; bn-55p must
/// follow them too). `tag:` and `session:` are whole-value globs without case.
pub const NAME_RULES: TextRules = TextRules {
    matching: TextMatch::Whole,
    ignore_case: true,
};

/// Plain text in `header:name=text` is a substring of the value, compared
/// without ASCII case.
pub const HEADER_VALUE_IGNORE_CASE: bool = true;

/// Plain text in `body:`, and bare words anywhere, is a substring compared
/// without ASCII case. Regular expressions use their own `i` flag. Neither
/// looks inside a body that sniffs as binary
/// ([`is_binary_body`](super::eval::is_binary_body)).
pub const BODY_IGNORE_CASE: bool = true;

/// Matching rules for a text field. Case rules apply to globs, regular
/// expressions use the `i` flag.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TextRules {
    /// Whole value or any part.
    pub matching: TextMatch,
    /// True when the comparison ignores case.
    pub ignore_case: bool,
}

/// One entry of the field table.
#[derive(Debug, Clone, Copy)]
pub struct FieldInfo {
    /// The name as written in a filter, lower-case.
    pub name: &'static str,
    /// Which term it produces.
    pub kind: FieldKind,
    /// One line for help and completion.
    pub summary: &'static str,
    /// A value form for help and completion (`>=400`).
    pub example: &'static str,
    /// True when the value may start with `>`, `>=`, `<`, `<=` or `=`.
    pub comparisons: bool,
    /// True when `field~/re/` is allowed.
    pub regex: bool,
    /// For text fields, how globs are matched; `None` for the others.
    pub text: Option<TextRules>,
}

const fn rules(matching: TextMatch, ignore_case: bool) -> Option<TextRules> {
    Some(TextRules {
        matching,
        ignore_case,
    })
}

const fn whole(ignore_case: bool) -> Option<TextRules> {
    rules(TextMatch::Whole, ignore_case)
}

const fn contains(ignore_case: bool) -> Option<TextRules> {
    Some(TextRules {
        matching: TextMatch::Contains,
        ignore_case,
    })
}

const fn field(
    name: &'static str,
    kind: FieldKind,
    summary: &'static str,
    example: &'static str,
) -> FieldInfo {
    FieldInfo {
        name,
        kind,
        summary,
        example,
        comparisons: false,
        regex: false,
        text: None,
    }
}

const fn text_field(
    name: &'static str,
    kind: FieldKind,
    summary: &'static str,
    example: &'static str,
    text: Option<TextRules>,
) -> FieldInfo {
    FieldInfo {
        regex: true,
        text,
        ..field(name, kind, summary, example)
    }
}

const fn numeric(
    name: &'static str,
    kind: FieldKind,
    summary: &'static str,
    example: &'static str,
) -> FieldInfo {
    FieldInfo {
        comparisons: true,
        ..field(name, kind, summary, example)
    }
}

const fn body(name: &'static str, side: Side, summary: &'static str) -> FieldInfo {
    FieldInfo {
        regex: true,
        ..field(name, FieldKind::Body(side), summary, "\"stack trace\"")
    }
}

/// Every field, in the order help and completion list them.
pub static FIELDS: &[FieldInfo] = &[
    text_field(
        "host",
        FieldKind::Host,
        "host name or address; example.com includes its subdomains, globs match the whole host",
        "example.com",
        rules(TextMatch::Subdomain, true),
    ),
    numeric(
        "status",
        FieldKind::Status,
        "response status: code, class or comparison",
        "5xx",
    ),
    field("method", FieldKind::Method, "request method", "post"),
    text_field(
        "path",
        FieldKind::Path,
        "request path without the query; /admin includes /admin/..., globs match the whole path",
        "/admin",
        rules(TextMatch::PathPrefix, false),
    ),
    text_field(
        "url",
        FieldKind::Url,
        "full URL contains text, or matches a glob",
        "login",
        contains(false),
    ),
    text_field(
        "scheme",
        FieldKind::Scheme,
        "http or https",
        "https",
        whole(true),
    ),
    numeric("port", FieldKind::Port, "server port", ">1024"),
    text_field(
        "type",
        FieldKind::ContentType,
        "response content type contains text",
        "json",
        contains(true),
    ),
    numeric(
        "size",
        FieldKind::Size(Side::Response),
        "response body size",
        ">1mb",
    ),
    numeric(
        "req.size",
        FieldKind::Size(Side::Request),
        "request body size",
        ">10kb",
    ),
    numeric(
        "res.size",
        FieldKind::Size(Side::Response),
        "response body size",
        ">1mb",
    ),
    numeric(
        "time",
        FieldKind::Time,
        "time from request to end of response",
        ">2s",
    ),
    field(
        "header",
        FieldKind::Header(Side::Either),
        "a request or response header is present (name) or contains text (name=text)",
        "content-type=json",
    ),
    field(
        "req.header",
        FieldKind::Header(Side::Request),
        "a request header is present (name) or contains text (name=text)",
        "authorization",
    ),
    field(
        "res.header",
        FieldKind::Header(Side::Response),
        "a response header is present (name) or contains text (name=text)",
        "set-cookie",
    ),
    body(
        "body",
        Side::Either,
        "request or response body contains text (bodies that sniff as binary are not searched)",
    ),
    body(
        "req.body",
        Side::Request,
        "request body contains text (not searched when it sniffs as binary)",
    ),
    body(
        "res.body",
        Side::Response,
        "response body contains text (not searched when it sniffs as binary)",
    ),
    field(
        "is",
        FieldKind::Is,
        "how the flow came to be",
        "intercepted",
    ),
    field(
        "has",
        FieldKind::Has,
        "something the flow carries",
        "finding",
    ),
    field(
        "state",
        FieldKind::State,
        "the flow's own state (live, intercepted, complete, error, passthrough, malformed, interrupted); not the HTTP status",
        "live",
    ),
    field(
        "proto",
        FieldKind::Proto,
        "recorded flow protocol (h1, h2, ws)",
        "h2",
    ),
    field(
        "noise",
        FieldKind::Noise,
        "the noise class given at capture: none, static, telemetry, browser, or any (every class but none; same as is:noise)",
        "telemetry",
    ),
    field("tag", FieldKind::Tag, "the flow has a tag, glob", "todo"),
    field(
        "session",
        FieldKind::Session,
        "the flow was sent as a session, glob",
        "admin",
    ),
    field("in", FieldKind::In, "membership; only in:scope", "scope"),
    // bn-drg4: the GraphQL operation, as the flow list shows it.
    field(
        "graphql",
        FieldKind::Graphql,
        "the request is GraphQL and its operation (`mutation Login`, `query`) contains text or matches a glob; graphql:* is any GraphQL request",
        "Login",
    ),
    // bn-ybs6: the shape key of `sitemap show`.
    field(
        "shape",
        FieldKind::Shape,
        "the request has this endpoint shape key (the `shape_key` of `sitemap show`)",
        "s1-0123456789abcdef0123456789abcdef",
    ),
];

/// Whether `text` is spelled like a shape key of this build's key version:
/// `s<version>-` and 32 lower-case hex digits (`crate::shape::ShapeKey`).
#[must_use]
pub fn is_shape_key(text: &str) -> bool {
    text.strip_prefix('s')
        .and_then(|rest| rest.split_once('-'))
        .is_some_and(|(version, hex)| {
            !version.is_empty()
                && version.bytes().all(|b| b.is_ascii_digit())
                && hex.len() == 32
                && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        })
}

/// Look a field up by name, ignoring case.
#[must_use]
pub fn lookup(name: &str) -> Option<&'static FieldInfo> {
    FIELDS.iter().find(|f| f.name.eq_ignore_ascii_case(name))
}

/// Every field name, in table order.
pub fn field_names() -> impl Iterator<Item = &'static str> {
    FIELDS.iter().map(|f| f.name)
}

/// The `is:` values.
pub static IS_FLAGS: &[(&str, IsFlag)] = &[
    ("intercepted", IsFlag::Intercepted),
    ("replay", IsFlag::Replay),
    ("websocket", IsFlag::Websocket),
    ("error", IsFlag::Error),
    ("refused", IsFlag::Refused),
    ("noise", IsFlag::Noise),
    ("tls", IsFlag::Tls),
    ("challenge", IsFlag::Challenge),
];

/// How the error text of a refused flow starts: `refused (<code>): <message>`.
pub const REFUSED_PREFIX: &str = "refused (";

/// The `state:` values: every flow state.
pub static STATE_VALUES: &[(&str, FlowState)] = &[
    ("live", FlowState::Live),
    ("intercepted", FlowState::Intercepted),
    ("complete", FlowState::Complete),
    ("error", FlowState::Error),
    ("passthrough", FlowState::Passthrough),
    ("malformed", FlowState::Malformed),
    ("interrupted", FlowState::Interrupted),
];

/// The `proto:` values.
pub static PROTO_VALUES: &[(&str, FlowProtocol)] = &[
    (FlowProtocol::Http1.as_str(), FlowProtocol::Http1),
    (FlowProtocol::Http2.as_str(), FlowProtocol::Http2),
    (FlowProtocol::WebSocket.as_str(), FlowProtocol::WebSocket),
];

/// The `noise:` values: every class, and `any`.
pub static NOISE_VALUES: &[(&str, NoiseTerm)] = &[
    ("any", NoiseTerm::Any),
    ("none", NoiseTerm::Class(NoiseClass::None)),
    ("static", NoiseTerm::Class(NoiseClass::Static)),
    ("telemetry", NoiseTerm::Class(NoiseClass::Telemetry)),
    ("browser", NoiseTerm::Class(NoiseClass::Browser)),
];

/// The `has:` values.
pub static HAS_FLAGS: &[(&str, HasFlag)] = &[
    ("finding", HasFlag::Finding),
    ("response", HasFlag::Response),
    ("body", HasFlag::Body),
    ("cookie", HasFlag::Cookie),
];

/// The only value `in:` takes.
pub const IN_SCOPE: &str = "scope";

/// Why a value was rejected.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValueError {
    /// What a valid value looks like, for the error message.
    pub expected: String,
}

impl ValueError {
    fn new(expected: impl Into<String>) -> Self {
        Self {
            expected: expected.into(),
        }
    }
}

/// Split a leading comparison operator off `s`.
#[must_use]
pub fn split_op(s: &str) -> (CmpOp, &str) {
    for (prefix, op) in [
        (">=", CmpOp::Ge),
        ("<=", CmpOp::Le),
        (">", CmpOp::Gt),
        ("<", CmpOp::Lt),
        ("=", CmpOp::Eq),
    ] {
        if let Some(rest) = s.strip_prefix(prefix) {
            return (op, rest);
        }
    }
    (CmpOp::Eq, s)
}

/// Parse a status value: `404`, `5xx`, `>=400`.
///
/// # Errors
///
/// [`ValueError`] when the text is none of those, or the number is out of
/// range (codes are 100 to 599).
pub fn parse_status(s: &str) -> Result<StatusTest, ValueError> {
    const EXPECTED: &str = "a status code (404), a class (5xx) or a comparison (>=400)";
    let (op, rest) = split_op(s);
    let has_op = !s.starts_with(|c: char| c.is_ascii_digit());
    if rest.len() == 3 && rest.as_bytes()[1..].eq_ignore_ascii_case(b"xx") && !has_op {
        return match rest.as_bytes().first() {
            Some(d @ b'1'..=b'5') => Ok(StatusTest::Class(d - b'0')),
            _ => Err(ValueError::new("a class from 1xx to 5xx")),
        };
    }
    let n = parse_uint(rest, 999).ok_or_else(|| ValueError::new(EXPECTED))?;
    let n = u16::try_from(n).map_err(|_| ValueError::new(EXPECTED))?;
    if op == CmpOp::Eq {
        if (100..=599).contains(&n) {
            Ok(StatusTest::Exact(n))
        } else {
            Err(ValueError::new("a status code from 100 to 599"))
        }
    } else {
        Ok(StatusTest::Cmp(Compare { op, value: n }))
    }
}

/// Parse a port value: `8443`, `>1024`.
///
/// # Errors
///
/// [`ValueError`] when the text is not a number from 0 to 65535 after an
/// optional operator.
pub fn parse_port(s: &str) -> Result<Compare<u16>, ValueError> {
    let (op, rest) = split_op(s);
    parse_uint(rest, u64::from(u16::MAX))
        .and_then(|n| u16::try_from(n).ok())
        .map(|value| Compare { op, value })
        .ok_or_else(|| {
            ValueError::new("a port number (0 to 65535), optionally after >, >=, < or <=")
        })
}

/// Parse a size value in bytes: `1024`, `>1mb`, `<=10k`. Units are `b`, `k`,
/// `kb`, `m`, `mb`, `g`, `gb` (powers of 1024), with or without a fraction
/// (`1.5mb`). A bare number is bytes.
///
/// # Errors
///
/// [`ValueError`] when the text is not a number with an optional unit, or the
/// result does not fit in 64 bits.
pub fn parse_size(s: &str) -> Result<Compare<u64>, ValueError> {
    const UNITS: &[(&str, u64)] = &[
        ("", 1),
        ("b", 1),
        ("k", 1 << 10),
        ("kb", 1 << 10),
        ("m", 1 << 20),
        ("mb", 1 << 20),
        ("g", 1 << 30),
        ("gb", 1 << 30),
    ];
    let (op, rest) = split_op(s);
    scaled(rest, UNITS)
        .map(|value| Compare { op, value })
        .ok_or_else(|| {
            ValueError::new("a size such as 512, 10kb or 1.5mb, optionally after >, >=, < or <=")
        })
}

/// Parse a duration into microseconds: `500ms`, `>2s`, `1.5m`. Units are `us`,
/// `ms`, `s`, `m`, `h`. A unit is required, because a bare `2` could mean
/// seconds or milliseconds.
///
/// # Errors
///
/// [`ValueError`] when the text is not a number followed by a unit, or the
/// result does not fit in 64 bits.
pub fn parse_duration(s: &str) -> Result<Compare<u64>, ValueError> {
    const UNITS: &[(&str, u64)] = &[
        ("us", 1),
        ("ms", 1_000),
        ("s", 1_000_000),
        ("m", 60_000_000),
        ("h", 3_600_000_000),
    ];
    let (op, rest) = split_op(s);
    let has_unit = rest.ends_with(|c: char| c.is_ascii_alphabetic());
    if !has_unit {
        return Err(ValueError::new(
            "a duration with a unit (us, ms, s, m, h), such as 500ms or 2s",
        ));
    }
    scaled(rest, UNITS)
        .map(|value| Compare { op, value })
        .ok_or_else(|| ValueError::new("a duration such as 500ms or 1.5s (units: us, ms, s, m, h)"))
}

/// Digits only, at most `max`. No sign, no empty string.
fn parse_uint(s: &str, max: u64) -> Option<u64> {
    if s.is_empty() || s.len() > 20 || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse::<u64>().ok().filter(|n| *n <= max)
}

/// `digits[.digits][unit]` times the unit's factor, in exact integer math.
/// The fraction is truncated, never rounded.
fn scaled(s: &str, units: &[(&str, u64)]) -> Option<u64> {
    let split = s
        .find(|c: char| !(c.is_ascii_digit() || c == '.'))
        .unwrap_or(s.len());
    let (number, unit) = s.split_at(split);
    let factor = units
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case(unit))?
        .1;
    let (int, frac) = number.split_once('.').unwrap_or((number, ""));
    if int.is_empty() || int.len() > 20 || frac.len() > 12 || frac.contains('.') {
        return None;
    }
    if !int.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let int_value: u128 = int.parse().ok()?;
    let mut total = int_value.checked_mul(u128::from(factor))?;
    if !frac.is_empty() {
        let frac_value: u128 = frac.parse().ok()?;
        let scale = 10_u128.pow(u32::try_from(frac.len()).ok()?);
        total = total.checked_add(frac_value * u128::from(factor) / scale)?;
    }
    u64::try_from(total).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_forms() {
        assert_eq!(parse_status("404"), Ok(StatusTest::Exact(404)));
        assert_eq!(parse_status("5xx"), Ok(StatusTest::Class(5)));
        assert_eq!(parse_status("2XX"), Ok(StatusTest::Class(2)));
        assert_eq!(
            parse_status(">=400"),
            Ok(StatusTest::Cmp(Compare {
                op: CmpOp::Ge,
                value: 400
            }))
        );
        assert!(parse_status("6xx").is_err());
        assert!(parse_status("99").is_err());
        assert!(parse_status("abc").is_err());
        assert!(parse_status(">xx").is_err());
        assert!(parse_status("").is_err());
    }

    #[test]
    fn host_matches_itself_and_subdomains() {
        let m = |p, v| TextMatch::Subdomain.plain_matches(p, v, true);
        assert!(m("example.com", "example.com"));
        assert!(m("example.com", "api.example.com"));
        assert!(m("Example.com", "API.example.com."));
        assert!(!m("example.com", "notexample.com"));
        assert!(!m("example.com", "example.com.evil.io"));
        assert!(!m("", "example.com"));
        assert_eq!(
            lookup("host").and_then(|f| f.text).map(|t| t.matching),
            Some(TextMatch::Subdomain)
        );
    }

    #[test]
    fn path_matches_on_segment_boundaries() {
        let m = |p, v| TextMatch::PathPrefix.plain_matches(p, v, false);
        assert!(m("/admin", "/admin"));
        assert!(m("/admin", "/admin/"));
        assert!(m("/admin", "/admin/users"));
        assert!(m("/admin/", "/admin/users"));
        assert!(!m("/admin", "/administrator"));
        assert!(!m("/admin", "/Admin"));
        assert_eq!(
            lookup("path").and_then(|f| f.text).map(|t| t.matching),
            Some(TextMatch::PathPrefix)
        );
    }

    #[test]
    fn sizes() {
        assert_eq!(parse_size(">1mb").map(|c| c.value), Ok(1 << 20));
        assert_eq!(parse_size("1.5k").map(|c| c.value), Ok(1536));
        assert_eq!(parse_size("0").map(|c| c.value), Ok(0));
        assert!(parse_size("1xb").is_err());
        assert!(parse_size("99999999999999999999g").is_err());
        assert!(parse_size(".5k").is_err());
        assert!(parse_size("1..5k").is_err());
    }

    #[test]
    fn durations() {
        assert_eq!(parse_duration(">2s").map(|c| c.value), Ok(2_000_000));
        assert_eq!(parse_duration("1.5s").map(|c| c.value), Ok(1_500_000));
        assert_eq!(parse_duration("250ms").map(|c| c.value), Ok(250_000));
        assert!(parse_duration("2").is_err());
        assert!(parse_duration("2parsecs").is_err());
    }

    #[test]
    fn table_names_are_unique_and_lower_case() {
        let mut seen = std::collections::HashSet::new();
        for f in FIELDS {
            assert!(seen.insert(f.name), "duplicate {}", f.name);
            assert_eq!(f.name, f.name.to_ascii_lowercase());
            assert!(lookup(f.name).is_some());
        }
    }
}
