//! bn-1yqm: redirect fields (`next=`, `returnTo`) left out of a captured
//! login, and the checks that prove no copy of a value left out survives in
//! a kept step.
//!
//! A redirect value may be a bearer capability (`/redeem/abc123x`, a reset
//! or invite link), so it must not be stored in the macro or replayed. The
//! rules, each fail closed:
//!
//! - Scope ([`REDIRECT_FIELDS`]): a field of one of these names, every name
//!   judged by the one normaliser [`judge_name`], is removed from the request-target query and from an
//!   `application/x-www-form-urlencoded` body ([`without_redirects`]),
//!   before correlation or anything else reads the flow. One in a JSON body
//!   (any key at any depth, after JSON unescaping) or in a multipart body is
//!   never cut: the capture is refused.
//! - Exact values ([`value_problem`]): a removed value must be the exact
//!   percent-decoding of its raw bytes, valid UTF-8, final (no `%XX` or `+`
//!   left to decode) and either empty, `/`, or 4 bytes or more.
//! - Proof of absence: every removed value of 4 bytes or more joins the
//!   capture's secrecy set, which the macro leak check reads
//!   (`Capture::leaks`, `teapot_store::macros::literal_holds`); a kept JSON
//!   body is also read string by string through JSON's escapes
//!   ([`json_holds`]); and a macro text still percent-encoded past the
//!   rounds the check reads refuses ([`Prepared`]).
//! - Limits: a step whose parameter analysis a limit cut, a multipart body
//!   whose parts teapot cannot delimit for certain ([`multipart_problem`]),
//!   a JSON body it cannot walk whole ([`json_problem`]), a body sent with
//!   two `Content-Type` headers, or a body sent content-encoded that teapot
//!   did not decode, refuses the capture when the step is kept.
//!
//! Errors and notes name the field, never the value.

use std::collections::{BTreeSet, HashSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use teapot_core::session::Secret;
use teapot_core::shape::{self, Input, Location, Param, Part};
use teapot_core::sniff;
use teapot_store::macros::{MIN_SECRET_LEN, decoded_forms};

use super::Loaded;

/// The redirect field names, compared ignoring ASCII case (owner decision
/// 2026-12-04, bn-1yqm). Each is a common framework's name for where to go
/// after a login:
///
/// - `next`: Django, Flask-Login;
/// - `return`, `return_to`, `returnTo`: Rails apps (`return_to`), Auth0 and
///   Express (`returnTo`), plain PHP apps (`return`);
/// - `returnUrl`, `return_url`: `ASP.NET` (`ReturnUrl`) and its imitations;
/// - `redirect`, `redirect_to`: plain PHP apps, `WordPress`'s `wp-login.php`.
///
/// Not in the list, so judged as any other value: `redirect_uri` and
/// `redirect_url` (OAuth and `OpenID` Connect callbacks), `state` and
/// `RelayState` (opaque, may be secrets).
pub const REDIRECT_FIELDS: [&str; 8] = [
    "next",
    "return",
    "return_to",
    "returnTo",
    "returnUrl",
    "return_url",
    "redirect",
    "redirect_to",
];

/// How [`judge_name`] reads a field name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Name {
    /// Not a redirect field.
    Other,
    /// The [`REDIRECT_FIELDS`] entry it is.
    Redirect(&'static str),
    /// Still percent-encoded after [`NAME_ROUNDS`] rounds: it cannot be
    /// judged, so the capture is refused.
    Encoded,
    /// Holds a control byte (0x00 to 0x1F, or 0x7F) or is not UTF-8, as
    /// sent or after a round of decoding (review th-2qegkn): a reader that
    /// stops at a NUL, or drops what it cannot decode, may read a redirect
    /// field in it, so the capture is refused.
    Control,
}

/// Most rounds of percent-decoding [`judge_name`] applies (the macro check
/// reads as many, `teapot_store::macros::decoded_forms`).
pub const NAME_ROUNDS: usize = 3;

/// The one name normaliser (reviews th-2kegf3, th-ab9o7x): every place a
/// field name is judged calls it on the name's raw bytes.
///
/// `raw` is percent-decoded, `+` as a space, until it no longer changes (at
/// most [`NAME_ROUNDS`] rounds; [`Name::Encoded`] past them); then ASCII
/// whitespace is trimmed from both ends, it is lower-cased, `.` and space
/// become `_`, and it is compared with [`REDIRECT_FIELDS`] twice: cut at its
/// first `[` (`next[]`, `return_to[x]`), and with every `[` as `_` (PHP
/// reads `redirect[to` as `redirect_to`). A name that matches either way is
/// a redirect field.
///
/// A name that holds a control byte (0x00 to 0x1F or 0x7F: `next%00x`,
/// `next%2500x`, a tab, DEL) or is not UTF-8, as sent or after any round,
/// is [`Name::Control`] (review th-2qegkn): a C-string reader cuts it at
/// the NUL.
pub fn judge_name(raw: &[u8]) -> Name {
    let unreadable =
        |n: &[u8]| std::str::from_utf8(n).is_err() || n.iter().any(|&b| b < 0x20 || b == 0x7F);
    if unreadable(raw) {
        return Name::Control;
    }
    let mut now = raw.to_vec();
    let mut rounds = 0;
    loop {
        let next = teapot_core::redact::percent_decode(&now, true);
        if unreadable(&next) {
            return Name::Control;
        }
        if next == now {
            break;
        }
        if rounds == NAME_ROUNDS {
            return Name::Encoded;
        }
        rounds += 1;
        now = next;
    }
    let mapped: Vec<u8> = now
        .trim_ascii()
        .iter()
        .map(|b| match b.to_ascii_lowercase() {
            b'.' | b' ' => b'_',
            other => other,
        })
        .collect();
    let cut = mapped.split(|&b| b == b'[').next().unwrap_or_default();
    let bracket: Vec<u8> = mapped
        .iter()
        .map(|&b| if b == b'[' { b'_' } else { b })
        .collect();
    REDIRECT_FIELDS
        .iter()
        .find(|f| {
            let f = f.as_bytes();
            cut.eq_ignore_ascii_case(f) || bracket.eq_ignore_ascii_case(f)
        })
        .map_or(Name::Other, |f| Name::Redirect(f))
}

/// One `&`-separated pair of a query or urlencoded body, as raw bytes.
struct RawPair<'a> {
    /// The name (before the first `=`).
    name: &'a [u8],
    /// Where its value starts and ends in the text.
    value_start: usize,
}

/// The `&`-separated pairs of `text`, empty ones skipped, as the parser
/// splits them (`teapot_core::shape`), but read whole: no name is capped.
/// Streamed, one pair at a time (review th-jfo93b): nothing is collected.
fn raw_pairs(text: &[u8]) -> impl Iterator<Item = RawPair<'_>> {
    let mut start = 0;
    text.split(|&b| b == b'&').filter_map(move |pair| {
        count_pairs(1);
        let at = start;
        start += pair.len() + 1;
        if pair.is_empty() {
            return None;
        }
        let eq = pair.iter().position(|&b| b == b'=');
        let name = eq.map_or(pair, |e| pair.get(..e).unwrap_or_default());
        let value_start = eq.map_or(at + pair.len(), |e| at + e + 1);
        Some(RawPair { name, value_start })
    })
}

/// True when the parser may have cut `name` (review th-ab9o7x): its raw
/// bytes, or its decoding as the parser reads it (lossy UTF-8, so a byte
/// that is not UTF-8 grows to three), reach `MAX_NAME`.
fn name_capped(name: &[u8]) -> bool {
    let decoded = teapot_core::redact::percent_decode(name, true);
    name.len() >= shape::MAX_NAME
        || String::from_utf8_lossy(name).len() >= shape::MAX_NAME
        || String::from_utf8_lossy(&decoded).len() >= shape::MAX_NAME
}

/// A redirect field removed from a flow: where it was, its name (one of
/// [`REDIRECT_FIELDS`]) and its value.
#[derive(Debug, Clone)]
pub struct Dropped {
    pub location: Location,
    pub name: &'static str,
    pub value: Secret,
}

/// Why a step cannot be proved free of a redirect value; a kept step with
/// one refuses the capture, naming `part` and `why` and no value.
#[derive(Debug, Clone)]
pub struct Unchecked {
    pub part: String,
    pub why: String,
}

impl Unchecked {
    fn new(part: impl Into<String>, why: impl Into<String>) -> Self {
        Self {
            part: part.into(),
            why: why.into(),
        }
    }

    /// A limit cut the parameter analysis (bn-u8x9 review th-2rxtd5).
    pub fn truncated() -> Self {
        Self::new(
            "request",
            format!(
                "it holds more than {} parameters, or a longer query, body or more key names than a capture reads, so teapot cannot check every value in it",
                shape::MAX_PARAMS
            ),
        )
    }

    fn field(name: &str, why: impl Into<String>) -> Self {
        Self::new(format!("redirect field `{name}`"), why)
    }
}

/// A flow with its redirect fields removed.
pub struct Stripped {
    /// The flow as the capture reads it from here on.
    pub flow: Loaded,
    /// What was removed.
    pub dropped: Vec<Dropped>,
    /// Why the flow cannot be proved free of a redirect value, when it
    /// cannot (the first reason found).
    pub unchecked: Option<Unchecked>,
}

/// `flow` with every removable redirect field ([`REDIRECT_FIELDS`] in the
/// query or an urlencoded body) cut out, whole pair by whole pair: the
/// other pairs are joined by `&` as they were, every other byte of the
/// target and body is kept, and a `Content-Length` follows the body (the
/// macro never writes one; the sender sets it).
///
/// The flow is read again afterwards: a redirect field still there, or a
/// limit that cuts the analysis before or after, makes it unchecked, as do
/// a value that is not exact ([`value_problem`]), a multipart body
/// ([`multipart_problem`]), a JSON body ([`json_problem`]) and a body teapot
/// cannot read ([`body_problem`]).
///
/// The work is charged to the capture's `budget` first (review th-jfo93b):
/// [`STRIP_PER_BYTE`] for each byte of the target and body. A flow the
/// parameter analysis cuts stops there, unchecked, with nothing removed.
///
/// # Errors
///
/// [`OverBudget`] when the budget cannot pay for the work; none was done.
pub fn without_redirects(flow: &Loaded, budget: &Budget) -> Result<Stripped, OverBudget> {
    let unchanged = |unchecked| Stripped {
        flow: flow.clone(),
        dropped: Vec::new(),
        unchecked,
    };
    let Some(input) = flow.input() else {
        return Ok(unchanged(None));
    };
    let target = flow
        .flow
        .request
        .line
        .as_ref()
        .map_or(0, |l| l.target.0.len());
    budget.charge(
        target
            .saturating_add(input.body.len())
            .saturating_mul(STRIP_PER_BYTE),
    )?;
    if input
        .content_type
        .is_some_and(|t| t.len() > MAX_CONTENT_TYPE)
    {
        return Ok(unchanged(Some(Unchecked::new(
            "body",
            format!(
                "its Content-Type is longer than {MAX_CONTENT_TYPE} bytes, more than teapot reads, so it cannot tell how the server reads it"
            ),
        ))));
    }
    let analysis = shape::analyze(&input);
    if analysis.truncated && !shape::cut_by_doubt(&input) {
        return Ok(unchanged(Some(Unchecked::truncated())));
    }
    let (found, mut problems) = body_checks(flow, &input, &analysis.params);
    if analysis.truncated {
        // A cut analysis removes nothing. The body gate cuts it too for a
        // body it doubts (bn-26rd); the checks above name that better than
        // the limit does, so the first of them wins (bn-1yqm).
        return Ok(unchanged(Some(
            problems
                .into_iter()
                .next()
                .unwrap_or_else(Unchecked::truncated),
        )));
    }
    let dropped: Vec<Dropped> = found
        .iter()
        .map(|(name, p)| Dropped {
            location: p.location,
            name,
            value: Secret::new(p.value.as_str()),
        })
        .collect();
    let mut out = flow.clone();
    if !found.is_empty() {
        let starts = |part: Part| -> Vec<usize> {
            found
                .iter()
                .filter_map(|(_, p)| p.value_range)
                .filter(|r| r.part == part)
                .map(|r| r.start)
                .collect()
        };
        let query_at = starts(Part::Query);
        // The query is a slice of `flow`'s own target (`out` holds a copy).
        if !query_at.is_empty()
            && let Some(query) = input.query
            && let Some(target) = flow.flow.request.line.as_ref().map(|l| &l.target.0)
            && let Some(line) = out.flow.request.line.as_mut()
        {
            line.target = without_query_pairs(target, query, &query_at).into();
        }
        let body_at = starts(Part::Body);
        if !body_at.is_empty() {
            let body = without_pairs(&flow.request_body, &body_at);
            if out.flow.request.headers.contains(b"content-length") {
                out.flow
                    .request
                    .headers
                    .set(b"content-length", body.len().to_string());
            }
            out.request_body = body;
        }
        match out.input().map(|i| (shape::analyze(&i), i)) {
            Some((after, _)) if after.truncated => problems.push(Unchecked::truncated()),
            Some((after, i)) if matches!(structured(&i, &after.params), (left, None) if left.is_empty()) =>
                {}
            _ => problems.push(Unchecked::new(
                "redirect field",
                "it could not be left out of the step",
            )),
        }
    }
    Ok(Stripped {
        flow: out,
        dropped,
        unchecked: problems.into_iter().next(),
    })
}

/// The redirect fields of `input` and every reason its body cannot be
/// proved free of one, in the order they are reported.
fn body_checks<'p>(
    flow: &Loaded,
    input: &Input<'_>,
    params: &'p [Param],
) -> (Vec<(&'static str, &'p Param)>, Vec<Unchecked>) {
    let mut problems: Vec<Unchecked> = Vec::new();
    let (found, named) = structured(input, params);
    problems.extend(named);
    problems.extend(found.iter().find_map(|(n, p)| value_problem(input, n, p)));
    problems.extend(body_problem(flow, input));
    problems.extend(encoding_problem(input));
    problems.extend(raw_problem(input, params));
    problems.extend(multipart_problem(input, params));
    problems.extend(json_problem(input));
    (found, problems)
}

/// The longest request `Content-Type` a capture reads (review th-27qsu6); a
/// longer one refuses the step before it is classified.
pub const MAX_CONTENT_TYPE: usize = 1024;

/// The longest raw header block of a multipart part a capture reads (review
/// th-27qsu6); a longer one refuses the step before it is classified.
pub const MAX_PART_HEAD: usize = 8 * 1024;

/// What [`without_redirects`] charges for each byte of a flow's target and
/// body: the passes it makes over them (two analyses, the raw pair reads,
/// the removal and the checks of the body).
pub const STRIP_PER_BYTE: usize = 8;

/// The redirect fields of `input`'s query and urlencoded body, each with
/// the parameter the parser read for it, judged on the raw pairs
/// ([`raw_pairs`], [`judge_name`]); and why the step cannot be judged, if
/// it cannot: a pair name the parser may have cut ([`name_capped`], review
/// th-ab9o7x), a name still encoded, or a redirect pair the parser did not
/// read.
fn structured<'p>(
    input: &Input<'_>,
    params: &'p [Param],
) -> (Vec<(&'static str, &'p Param)>, Option<Unchecked>) {
    let form = params.iter().any(|p| p.location == Location::Form)
        || body_class(input) == Some(BodyClass::Form);
    let mut texts = vec![(
        Location::Query,
        Part::Query,
        input.query.unwrap_or_default(),
        "query",
    )];
    if form {
        texts.push((Location::Form, Part::Body, input.body, "body"));
    }
    let mut found = Vec::new();
    for (location, part, text, word) in texts {
        for pair in raw_pairs(text) {
            if name_capped(pair.name) {
                return (
                    found,
                    Some(Unchecked::new(
                        word,
                        format!(
                            "a field name in it is {} bytes or longer, more than teapot reads, so a redirect field could hide in it",
                            shape::MAX_NAME
                        ),
                    )),
                );
            }
            match judge_name(pair.name) {
                Name::Other => {}
                n @ (Name::Encoded | Name::Control) => return (found, Some(unjudged(word, n))),
                Name::Redirect(name) => {
                    let read = params.iter().find(|p| {
                        p.location == location
                            && p.value_range
                                .is_some_and(|r| r.part == part && r.start == pair.value_start)
                    });
                    match read {
                        Some(p) => found.push((name, p)),
                        None => {
                            return (
                                found,
                                Some(Unchecked::field(
                                    name,
                                    "teapot's parser did not read it, so it could not be left out",
                                )),
                            );
                        }
                    }
                }
            }
        }
    }
    (found, None)
}

/// Why a field name of `part` cannot be judged: still encoded past the
/// rounds read ([`Name::Encoded`]), or holding a control character or a
/// byte that is not UTF-8 ([`Name::Control`]).
fn unjudged(part: &str, name: Name) -> Unchecked {
    if name == Name::Control {
        return Unchecked::new(part, "a field name with a control character");
    }
    Unchecked::new(
        part,
        format!(
            "a field name in it is still percent-encoded after {NAME_ROUNDS} rounds of decoding, so teapot cannot tell whether it is a redirect field"
        ),
    )
}

/// `target` with the `&`-separated pairs of `query` (a slice of it) that
/// hold one of the value offsets `at` cut out; `?` goes too when no pair is
/// left. `target` as it is when `query` is not a slice of it (the flow is
/// then read again and refused).
fn without_query_pairs(target: &[u8], query: &[u8], at: &[usize]) -> Vec<u8> {
    let Some(start) = query
        .as_ptr()
        .addr()
        .checked_sub(target.as_ptr().addr())
        .filter(|s| *s > 0 && s + query.len() <= target.len())
    else {
        return target.to_vec();
    };
    let end = start + query.len();
    let kept = without_pairs(query, at);
    let before = if kept.is_empty() { start - 1 } else { start };
    let mut out = target.get(..before).unwrap_or_default().to_vec();
    out.extend_from_slice(&kept);
    out.extend_from_slice(target.get(end..).unwrap_or_default());
    out
}

/// `text` (`a=1&b=2`) without the `&`-separated pairs that hold one of the
/// value offsets `at`; the kept pairs joined by `&` as they were.
///
/// One pass (review th-jfo93b): the offsets are sorted and a cursor
/// follows them, so the work is the text's length plus their number.
fn without_pairs(text: &[u8], at: &[usize]) -> Vec<u8> {
    let mut at = at.to_vec();
    at.sort_unstable();
    let mut next = at.iter().copied().peekable();
    let mut out = Vec::with_capacity(text.len());
    let mut first = true;
    let mut start = 0;
    for pair in text.split(|&b| b == b'&') {
        count_pairs(1);
        let end = start + pair.len();
        while next.next_if(|&a| a < start).is_some() {
            count_pairs(1);
        }
        let holds = next.peek().is_some_and(|&a| a <= end);
        if !holds {
            if !first {
                out.push(b'&');
            }
            out.extend_from_slice(pair);
            first = false;
        }
        start = end + 1;
    }
    out
}

/// Why the value of redirect field `p` cannot be kept out of the macro by
/// its text, if it cannot:
///
/// - (review th-3eqcef) its raw bytes, percent-decoded as the parser does
///   (`+` a space), are not UTF-8, or are not the parsed value (read
///   lossily, or cut at the length a capture reads);
/// - (review th-1uac5l) it would change under another round of decoding:
///   it holds `%` and two hex digits, or `+`;
/// - (review th-2l5nhd) it is 1 to 3 bytes and not `/`: too short to search
///   for.
fn value_problem(input: &Input<'_>, name: &str, p: &Param) -> Option<Unchecked> {
    let raw = p.value_range.and_then(|r| {
        let whole = match (p.location, r.part) {
            (Location::Query, Part::Query) => input.query?,
            (Location::Form, Part::Body) => input.body,
            _ => return None,
        };
        whole.get(r.start..r.end)
    });
    let decoded = raw.map(|raw| teapot_core::redact::percent_decode(raw, true));
    let exact = decoded
        .as_deref()
        .is_some_and(|d| std::str::from_utf8(d).is_ok() && d == p.value.as_bytes());
    if !exact {
        return Some(Unchecked::field(
            name,
            "its value is not UTF-8 text that teapot reads exactly and whole, so a copy of it elsewhere could not be found",
        ));
    }
    let value = p.value.as_bytes();
    if value.contains(&b'+') || has_escape(value) {
        return Some(Unchecked::field(
            name,
            "its decoded value is still encoded (it holds a percent escape or a `+`), so a copy of it decoded again could not be found",
        ));
    }
    if (1..MIN_SECRET_LEN).contains(&value.len()) && value != b"/" {
        return Some(Unchecked::field(
            name,
            format!(
                "its value is shorter than {MIN_SECRET_LEN} bytes, too short to prove a copy of it is absent from the macro"
            ),
        ));
    }
    None
}

/// True when `text` holds `%` and two hex digits.
pub fn has_escape(text: &[u8]) -> bool {
    text.windows(3)
        .any(|w| w[0] == b'%' && w[1].is_ascii_hexdigit() && w[2].is_ascii_hexdigit())
}

/// The bodies a kept step may send (review th-361s7r: an allow-list).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BodyClass {
    Empty,
    /// `application/x-www-form-urlencoded`: read pair by pair.
    Form,
    /// `application/json`: walked key by key ([`json_problem`]).
    Json,
    /// `multipart/form-data`: read part by part ([`multipart_problem`]).
    Multipart,
}

/// Every `Content-Type` field of `input`: the headers' fields, or the one
/// set by hand when it is not theirs.
fn content_type_fields<'a>(input: &Input<'a>) -> Vec<&'a [u8]> {
    match input.headers {
        Some(h) if h.get(b"content-type") == input.content_type => {
            h.get_all(b"content-type").collect()
        }
        _ => input.content_type.into_iter().collect(),
    }
}

/// What `input`'s body is read as, or `None` when it is none of
/// [`BodyClass`]: a declared type is believed (exactly
/// `application/x-www-form-urlencoded`, `application/json` or
/// `multipart/form-data`; not a `+json` type, not one teapot cannot parse);
/// with none declared, the shared sniffer (`teapot_core::sniff`) decides,
/// and a GraphQL request counts as JSON only when it starts as JSON does.
fn body_class(input: &Input<'_>) -> Option<BodyClass> {
    if input.body.is_empty() {
        return Some(BodyClass::Empty);
    }
    if let Some(declared) = input.content_type {
        // bn-26rd: the one body gate first (every field, the charset, the
        // body's encoding); what it doubts is no class. Then the allow-list
        // below, which is narrower (no `+json`).
        sniff::readable_body(&content_type_fields(input), input.body).ok()?;
        let declared = sniff::parse_content_type(declared)?;
        return match declared.essence.as_str() {
            "application/x-www-form-urlencoded" => Some(BodyClass::Form),
            "application/json" => Some(BodyClass::Json),
            "multipart/form-data" => Some(BodyClass::Multipart),
            _ => None,
        };
    }
    let json_start = matches!(
        input
            .body
            .strip_prefix(b"\xEF\xBB\xBF")
            .unwrap_or(input.body)
            .trim_ascii_start()
            .first(),
        Some(b'{' | b'[')
    );
    match sniff::sniff(None, input.body).kind {
        sniff::Kind::Form => Some(BodyClass::Form),
        sniff::Kind::Json => Some(BodyClass::Json),
        sniff::Kind::GraphQl { .. } if json_start => Some(BodyClass::Json),
        sniff::Kind::Multipart { boundary: Some(_) } => Some(BodyClass::Multipart),
        _ => None,
    }
}

/// Why a step's body may hold a field teapot cannot see: it is sent with
/// more than one `Content-Type` header (readers disagree on which one
/// counts), content-encoded and teapot did not decode it, or it is not one
/// of the bodies teapot reads for redirect fields ([`body_class`], review
/// th-361s7r): XML, YAML, CBOR, msgpack maps, text, octet-stream, any other
/// declared type, or undeclared bytes the sniffer reads as none of them.
fn body_problem(flow: &Loaded, input: &Input<'_>) -> Option<Unchecked> {
    if input.body.is_empty() {
        return None;
    }
    let headers = &flow.flow.request.headers;
    if headers.get_all(b"content-type").count() > 1 {
        return Some(Unchecked::new(
            "body",
            "it is sent with more than one Content-Type header, so teapot cannot tell how the server reads it",
        ));
    }
    let encoded = headers
        .get_all(b"content-encoding")
        .any(|v| !v.trim_ascii().eq_ignore_ascii_case(b"identity"));
    if encoded && !flow.request_decoded {
        return Some(Unchecked::new(
            "body",
            "it is content-encoded in a way teapot did not decode, so it cannot check it for a redirect field",
        ));
    }
    body_class(input)
        .is_none()
        .then(|| Unchecked::new("body", "a body teapot cannot read for redirect fields"))
}

/// The charsets a body may declare and still be read by teapot's byte
/// checks (review th-361s7r): every one is ASCII-compatible.
const READ_CHARSETS: [&[u8]; 4] = [b"utf-8", b"utf8", b"us-ascii", b"iso-8859-1"];

/// The charsets a form or JSON body may declare: its parser reads UTF-8.
const FIELD_CHARSETS: [&[u8]; 3] = [b"utf-8", b"utf8", b"us-ascii"];

/// True when `lower` (a lower-cased `Content-Type` value or part header
/// block) declares at most one charset, and it is one of `allowed`; quotes
/// and spaces around it are trimmed. A `charset` not followed by `=`
/// (`charset*=`, an extended parameter) or a second `charset` is not read.
///
/// One forward pass (review th-27qsu6): each search starts past the value
/// before it, and the pass stops at the first value that is not allowed and
/// at the second `charset`, so it reads each byte at most twice.
fn charsets_read(lower: &[u8], allowed: &[&[u8]]) -> bool {
    let finder = memchr::memmem::Finder::new(b"charset");
    let mut from = 0;
    let mut seen = false;
    while let Some(n) = lower.get(from..).and_then(|rest| finder.find(rest)) {
        count_head_steps(n + 7);
        if seen {
            return false;
        }
        seen = true;
        let rest = lower.get(from + n + 7..).unwrap_or_default();
        let trimmed = rest.trim_ascii_start();
        let Some(value) = trimmed.strip_prefix(b"=") else {
            return false;
        };
        let end = value
            .iter()
            .position(|&b| matches!(b, b';' | b'\r' | b'\n' | b','))
            .unwrap_or(value.len());
        count_head_steps(end);
        let raw = value.get(..end).unwrap_or_default().trim_ascii();
        let raw = raw.strip_prefix(b"\"").unwrap_or(raw);
        let raw = raw.strip_suffix(b"\"").unwrap_or(raw);
        if !allowed.contains(&raw.trim_ascii()) {
            return false;
        }
        from = lower.len() - (value.len() - end);
    }
    true
}

/// Why a step's body is encoded in a way teapot's byte checks cannot read
/// (review th-361s7r): a body that is not multipart and holds a NUL byte or
/// starts with a UTF-16 or UTF-32 byte order mark (a JSON or form reader
/// may decode it, and a redirect field in it is invisible to a byte scan);
/// a `Content-Type` or `Content-Encoding` that holds an RFC 2047 encoded
/// word (`=?`, review th-28jegb);
/// or a `Content-Type` that declares a charset other than UTF-8, US-ASCII
/// or ISO-8859-1 (for a form or JSON body, UTF-8 or US-ASCII).
fn encoding_problem(input: &Input<'_>) -> Option<Unchecked> {
    if input.body.is_empty() {
        return None;
    }
    let lower = input
        .content_type
        .map_or_default(<[u8]>::to_ascii_lowercase);
    // RFC 2047 (review th-28jegb): an encoded word (`=?utf-8?b?...?=`) in a
    // header teapot reads to classify the body may decode, for another
    // reader, to a type or parameter teapot never sees.
    let encoded_word = |text: &[u8]| contains(text, b"=?");
    if encoded_word(&lower)
        || input
            .headers
            .is_some_and(|h| h.get_all(b"content-encoding").any(encoded_word))
    {
        return Some(Unchecked::new(
            "body",
            "a header that says how to read it holds an RFC 2047 encoded word, which teapot does not decode",
        ));
    }
    let multipart = shape::multipart_boundary(&content_type_fields(input), input.body).is_some()
        || contains(&lower, b"multipart");
    let wide = [
        &b"\x00\x00\xFE\xFF"[..],
        b"\xFF\xFE\x00\x00",
        b"\xFE\xFF",
        b"\xFF\xFE",
    ];
    if !multipart && (input.body.contains(&0) || wide.iter().any(|bom| input.body.starts_with(bom)))
    {
        return Some(Unchecked::new(
            "body",
            "it holds a NUL byte or starts with a UTF-16 or UTF-32 byte order mark, so teapot cannot read it for a redirect field",
        ));
    }
    let fields = contains(&lower, b"x-www-form-urlencoded") || json_body(input);
    let allowed: &[&[u8]] = if fields {
        &FIELD_CHARSETS
    } else {
        &READ_CHARSETS
    };
    (!charsets_read(&lower, allowed)).then(|| {
        Unchecked::new(
            "body",
            "it declares a charset teapot does not read, so it cannot check it for a redirect field",
        )
    })
}

/// Why a step may hold a redirect field a server reads and teapot's
/// parser does not (review th-2kegf3): the query, or an urlencoded body,
/// split at both `&` and `;` (some servers also split at `;`): a piece of a
/// pair that is not itself a redirect field whose name is one ([`judge_name`]),
/// or is still encoded.
///
/// Every other body is a JSON or multipart body, read by
/// [`json_problem`] and [`multipart_problem`], or refused by
/// [`body_problem`] (review th-361s7r): no body is scanned for tokens.
fn raw_problem(input: &Input<'_>, params: &[Param]) -> Option<Unchecked> {
    let form = params.iter().any(|p| p.location == Location::Form)
        || body_class(input) == Some(BodyClass::Form);
    let mut texts = vec![("query", input.query.unwrap_or_default())];
    if form {
        texts.push(("body", input.body));
    }
    for (word, text) in texts {
        for pair in raw_pairs(text) {
            if matches!(judge_name(pair.name), Name::Redirect(_)) {
                continue;
            }
            let start = pair.value_start.saturating_sub(pair.name.len() + 1);
            let whole = text
                .get(start..)
                .and_then(|rest| rest.split(|&b| b == b'&').next())
                .unwrap_or_default();
            if !whole.contains(&b';') {
                continue;
            }
            for piece in whole.split(|&b| b == b';') {
                let name = piece.split(|&b| b == b'=').next().unwrap_or_default();
                match judge_name(name) {
                    Name::Other => {}
                    n @ (Name::Encoded | Name::Control) => return Some(unjudged(word, n)),
                    Name::Redirect(field) => {
                        return Some(Unchecked::field(
                            field,
                            "it follows a `;`, which some servers read as a pair separator and teapot does not, so it could not be left out",
                        ));
                    }
                }
            }
        }
    }
    None
}

/// Why a step's multipart body refuses the capture (reviews th-3c03cg,
/// th-2n87x7; bn-26rd anchors the reader itself). A multipart body is never
/// cut; it is read raw here:
///
/// - a part the parser reads is named one of [`REDIRECT_FIELDS`];
/// - the `Content-Type` declares multipart and no boundary is read, the
///   boundary is one the parser skips (empty or over 200 bytes), or the
///   `Content-Type` holds `boundary` twice, a `*` or a backslash;
/// - a body that is not empty holds no `--<boundary>` at all, or one
///   stands anywhere but at the body's start or right after a CRLF, or is
///   followed by neither a CRLF nor `--`;
/// - a part's raw header block (after its delimiter line, up to the first
///   blank line) holds, in any case, a redirect field name anywhere, a `*`
///   (RFC 2231: `name*=`, `name*0=`, `filename*`, any extended or
///   continued parameter), a backslash or a percent escape, more than one
///   `Content-Disposition` parameter whose name starts with `name`
///   ([`name_parameters`]), `multipart/` or `message/` (a nested message
///   a reader may open), `=?` (an RFC 2047 encoded word, review
///   th-28jegb), or a charset other than UTF-8, US-ASCII or
///   ISO-8859-1; or the part has no blank line.
fn multipart_problem(input: &Input<'_>, params: &[Param]) -> Option<Unchecked> {
    for p in params.iter().filter(|p| p.location == Location::Multipart) {
        match judge_name(p.name.as_bytes()) {
            Name::Other => {}
            n @ (Name::Encoded | Name::Control) => return Some(unjudged("multipart body", n)),
            Name::Redirect(name) => {
                return Some(Unchecked::field(
                    name,
                    "a redirect field in a multipart body is never cut out of the step",
                ));
            }
        }
    }
    let content_type = input
        .content_type
        .map_or_default(<[u8]>::to_ascii_lowercase);
    let declared = contains(&content_type, b"multipart");
    let boundary = shape::multipart_boundary(&content_type_fields(input), input.body);
    let problem = |why: &str| Some(Unchecked::new("multipart body", why));
    let Some(boundary) = boundary else {
        return if declared && !input.body.is_empty() {
            problem(
                "it declares multipart, but teapot reads no boundary, so it cannot read its parts for certain",
            )
        } else {
            None
        };
    };
    // The gate takes only a plain boundary of at most 70 bytes of
    // `[A-Za-z0-9_.-]`, named once (bn-26rd, th-1g2rmg); a client's own
    // boundary may hold the word `boundary` (`WebKitFormBoundary`).
    if boundary.is_empty() || boundary.len() > 70 {
        return problem("its boundary is one teapot cannot read for certain (empty or too long)");
    }
    let delimiter = [b"--", boundary.as_bytes()].concat();
    let body = input.body;
    let mut starts: Vec<usize> = Vec::new();
    let finder = memchr::memmem::Finder::new(&delimiter);
    let mut from = 0;
    // Overlapping matches too: every place a reader could see a delimiter.
    while let Some(n) = body.get(from..).and_then(|rest| finder.find(rest)) {
        starts.push(from + n);
        from += n + 1;
    }
    let anchored = starts.iter().all(|&at| {
        let opens = at == 0 || body.get(at.saturating_sub(2)..at) == Some(b"\r\n");
        let after = body.get(at + delimiter.len()..).unwrap_or_default();
        opens && (after.starts_with(b"\r\n") || after.starts_with(b"--"))
    });
    if starts.is_empty() && !body.is_empty() {
        return problem(
            "no delimiter of its boundary stands in it, so teapot cannot read its parts for certain",
        );
    }
    if !anchored {
        return problem(
            "a delimiter stands where no part starts or ends, so teapot cannot read its parts for certain",
        );
    }
    for (i, &at) in starts.iter().enumerate() {
        let after = at + delimiter.len();
        if body
            .get(after..)
            .is_some_and(|rest| rest.starts_with(b"--"))
        {
            continue;
        }
        let end = starts.get(i + 1).copied().unwrap_or(body.len());
        let part = body.get(after + 2..end).unwrap_or_default();
        let head = if part.starts_with(b"\r\n") {
            &[][..]
        } else {
            match memchr::memmem::find(part, b"\r\n\r\n") {
                Some(n) => part.get(..n).unwrap_or_default(),
                None => {
                    return problem(
                        "a part has no blank line after its headers, so teapot cannot read it for certain",
                    );
                }
            }
        };
        if let Some(why) = part_head_problem(head) {
            return problem(&why);
        }
    }
    None
}

/// Why a part's raw header block `head` refuses the capture, if it does:
/// longer than [`MAX_PART_HEAD`] (review th-27qsu6), a byte that is not
/// printable ASCII or CRLF ([`printable_head`], review th-2qegkn), or what
/// [`head_unread`] and [`part_head_allowed`] refuse.
fn part_head_problem(head: &[u8]) -> Option<String> {
    if head.len() > MAX_PART_HEAD {
        return Some(format!(
            "a part's headers are longer than {MAX_PART_HEAD} bytes, more than teapot reads, so it cannot read them for certain"
        ));
    }
    // The parser reads a part's name through lossy UTF-8, so a byte that
    // is not printable ASCII could turn a name into one `judge_name` does
    // not see.
    if !printable_head(head) {
        return Some(
            "a part's headers hold a byte that is not printable ASCII, so teapot cannot read its name for certain"
                .to_owned(),
        );
    }
    (head_unread(&head.to_ascii_lowercase()) || !part_head_allowed(head)).then(|| {
        "a part's headers may name a redirect field (a multipart body is never cut), nest another message, or are encoded in a way teapot does not read"
            .to_owned()
    })
}

/// True when a part's raw header block `head` holds only what a flat form
/// field or file part carries (review th-361s7r: an allow-list):
///
/// - one `Content-Disposition: form-data` with a plain `name` and at most a
///   plain `filename` (each a token or a quoted string with no quote in it,
///   once each, nothing else);
/// - at most one `Content-Type`: for a part with no `filename`, exactly
///   `text/plain` (a `charset` of UTF-8 or US-ASCII at most); for a file
///   part, one of [`FILE_TYPES`] or a type under [`FILE_TYPE_TREES`]
///   (review th-361s7r: an allow-list), with no parameter but a charset of
///   UTF-8 or US-ASCII; nothing a framework may parse for fields (JSON,
///   CBOR, YAML, XML, any `+json`, `+cbor` or other structured suffix).
///
/// Any other header (`Content-Transfer-Encoding`, `Content-ID`, anything),
/// a folded line, or a header named twice is refused.
fn part_head_allowed(head: &[u8]) -> bool {
    let mut file: Option<bool> = None;
    let mut content_type: Option<Vec<u8>> = None;
    for line in head.split(|&b| b == b'\n') {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        let Some(colon) = line.iter().position(|&b| b == b':') else {
            return false;
        };
        let (name, value) = line.split_at(colon);
        let value = value
            .get(1..)
            .unwrap_or_default()
            .trim_ascii()
            .to_ascii_lowercase();
        if name.eq_ignore_ascii_case(b"content-disposition") && file.is_none() {
            match disposition_file(&value) {
                Some(f) => file = Some(f),
                None => return false,
            }
        } else if name.eq_ignore_ascii_case(b"content-type") && content_type.is_none() {
            content_type = Some(value);
        } else {
            return false;
        }
    }
    let Some(file) = file else {
        return false;
    };
    content_type.is_none_or(|t| part_type_allowed(&t, file))
}

/// Whether a lower-cased `Content-Disposition` value is `form-data` with a
/// plain `name` and maybe a plain `filename`: `Some(true)` with a
/// `filename`, `None` when it is anything else.
fn disposition_file(value: &[u8]) -> Option<bool> {
    let mut parts = value.split(|&b| b == b';');
    if parts.next()?.trim_ascii() != b"form-data" {
        return None;
    }
    let (mut name, mut filename) = (false, false);
    for param in parts {
        let eq = param.iter().position(|&b| b == b'=')?;
        let (key, raw) = param.split_at(eq);
        let raw = raw.get(1..).unwrap_or_default().trim_ascii();
        let plain = raw.strip_prefix(b"\"").map_or_else(
            || {
                !raw.is_empty()
                    && raw
                        .iter()
                        .all(|&b| b.is_ascii_graphic() && !matches!(b, b'"' | b'\\'))
            },
            |rest| {
                rest.strip_suffix(b"\"")
                    .is_some_and(|inner| !inner.contains(&b'"'))
            },
        );
        let seen = match key.trim_ascii() {
            b"name" => &mut name,
            b"filename" => &mut filename,
            _ => return None,
        };
        if *seen || !plain {
            return None;
        }
        *seen = true;
    }
    name.then_some(filename)
}

/// The media types a file part may declare (review th-361s7r): opaque
/// bytes, plain text and PDF, which no framework parses for fields.
const FILE_TYPES: [&[u8]; 3] = [
    b"application/octet-stream",
    b"text/plain",
    b"application/pdf",
];

/// The top-level types whose every subtype a file part may declare (review
/// th-361s7r), unless it has a structured suffix (`+json`, `+xml`, ...).
const FILE_TYPE_TREES: [&[u8]; 3] = [b"image/", b"audio/", b"video/"];

/// Whether a lower-cased part `Content-Type` value is allowed
/// ([`part_head_allowed`]).
fn part_type_allowed(value: &[u8], file: bool) -> bool {
    let mut parts = value.split(|&b| b == b';');
    let media = parts.next().unwrap_or_default().trim_ascii();
    let allowed = if file {
        let subtype_plain = |tree: &[u8]| {
            media.strip_prefix(tree).is_some_and(|sub| {
                !sub.is_empty()
                    && sub
                        .iter()
                        .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.'))
            })
        };
        FILE_TYPES.contains(&media) || FILE_TYPE_TREES.iter().any(|t| subtype_plain(t))
    } else {
        media == b"text/plain"
    };
    allowed
        && parts.all(|param| {
            let Some(eq) = param.iter().position(|&b| b == b'=') else {
                return false;
            };
            let (key, raw) = param.split_at(eq);
            let raw = raw.get(1..).unwrap_or_default().trim_ascii();
            let raw = raw.strip_prefix(b"\"").unwrap_or(raw);
            let raw = raw.strip_suffix(b"\"").unwrap_or(raw);
            key.trim_ascii() == b"charset" && FIELD_CHARSETS.contains(&raw)
        })
}

/// True when a part's lower-cased raw header block `lower` may name a
/// redirect field, nests another message, or is encoded in a way teapot
/// does not read ([`multipart_problem`]).
fn head_unread(lower: &[u8]) -> bool {
    // Every spelling `judge_name` reads as a redirect field holds one of
    // these stems raw, or a percent escape (refused here too).
    REDIRECT_STEMS.iter().any(|stem| contains(lower, stem))
        || lower.contains(&b'*')
        || name_parameters(lower) > 1
        || lower.contains(&b'\\')
        || has_escape(lower)
        || contains(lower, b"multipart/")
        || contains(lower, b"message/")
        || contains(lower, b"=?")
        || !charsets_read(lower, &READ_CHARSETS)
}

/// How many parameters of the `Content-Disposition` lines of a part's
/// lower-cased header block `head` have a name, trimmed, that starts with
/// `name` (review th-361s7r): more than one, and readers may disagree on
/// which is the field's name.
fn name_parameters(head: &[u8]) -> usize {
    head.split(|&b| b == b'\n')
        .filter_map(|line| {
            let line = line.trim_ascii();
            let colon = line.iter().position(|&b| b == b':')?;
            (line.get(..colon)?.trim_ascii() == b"content-disposition")
                .then(|| line.get(colon + 1..).unwrap_or_default())
        })
        .flat_map(|value| value.split(|&b| b == b';'))
        .filter(|param| {
            let name = param.split(|&b| b == b'=').next().unwrap_or_default();
            name.trim_ascii().starts_with(b"name")
        })
        .count()
}

/// True when a part's raw header block is printable ASCII (0x20 to 0x7E)
/// lines joined by CRLF, and nothing else (review th-2qegkn): no other
/// control byte, no lone CR or LF, no byte past 0x7E. One pass.
fn printable_head(head: &[u8]) -> bool {
    let mut bytes = head.iter();
    while let Some(&b) = bytes.next() {
        match b {
            b'\r' => {
                if bytes.next() != Some(&b'\n') {
                    return false;
                }
            }
            0x20..=0x7E => {}
            _ => return false,
        }
    }
    true
}

/// What every [`REDIRECT_FIELDS`] name starts with, lower case.
const REDIRECT_STEMS: [&[u8]; 3] = [b"next", b"return", b"redirect"];

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    memchr::memmem::find(haystack, needle).is_some()
}

/// The most JSON values and keys [`json_walk`] reads; a body with more
/// refuses the capture.
pub const MAX_JSON_NODES: usize = 100_000;

/// Every object key and string of a JSON body, after JSON's escapes, in
/// document order, duplicates included; and whether an object holds a key
/// twice.
#[derive(Debug, Default)]
pub struct JsonText {
    pub keys: Vec<String>,
    pub strings: Vec<String>,
    pub duplicate: bool,
    nodes: usize,
}

/// One JSON value read into a [`JsonText`] as it streams by: no map is
/// built, so no duplicate key is lost (review th-9jz0fe, round 11).
struct JsonSeed<'a>(&'a mut JsonText);

impl JsonSeed<'_> {
    fn count<E: serde::de::Error>(&mut self) -> Result<(), E> {
        self.0.nodes += 1;
        if self.0.nodes > MAX_JSON_NODES {
            return Err(E::custom("too many JSON values"));
        }
        Ok(())
    }
}

impl<'de> serde::de::DeserializeSeed<'de> for JsonSeed<'_> {
    type Value = ();

    fn deserialize<D: serde::Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
        deserializer.deserialize_any(self)
    }
}

impl<'de> serde::de::Visitor<'de> for JsonSeed<'_> {
    type Value = ();

    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a JSON value")
    }

    fn visit_bool<E: serde::de::Error>(mut self, _: bool) -> Result<(), E> {
        self.count()
    }

    fn visit_i64<E: serde::de::Error>(mut self, _: i64) -> Result<(), E> {
        self.count()
    }

    fn visit_u64<E: serde::de::Error>(mut self, _: u64) -> Result<(), E> {
        self.count()
    }

    fn visit_f64<E: serde::de::Error>(mut self, _: f64) -> Result<(), E> {
        self.count()
    }

    fn visit_unit<E: serde::de::Error>(mut self) -> Result<(), E> {
        self.count()
    }

    fn visit_str<E: serde::de::Error>(mut self, text: &str) -> Result<(), E> {
        self.count()?;
        self.0.strings.push(text.to_owned());
        Ok(())
    }

    fn visit_seq<A: serde::de::SeqAccess<'de>>(mut self, mut seq: A) -> Result<(), A::Error> {
        self.count()?;
        while seq.next_element_seed(JsonSeed(&mut *self.0))?.is_some() {}
        Ok(())
    }

    fn visit_map<A: serde::de::MapAccess<'de>>(mut self, mut map: A) -> Result<(), A::Error> {
        self.count()?;
        let mut names: BTreeSet<String> = BTreeSet::new();
        while let Some(key) = map.next_key::<String>()? {
            self.count()?;
            if !names.insert(key.clone()) {
                self.0.duplicate = true;
            }
            self.0.keys.push(key);
            map.next_value_seed(JsonSeed(&mut *self.0))?;
        }
        Ok(())
    }
}

/// `body` read as one JSON value, with nothing after it but whitespace, into
/// a [`JsonText`]; `None` when it does not parse, has trailing bytes, nests
/// deeper than `serde_json` reads (128) or passes [`MAX_JSON_NODES`].
pub fn json_walk(body: &[u8]) -> Option<JsonText> {
    let mut text = JsonText::default();
    let mut de = serde_json::Deserializer::from_slice(body);
    serde::de::DeserializeSeed::deserialize(JsonSeed(&mut text), &mut de).ok()?;
    de.end().ok()?;
    Some(text)
}

/// True when `input`'s body is read as JSON here: its `Content-Type` says
/// `json` and it is not blank, or it starts (after whitespace) with `{` or
/// `[`.
fn json_body(input: &Input<'_>) -> bool {
    let declared = input
        .content_type
        .is_some_and(|t| contains(&t.to_ascii_lowercase(), b"json"));
    // A byte order mark first: some servers skip it, `serde_json` does not.
    let body = input
        .body
        .strip_prefix(b"\xEF\xBB\xBF")
        .unwrap_or(input.body);
    (declared && !body.trim_ascii().is_empty())
        || matches!(body.trim_ascii_start().first(), Some(b'{' | b'['))
}

/// Why a step's JSON body refuses the capture (review th-9jz0fe): an object
/// key at any depth that is one of [`REDIRECT_FIELDS`], compared after
/// JSON's escapes and in any case (a JSON body is never cut); an object
/// that holds a key twice; or a body teapot cannot walk whole
/// ([`json_walk`]).
fn json_problem(input: &Input<'_>) -> Option<Unchecked> {
    if !json_body(input) {
        return None;
    }
    let Some(text) = json_walk(input.body) else {
        return Some(Unchecked::new(
            "JSON body",
            "teapot cannot read it whole (it does not parse, has bytes after its value, or passes the bounds a capture reads), so it cannot check it for a redirect field",
        ));
    };
    for key in &text.keys {
        match judge_name(key.as_bytes()) {
            Name::Other => {}
            n @ (Name::Encoded | Name::Control) => return Some(unjudged("JSON body", n)),
            Name::Redirect(name) => {
                return Some(Unchecked::field(
                    name,
                    "a redirect field in a JSON body is never cut out of the step",
                ));
            }
        }
    }
    text.duplicate.then(|| {
        Unchecked::new(
            "JSON body",
            "an object in it holds the same key twice, which readers disagree on",
        )
    })
}

/// The forms a text is searched in for a removed redirect value, prepared
/// once and tested against every value (reviews th-3k08yf, th-3p9mvf).
pub struct Prepared {
    /// Every form: the text's [`decoded_forms`] (as is, then up to three
    /// rounds of percent-decoding, `+` kept and as a space), and at the
    /// frontier of each the transformations still left: `+` as a space,
    /// and one more round of percent-decoding (`+` kept and as a space).
    forms: Vec<Vec<u8>>,
    /// True when one more round of percent-decoding still changes a form
    /// into one that is not among the forms: the text is encoded past what
    /// is read. A `+` alone never sets it (base64 is full of them).
    pub encoded: bool,
}

impl Prepared {
    /// `forms` (a text's [`decoded_forms`], or several texts' together) with
    /// their frontier added.
    pub fn new(forms: Vec<Vec<u8>>) -> Self {
        let known: HashSet<&[u8]> = forms.iter().map(Vec::as_slice).collect();
        let mut extra: Vec<Vec<u8>> = Vec::new();
        let mut encoded = false;
        for f in &forms {
            let once = teapot_core::redact::percent_decode(f, false);
            if once != *f && !known.contains(once.as_slice()) {
                encoded = true;
                extra.push(once);
            }
            if f.contains(&b'+') {
                let spaced: Vec<u8> = f
                    .iter()
                    .map(|&b| if b == b'+' { b' ' } else { b })
                    .collect();
                let both = teapot_core::redact::percent_decode(f, true);
                for more in [spaced, both] {
                    if !known.contains(more.as_slice()) {
                        extra.push(more);
                    }
                }
            }
        }
        let mut forms = forms;
        forms.extend(extra);
        Self { forms, encoded }
    }

    /// True when a form holds one of the matcher's values, all searched in
    /// one pass of each form (review th-3p9mvf).
    pub fn holds(&self, matcher: &Matcher) -> bool {
        count_work(1);
        count_scanned(self.forms.iter().map(Vec::len).sum());
        self.forms.iter().any(|f| matcher.found_in(f))
    }
}

/// The most bytes the checks of one capture may prepare and scan, all
/// together (review th-3p9mvf).
///
/// It covers the decoded forms of every text searched for a removed
/// redirect value (macro literals, JSON keys and strings, what the session
/// keeps), and the final leak check. Past it the capture is refused (`work
/// budget`), before the work is done.
pub const WORK_BUDGET: usize = 256 * 1024 * 1024;

/// The most bytes [`Prepared`] makes of each byte of a text: up to seven
/// [`decoded_forms`], and up to three more at the frontier of each.
pub const FORMS_PER_BYTE: usize = 28;

/// A capture's work budget ([`WORK_BUDGET`]), charged before each piece of
/// work; shared by its clones.
#[derive(Debug, Clone)]
pub struct Budget {
    left: Arc<AtomicUsize>,
}

/// The budget ran out: the work was not done.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OverBudget;

impl Budget {
    /// `limit` bytes.
    pub fn new(limit: usize) -> Self {
        Self {
            left: Arc::new(AtomicUsize::new(limit)),
        }
    }

    /// Takes `bytes` before the work they pay for; `Err` (nothing taken)
    /// when fewer are left.
    pub fn charge(&self, bytes: usize) -> Result<(), OverBudget> {
        self.left
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |l| l.checked_sub(bytes))
            .map(|_| ())
            .map_err(|_| OverBudget)
    }

    /// What is left.
    pub fn left(&self) -> usize {
        self.left.load(Ordering::SeqCst)
    }
}

/// The removed redirect values of a capture (4 bytes or more each), found
/// in one pass of a text by a multi-pattern automaton.
#[derive(Debug, Clone)]
pub enum Matcher {
    /// No value.
    Empty,
    /// The values' automaton.
    Values(aho_corasick::AhoCorasick),
    /// Values the automaton could not be built for: every text holds one
    /// (nothing is proved).
    Unbuilt,
}

impl Matcher {
    /// A matcher of `values` (empty ones left out).
    pub fn new(values: &[&[u8]]) -> Self {
        let values: Vec<&[u8]> = values.iter().copied().filter(|v| !v.is_empty()).collect();
        if values.is_empty() {
            return Self::Empty;
        }
        aho_corasick::AhoCorasick::new(&values).map_or(Self::Unbuilt, Self::Values)
    }

    /// True when there is no value.
    pub const fn is_empty(&self) -> bool {
        matches!(self, Self::Empty)
    }

    /// True when `text` holds one of the values.
    pub fn found_in(&self, text: &[u8]) -> bool {
        match self {
            Self::Empty => false,
            Self::Values(a) => a.is_match(text),
            Self::Unbuilt => true,
        }
    }
}

/// What a capture checks the session for: its removed redirect values and
/// its work budget (reviews th-mfkfi6, th-30yu3f, th-3p9mvf).
#[derive(Debug, Clone)]
pub struct RemovedCheck {
    pub matcher: Matcher,
    pub budget: Budget,
}

impl RemovedCheck {
    /// True when `text` holds a removed value in any [`Prepared`] form, or
    /// is encoded past them ([`text_holds`]); never when none was removed.
    ///
    /// # Errors
    ///
    /// [`OverBudget`] before the work, when the budget is spent.
    pub fn holds(&self, text: &[u8]) -> Result<bool, OverBudget> {
        text_holds(text, &self.matcher, &self.budget)
    }

    /// [`json_text_holds`]: JSON `text`, as is and key by key and string
    /// by string through its escapes.
    ///
    /// # Errors
    ///
    /// [`OverBudget`] before the work, when the budget is spent.
    pub fn holds_json(&self, text: &[u8]) -> Result<bool, OverBudget> {
        json_text_holds(text, self)
    }
}

/// True when `text` holds one of `matcher`'s values in any [`Prepared`]
/// form, or is encoded past them (reviews th-3k08yf, th-mfkfi6): what the
/// session keeps, a JSON key or string. Never when there is no value.
///
/// # Errors
///
/// [`OverBudget`], charged before the forms are made.
pub fn text_holds(text: &[u8], matcher: &Matcher, budget: &Budget) -> Result<bool, OverBudget> {
    if matcher.is_empty() {
        return Ok(false);
    }
    budget.charge(text.len().saturating_mul(FORMS_PER_BYTE))?;
    let prepared = Prepared::new(decoded_forms(text));
    Ok(prepared.encoded || prepared.holds(matcher))
}

/// Most distinct removed redirect values a capture searches for
/// (review th-3p9mvf); more refuse the capture.
pub const MAX_REMOVED: usize = 64;

/// Most bytes of distinct removed redirect values, all together.
pub const MAX_REMOVED_BYTES: usize = 64 * 1024;

#[cfg(test)]
thread_local! {
    /// Test-only: how many (value, prepared text) tests the redirect checks
    /// made on this thread.
    pub static WORK: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
fn count_work(n: usize) {
    WORK.with(|w| w.set(w.get() + n));
}

#[cfg(not(test))]
const fn count_work(_: usize) {}

#[cfg(test)]
thread_local! {
    /// Test-only: how many bytes of a `Content-Type` or part header block
    /// the charset reader stepped over on this thread (review th-27qsu6).
    pub static HEAD_STEPS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
fn count_head_steps(n: usize) {
    HEAD_STEPS.with(|w| w.set(w.get() + n));
}

#[cfg(not(test))]
const fn count_head_steps(_: usize) {}

#[cfg(test)]
thread_local! {
    /// Test-only: how many raw pairs, and removed offsets passed, the
    /// redirect removal stepped through on this thread (review th-jfo93b).
    pub static PAIRS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
fn count_pairs(n: usize) {
    PAIRS.with(|w| w.set(w.get() + n));
}

#[cfg(not(test))]
const fn count_pairs(_: usize) {}

#[cfg(test)]
thread_local! {
    /// Test-only: how many bytes of prepared forms the redirect checks
    /// scanned on this thread.
    pub static SCANNED: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
fn count_scanned(n: usize) {
    SCANNED.with(|w| w.set(w.get() + n));
}

#[cfg(not(test))]
const fn count_scanned(_: usize) {}

/// True when the JSON body of a kept step may hold one of `values` (removed
/// redirect values of 4 bytes or more) where the macro check does not read
/// it (review th-9jz0fe): a key or string ([`json_walk`], duplicates
/// included), read through JSON's escapes, whose forms ([`decoded_forms`],
/// the ones the macro check reads) hold one (`forms_hold`) or are still
/// encoded past them ([`Prepared`]); or a body read as JSON that
/// cannot be walked whole.
///
/// # Errors
///
/// [`OverBudget`], charged before the body is walked (its bytes) and before
/// each key or string is prepared.
pub fn json_holds(input: &Input<'_>, check: &RemovedCheck) -> Result<bool, OverBudget> {
    if check.matcher.is_empty() || !json_body(input) {
        return Ok(false);
    }
    check.budget.charge(input.body.len())?;
    let Some(text) = json_walk(input.body) else {
        return Ok(true);
    };
    for t in text.keys.iter().chain(&text.strings) {
        if check.holds(t.as_bytes())? {
            return Ok(true);
        }
    }
    Ok(false)
}

/// True when JSON text teapot persists (a session row column, a
/// declaration) may hold a removed value (bn-1yqm review th-3inyd0): the
/// text as it is, or any key or string in it read through JSON's escapes,
/// in every form the macro check reads; or text that cannot be walked
/// whole.
///
/// # Errors
///
/// [`OverBudget`], charged before the walk and each preparation.
pub fn json_text_holds(text: &[u8], check: &RemovedCheck) -> Result<bool, OverBudget> {
    if check.matcher.is_empty() {
        return Ok(false);
    }
    if check.holds(text)? {
        return Ok(true);
    }
    check.budget.charge(text.len())?;
    let Some(walked) = json_walk(text) else {
        return Ok(true);
    };
    for t in walked.keys.iter().chain(&walked.strings) {
        if check.holds(t.as_bytes())? {
            return Ok(true);
        }
    }
    Ok(false)
}
