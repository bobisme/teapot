//! Writing a value at a point of the request itself: where the bytes are,
//! what is spliced, what is escaped. A nested point reaches this through
//! [`super::nested`]'s rewrite, which gives the outermost point's new value.
//!
//! Every function works on the original request and returns what changed;
//! nothing is half applied and the request given is never touched.

use std::borrow::Cow;

use memchr::memmem;

use super::{SkipReason, Source, WriteNote, encode};
use crate::edit::MAX_BODY_BYTES;
use crate::edit::json_path;
use crate::flow::{Headers, RequestLine, WireBytes};
use crate::points::{Address, Location, MAX_POINT_VALUE, Part, Point};
use crate::shape::{MAX_NAME, multipart_boundary};
use crate::sniff::pretty::percent_decode;

/// How a value is written into a location that percent-encodes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// A payload: escape the bytes the syntax cannot carry, nothing else.
    Payload,
    /// Decoded text (what a nested rewrite gives for the outermost point):
    /// percent-encode all but the unreserved characters.
    Decoded,
}

/// What a write changed.
#[derive(Debug, Default)]
pub struct Changes {
    /// The new request line, when the target changed.
    pub line: Option<RequestLine>,
    /// The new headers, when they changed.
    pub headers: Option<Headers>,
    /// The new (decoded) body, when it changed.
    pub body: Option<Vec<u8>>,
    /// What the report says.
    pub notes: Vec<WriteNote>,
}

/// Why a write was refused, with words for people.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refused {
    /// The code.
    pub reason: SkipReason,
    /// What exactly (never a value).
    pub detail: String,
}

impl Refused {
    pub fn new(reason: SkipReason, detail: impl Into<String>) -> Self {
        Self {
            reason,
            detail: detail.into(),
        }
    }

    fn stale(detail: &str) -> Self {
        Self::new(SkipReason::StalePoint, detail)
    }
}

type Result<T> = std::result::Result<T, Refused>;

/// Writes `value` at `point` (a point of the request itself).
pub fn write(src: &Source<'_>, point: &Point, value: &[u8], mode: Mode) -> Result<Changes> {
    let mut changes = Changes::default();
    let escaped = match point.location {
        Location::Query => query(src, point, value, mode, &mut changes)?,
        Location::Path => path(src, point, value, mode, &mut changes)?,
        Location::Form => form(src, point, value, mode, &mut changes)?,
        Location::Json => json(src, point, value, &mut changes)?,
        Location::Xml => xml(src, point, value, &mut changes)?,
        Location::Multipart => multipart(src, point, value, &mut changes)?,
        Location::Cookie => cookie(src, point, value, &mut changes)?,
        Location::Header => header(src, point, value, &mut changes)?,
        Location::Nested => {
            return Err(Refused::stale(
                "a nested point is written through its outermost point",
            ));
        }
    };
    if escaped > 0 {
        changes.notes.push(WriteNote::Escaped { bytes: escaped });
    }
    if let Some(body) = &changes.body
        && body.len() > MAX_BODY_BYTES
    {
        return Err(Refused::new(
            SkipReason::ResultTooLarge,
            format!(
                "the edited body would be {} bytes (limit {MAX_BODY_BYTES})",
                body.len()
            ),
        ));
    }
    Ok(changes)
}

/// `bytes` with `start..end` replaced by `with`.
fn splice(bytes: &[u8], start: usize, end: usize, with: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len() - (end - start) + with.len());
    out.extend_from_slice(&bytes[..start]);
    out.extend_from_slice(with);
    out.extend_from_slice(&bytes[end..]);
    out
}

/// The range of the point's span in `bytes`, offset by `base`, checked.
fn ranged(point: &Point, part: Part, base: usize, limit: usize) -> Result<(usize, usize)> {
    let span = point
        .span
        .filter(|s| s.part == part)
        .ok_or_else(|| Refused::stale("the point has no position in this request"))?;
    let (start, end) = (base.checked_add(span.start), base.checked_add(span.end));
    match (start, end) {
        (Some(s), Some(e)) if s <= e && e <= limit => Ok((s, e)),
        _ => Err(Refused::stale(
            "the point is outside this request: its points are of another request",
        )),
    }
}

/// Where the path and query are in a request target: the same cut as
/// `shape::Input::new` makes (a test checks they agree).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Layout {
    /// The path: start and end.
    pub path: (usize, usize),
    /// The query without its `?`: start and end.
    pub query: Option<(usize, usize)>,
}

impl Layout {
    /// Reads `target`: an absolute-form target's scheme and authority and
    /// any `#fragment` are left out.
    #[must_use]
    pub fn of(target: &[u8]) -> Self {
        let mut start = 0;
        for scheme in [&b"http://"[..], b"https://"] {
            if target.len() >= scheme.len() && target[..scheme.len()].eq_ignore_ascii_case(scheme) {
                let after = &target[scheme.len()..];
                let end = after
                    .iter()
                    .position(|&b| matches!(b, b'/' | b'?' | b'#'))
                    .unwrap_or(after.len());
                start = scheme.len() + end;
                break;
            }
        }
        let limit = target[start..]
            .iter()
            .position(|&b| b == b'#')
            .map_or(target.len(), |h| start + h);
        let question = target[start..limit].iter().position(|&b| b == b'?');
        Self {
            path: (start, question.map_or(limit, |q| start + q)),
            query: question.map(|q| (start + q + 1, limit)),
        }
    }
}

fn line_of<'a>(src: &'a Source<'_>) -> Result<&'a RequestLine> {
    src.request.line.as_ref().ok_or_else(|| {
        Refused::new(
            SkipReason::NoRequestLine,
            "the request line did not parse, so there is no target to edit",
        )
    })
}

fn with_target(line: &RequestLine, target: Vec<u8>) -> RequestLine {
    let mut line = line.clone();
    line.target = WireBytes(target);
    line
}

/// Checks the raw bytes at a query or form span still decode to the point's
/// value (when the value was not cut), so a point of another request is
/// refused instead of writing at a wrong place.
fn check_raw(raw: &[u8], point: &Point) -> Result<()> {
    if point.value.len() + 4 >= MAX_POINT_VALUE {
        return Ok(());
    }
    if percent_decode(&String::from_utf8_lossy(raw)) == point.value {
        Ok(())
    } else {
        Err(Refused::stale(
            "the bytes at the point are not the point's value: its points are of another request",
        ))
    }
}

fn encode_url(value: &[u8], mode: Mode, also: &[u8]) -> (Vec<u8>, usize) {
    match mode {
        Mode::Payload => encode::minimal(value, also),
        Mode::Decoded => encode::full(value),
    }
}

fn query(
    src: &Source<'_>,
    point: &Point,
    value: &[u8],
    mode: Mode,
    changes: &mut Changes,
) -> Result<usize> {
    let line = line_of(src)?;
    let target = line.target.as_bytes();
    let layout = Layout::of(target);
    let (qs, qe) = layout
        .query
        .ok_or_else(|| Refused::stale("the request has no query"))?;
    let (start, end) = ranged(point, Part::Query, qs, qe)?;
    check_raw(&target[start..end], point)?;
    let (enc, escaped) = encode_url(value, mode, b"&#");
    let enc = with_equals(target, start, end, enc);
    changes.line = Some(with_target(line, splice(target, start, end, &enc)));
    Ok(escaped)
}

/// A pair written with no `=` (`?flag`, `a&b`) has an empty value range at
/// the end of its name: a value spliced there needs the `=` first, or it
/// would be part of the name (and the point's id would change). Found by the
/// bn-2iui properties.
fn with_equals(bytes: &[u8], start: usize, end: usize, mut enc: Vec<u8>) -> Vec<u8> {
    if start == end && start > 0 && bytes.get(start - 1) != Some(&b'=') {
        enc.insert(0, b'=');
    }
    enc
}

fn path(
    src: &Source<'_>,
    point: &Point,
    value: &[u8],
    mode: Mode,
    changes: &mut Changes,
) -> Result<usize> {
    let line = line_of(src)?;
    let target = line.target.as_bytes();
    let layout = Layout::of(target);
    let (start, end) = ranged(point, Part::Path, layout.path.0, layout.path.1)?;
    let (enc, escaped) = encode_url(value, mode, b"?#");
    changes.line = Some(with_target(line, splice(target, start, end, &enc)));
    Ok(escaped)
}

fn form(
    src: &Source<'_>,
    point: &Point,
    value: &[u8],
    mode: Mode,
    changes: &mut Changes,
) -> Result<usize> {
    let (start, end) = ranged(point, Part::Body, 0, src.body.len())?;
    check_raw(&src.body[start..end], point)?;
    let (enc, escaped) = encode_url(value, mode, b"&");
    let enc = with_equals(src.body, start, end, enc);
    changes.body = Some(splice(src.body, start, end, &enc));
    Ok(escaped)
}

/// A JSON number, `true`, `false` or `null` written exactly, with no space
/// around it.
fn json_scalar(text: &str) -> bool {
    text.trim() == text
        && matches!(
            serde_json::from_str::<serde_json::Value>(text),
            Ok(serde_json::Value::Number(_) | serde_json::Value::Bool(_) | serde_json::Value::Null)
        )
}

fn json(src: &Source<'_>, point: &Point, value: &[u8], changes: &mut Changes) -> Result<usize> {
    let Address::Json { path } = &point.address else {
        return Err(Refused::stale("a JSON point without a JSON path"));
    };
    let text = std::str::from_utf8(value).map_err(|_| {
        Refused::new(
            SkipReason::PayloadNotUtf8,
            "a JSON value is text: a payload that is not UTF-8 cannot be written there",
        )
    })?;
    let span = json_path::locate(src.body, path)
        .map_err(|_| Refused::stale("the body no longer has this JSON path"))?;
    let was_string = src.body.get(span.start) == Some(&b'"');
    let (bytes, escaped) = if was_string {
        encode::json_string(text)
    } else if json_scalar(text) {
        (text.as_bytes().to_vec(), 0)
    } else {
        changes.notes.push(WriteNote::JsonString);
        encode::json_string(text)
    };
    changes.body = Some(splice(src.body, span.start, span.end, &bytes));
    Ok(escaped)
}

fn xml(src: &Source<'_>, point: &Point, value: &[u8], changes: &mut Changes) -> Result<usize> {
    let text = std::str::from_utf8(value).map_err(|_| {
        Refused::new(
            SkipReason::PayloadNotUtf8,
            "XML text: a payload that is not UTF-8 cannot be written there",
        )
    })?;
    let Ok((start, end)) = ranged(point, Part::Body, 0, src.body.len()) else {
        return Err(if point.span.is_none() {
            Refused::new(
                SkipReason::NoPlace,
                "an empty element written `<a/>` has no content to replace",
            )
        } else {
            Refused::stale("the point is outside this body")
        });
    };
    let (bytes, escaped) = encode::xml_text(text);
    changes.body = Some(splice(src.body, start, end, &bytes));
    Ok(escaped)
}

/// The multipart boundary of the request, found as the reader found it
/// (`shape::multipart_boundary`): from the `Content-Type`, or from the body
/// when that header cannot be parsed. Reading only the header missed a
/// sniffed boundary, so a payload holding it went in and ended the part
/// (bn-21ea).
fn boundary(src: &Source<'_>) -> Option<String> {
    multipart_boundary(src.request.headers.get(b"content-type"), src.body)
}

/// `edited` when the reader still reads it as multipart with `boundary`.
/// With a declared boundary that always holds; with one sniffed from the
/// body (the `Content-Type` did not parse), the bytes written decide it: a
/// NUL or bytes that are not UTF-8 make `core::sniff` call the body binary,
/// and every part's point would be gone (bn-21ea).
fn still_multipart(src: &Source<'_>, boundary: Option<&str>, edited: Vec<u8>) -> Result<Vec<u8>> {
    let content_type = src.request.headers.get(b"content-type");
    if multipart_boundary(content_type, &edited).as_deref() == boundary {
        return Ok(edited);
    }
    Err(Refused::new(
        SkipReason::BreaksFraming,
        "the multipart boundary is read from the body, and the payload would stop it reading as multipart",
    ))
}

fn multipart(
    src: &Source<'_>,
    point: &Point,
    value: &[u8],
    changes: &mut Changes,
) -> Result<usize> {
    let boundary = boundary(src);
    if point.file {
        return file_name(src, point, value, boundary.as_deref(), changes);
    }
    let (start, end) = ranged(point, Part::Body, 0, src.body.len())?;
    if let Some(boundary) = &boundary {
        let delimiter = [b"--", boundary.as_bytes()].concat();
        if memmem::find(value, &delimiter).is_some() {
            return Err(Refused::new(
                SkipReason::BreaksFraming,
                "the payload contains the multipart boundary and would end the part",
            ));
        }
    }
    let edited = splice(src.body, start, end, value);
    changes.body = Some(still_multipart(src, boundary.as_deref(), edited)?);
    Ok(0)
}

/// One `key=value` of a `Content-Disposition`, with the range of the value
/// inside its quotes.
struct Field {
    key: String,
    value: Vec<u8>,
    range: (usize, usize),
    quoted: bool,
}

/// The fields of a `Content-Disposition` value, by the inventory's rules
/// (`shape::params`): lower-case keys, a backslash escapes the next byte in
/// quotes, at most 16.
fn disposition_fields(raw: &[u8]) -> Vec<Field> {
    let len = raw.len();
    let mut out = Vec::new();
    let mut i = 0;
    while i < len && out.len() < 16 {
        let key_start = i;
        while i < len && raw[i] != b'=' && raw[i] != b';' {
            i += 1;
        }
        let key = String::from_utf8_lossy(raw[key_start..i].trim_ascii()).to_lowercase();
        let mut value = Vec::new();
        let (mut vs, mut ve, mut quoted) = (i, i, false);
        if raw.get(i) == Some(&b'=') {
            i += 1;
            while raw.get(i) == Some(&b' ') {
                i += 1;
            }
            if raw.get(i) == Some(&b'"') {
                i += 1;
                vs = i;
                quoted = true;
                while i < len && raw[i] != b'"' {
                    if raw[i] == b'\\' {
                        if let Some(&c) = raw.get(i + 1) {
                            value.push(c);
                        }
                        i += 2;
                    } else {
                        value.push(raw[i]);
                        i += 1;
                    }
                }
                i = i.min(len);
                ve = i;
                if raw.get(i) == Some(&b'"') {
                    i += 1;
                }
                while i < len && raw[i] != b';' {
                    i += 1;
                }
            } else {
                vs = i;
                while i < len && raw[i] != b';' {
                    value.push(raw[i]);
                    i += 1;
                }
                ve = i;
            }
        }
        if !key.is_empty() {
            out.push(Field {
                key,
                value,
                range: (vs, ve),
                quoted,
            });
        }
        i += 1;
    }
    out
}

/// Most parts looked through when finding a file part.
const MAX_PARTS: usize = 2048;

/// The byte range inside the quotes of the `filename` of the `occurrence`-th
/// part named `name`, found the way `shape::params::multipart` walks parts.
fn filename_range(
    body: &[u8],
    boundary: &str,
    name: &str,
    occurrence: usize,
) -> Option<(usize, usize)> {
    let delimiter = [b"--", boundary.as_bytes()].concat();
    let finder = memmem::Finder::new(&delimiter);
    let mut at = finder.find(body)?;
    let mut seen = 0;
    for _ in 0..MAX_PARTS {
        let after = at + delimiter.len();
        if body.get(after..after + 2) == Some(b"--") {
            return None;
        }
        let start = after + memchr::memchr(b'\n', &body[after..])? + 1;
        let next = finder.find(&body[start..]).map(|n| start + n);
        let part = &body[start..next.unwrap_or(body.len())];
        let head_end = memmem::find(part, b"\r\n\r\n").or_else(|| memmem::find(part, b"\n\n"));
        if let Some(head_end) = head_end {
            let head = &part[..head_end];
            let mut line_at = 0;
            for line in head.split(|&b| b == b'\n') {
                let this = line_at;
                line_at += line.len() + 1;
                let lead = line.len() - line.trim_ascii_start().len();
                let line = line.trim_ascii();
                let Some(colon) = line.iter().position(|&b| b == b':') else {
                    continue;
                };
                if !line[..colon]
                    .trim_ascii()
                    .eq_ignore_ascii_case(b"content-disposition")
                {
                    continue;
                }
                let base = start + this + lead + colon + 1;
                let fields = disposition_fields(&line[colon + 1..]);
                let part_name = fields.iter().find(|f| f.key == "name");
                let matches = part_name.is_some_and(|f| {
                    !f.value.is_empty()
                        && String::from_utf8_lossy(f.value.get(..MAX_NAME).unwrap_or(&f.value))
                            == name
                });
                if matches {
                    if seen == occurrence {
                        let file = fields.iter().find(|f| f.key == "filename")?;
                        return file
                            .quoted
                            .then_some((base + file.range.0, base + file.range.1));
                    }
                    seen += 1;
                }
                break;
            }
        }
        at = next?;
    }
    None
}

fn file_name(
    src: &Source<'_>,
    point: &Point,
    value: &[u8],
    boundary: Option<&str>,
    changes: &mut Changes,
) -> Result<usize> {
    let Address::Name { name, occurrence } = &point.address else {
        return Err(Refused::stale("a multipart point without a name"));
    };
    if encode::has_line_break(value) {
        return Err(Refused::new(
            SkipReason::UnwritableBytes,
            "a file name cannot carry CR, LF or NUL",
        ));
    }
    // The reader finds a delimiter anywhere in the body, so a file name
    // holding one ends the part as a value would (found by the bn-2iui
    // properties: the parts after it were lost).
    if let Some(boundary) = boundary {
        let delimiter = [b"--", boundary.as_bytes()].concat();
        if memmem::find(value, &delimiter).is_some() {
            return Err(Refused::new(
                SkipReason::BreaksFraming,
                "the file name contains the multipart boundary and would end the part",
            ));
        }
    }
    let (start, end) = boundary
        .and_then(|b| filename_range(src.body, b, name, *occurrence))
        .ok_or_else(|| Refused::stale("this body has no such file part"))?;
    let (bytes, escaped) = encode::quoted(value);
    let edited = splice(src.body, start, end, &bytes);
    changes.body = Some(still_multipart(src, boundary, edited)?);
    Ok(escaped)
}

/// Where the value of the `occurrence`-th cookie named `name` is in the
/// request's `Cookie` fields, read by the inventory's rules: split on `;`,
/// the first `=` splits name and value, both trimmed, an empty name skipped.
struct CookieAt {
    /// Which header (index in the list).
    header: usize,
    /// The value, or where it goes when the pair has no `=`.
    range: (usize, usize),
    /// The pair had no `=`: write `=` first.
    needs_eq: bool,
}

fn find_cookie(headers: &Headers, name: &str, occurrence: usize) -> Option<CookieAt> {
    let mut seen = 0;
    for (index, header) in headers.iter().enumerate() {
        if !header.is(b"cookie") {
            continue;
        }
        let field = header.value();
        let mut offset = 0;
        for pair in field.split(|&b| b == b';') {
            let pair_start = offset;
            offset += pair.len() + 1;
            let lead = pair.len() - pair.trim_ascii_start().len();
            let trimmed = pair.trim_ascii();
            let eq = trimmed.iter().position(|&b| b == b'=');
            let (raw_name, raw_value) =
                eq.map_or((trimmed, &b""[..]), |e| (&trimmed[..e], &trimmed[e + 1..]));
            let raw_name = raw_name.trim_ascii();
            if raw_name.is_empty() {
                continue;
            }
            let cut = raw_name.get(..MAX_NAME).unwrap_or(raw_name);
            if String::from_utf8_lossy(cut) != name {
                continue;
            }
            if seen < occurrence {
                seen += 1;
                continue;
            }
            let base = pair_start + lead;
            let inner_lead = raw_value.len() - raw_value.trim_ascii_start().len();
            let (range, needs_eq) = eq.map_or_else(
                || {
                    let end = base + trimmed.len();
                    ((end, end), true)
                },
                |e| {
                    let start = base + e + 1 + inner_lead;
                    ((start, start + raw_value.trim_ascii().len()), false)
                },
            );
            return Some(CookieAt {
                header: index,
                range,
                needs_eq,
            });
        }
    }
    None
}

fn cookie(src: &Source<'_>, point: &Point, value: &[u8], changes: &mut Changes) -> Result<usize> {
    let Address::Name { name, occurrence } = &point.address else {
        return Err(Refused::stale("a cookie point without a name"));
    };
    if encode::has_line_break(value) {
        return Err(Refused::new(
            SkipReason::UnwritableBytes,
            "a cookie value cannot carry CR, LF or NUL",
        ));
    }
    let at = find_cookie(&src.request.headers, name, *occurrence)
        .ok_or_else(|| Refused::stale("the request has no such cookie"))?;
    let mut headers = src.request.headers.clone();
    let field = headers
        .get_mut(at.header)
        .ok_or_else(|| Refused::stale("the Cookie header is gone"))?;
    let (bytes, escaped) = encode::cookie_value(value);
    let mut with = Vec::with_capacity(bytes.len() + 1);
    if at.needs_eq {
        with.push(b'=');
    }
    with.extend_from_slice(&bytes);
    let new = splice(field.value(), at.range.0, at.range.1, &with);
    field.set_value(new);
    changes.headers = Some(headers);
    Ok(escaped)
}

/// `x-forwarded-for` as `X-Forwarded-For`, for a header a write adds.
fn title_case(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    let mut upper = true;
    for c in name.chars() {
        out.push(if upper { c.to_ascii_uppercase() } else { c });
        upper = c == '-';
    }
    out
}

/// An RFC 9110 token: what a header name is.
fn token(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
}

fn header(src: &Source<'_>, point: &Point, value: &[u8], changes: &mut Changes) -> Result<usize> {
    let Address::Name { name, occurrence } = &point.address else {
        return Err(Refused::stale("a header point without a name"));
    };
    if encode::has_line_break(value) {
        return Err(Refused::new(
            SkipReason::UnwritableBytes,
            "a header value cannot carry CR, LF or NUL: a raw send writes those",
        ));
    }
    let mut headers: Cow<'_, Headers> = Cow::Borrowed(&src.request.headers);
    let index = src
        .request
        .headers
        .iter()
        .enumerate()
        .filter(|(_, h)| h.is(name.as_bytes()))
        .nth(*occurrence)
        .map(|(i, _)| i);
    match index {
        Some(i) => {
            if let Some(field) = headers.to_mut().get_mut(i) {
                field.set_value(value.to_vec());
            }
        }
        None if !point.present && *occurrence == 0 => {
            if !token(name) {
                return Err(Refused::new(
                    SkipReason::UnwritableBytes,
                    "the configured header name is not a valid header name",
                ));
            }
            headers.to_mut().push(title_case(name), value.to_vec());
            changes.notes.push(WriteNote::HeaderAdded);
        }
        None => return Err(Refused::stale("the request has no such header")),
    }
    changes.headers = Some(headers.into_owned());
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cookie_pairs_are_found_by_name_and_occurrence() {
        let mut headers = Headers::new();
        headers.push("Cookie", "a=1; b = 2 ;a=3; ;c");
        headers.push("Cookie", "b=4");
        let value = |name: &str, occ: usize| {
            find_cookie(&headers, name, occ).map(|at| {
                let field = headers.iter().nth(at.header).map(|h| h.value().to_vec());
                let field = field.unwrap_or_default();
                (
                    String::from_utf8_lossy(&field[at.range.0..at.range.1]).into_owned(),
                    at.needs_eq,
                )
            })
        };
        assert_eq!(value("a", 0), Some(("1".into(), false)));
        assert_eq!(value("a", 1), Some(("3".into(), false)));
        assert_eq!(value("b", 0), Some(("2".into(), false)));
        assert_eq!(value("b", 1), Some(("4".into(), false)));
        assert_eq!(value("c", 0), Some((String::new(), true)));
        assert_eq!(value("a", 2), None);
    }

    #[test]
    fn disposition_ranges_cover_the_quoted_value() {
        let raw = br#" form-data; name="a"; filename="b\"c.txt""#;
        let fields = disposition_fields(raw);
        let file = fields.iter().find(|f| f.key == "filename");
        let Some(file) = file else {
            panic!("no filename");
        };
        assert_eq!(file.value, b"b\"c.txt");
        assert_eq!(&raw[file.range.0..file.range.1], br#"b\"c.txt"#);
    }

    #[test]
    fn header_names_are_title_cased_when_added() {
        assert_eq!(title_case("x-forwarded-for"), "X-Forwarded-For");
    }
}
