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
    /// A payload after the point's captured value (bn-10kc): the captured
    /// bytes as they are, then the payload escaped as [`Mode::Payload`].
    After,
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
///
/// `raw` is raw payload mode (bn-1iab, [`super::Options::raw`]): a query,
/// form or multipart write skips the bn-26rd guards against a request
/// teapot's own readers find ambiguous (the `;` escape, the file name
/// refusals and escape, the read-again refusal). Every other check stays.
pub fn write(
    src: &Source<'_>,
    point: &Point,
    value: &[u8],
    mode: Mode,
    raw: bool,
) -> Result<Changes> {
    let mut changes = Changes::default();
    let escaped = match point.location {
        Location::Query => query(src, point, value, mode, raw, &mut changes)?,
        Location::Path => path(src, point, value, mode, &mut changes)?,
        Location::Form => form(src, point, value, mode, raw, &mut changes)?,
        Location::Json => json(src, point, value, &mut changes)?,
        Location::Xml => {
            whole_body(src)?;
            xml(src, point, value, &mut changes)?
        }
        Location::Multipart => {
            let analysis = whole_body(src)?;
            same_part(&analysis, point)?;
            multipart(src, point, value, raw, &mut changes)?
        }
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

/// The body analysed again before a splice (bn-26rd, review th-2wyel3):
/// refused unless the reader proves it whole, as it did when the points were
/// listed.
fn whole_body(src: &Source<'_>) -> Result<crate::shape::Analysis> {
    let read = crate::shape::body_analysis(&src.request.headers, src.body);
    let analysis = read.analysis;
    if analysis.truncated || read.doubtful {
        return Err(Refused::stale(
            "the body is not read whole (a cap, an ambiguity or a Content-Type that does not parse): no part of it is written",
        ));
    }
    Ok(analysis)
}

/// The part the point names is still where the point says: the same name and
/// occurrence read the same value range (a file point has none; its file
/// name is found by [`filename_range`]).
fn same_part(analysis: &crate::shape::Analysis, point: &Point) -> Result<()> {
    let Address::Name { name, occurrence } = &point.address else {
        return Err(Refused::stale("a multipart point without a name"));
    };
    let found = analysis.params.iter().find(|p| {
        p.location == crate::shape::Location::Multipart
            && p.name == *name
            && p.occurrence == *occurrence
    });
    match found {
        Some(p) if p.value_range == point.span => Ok(()),
        _ => Err(Refused::stale(
            "the part at the point is not the one the point was read from",
        )),
    }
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

/// `value` encoded for a query, form or path whose captured value bytes
/// are `captured`.
fn encode_url(captured: &[u8], value: &[u8], mode: Mode, also: &[u8]) -> (Vec<u8>, usize) {
    match mode {
        Mode::Payload => encode::minimal(value, also),
        Mode::Decoded => encode::full(value),
        Mode::After => {
            let (tail, escaped) = encode::minimal(value, also);
            encode::after_captured(captured, &tail, escaped)
        }
    }
}

fn query(
    src: &Source<'_>,
    point: &Point,
    value: &[u8],
    mode: Mode,
    raw: bool,
    changes: &mut Changes,
) -> Result<usize> {
    let line = line_of(src)?;
    let target = line.target.as_bytes();
    let layout = Layout::of(target);
    let (qs, qe) = layout
        .query
        .ok_or_else(|| Refused::stale("the request has no query"))?;
    let (start, end) = ranged(point, Part::Query, qs, qe)?;
    cut_pair(qe - qs, end - qs, crate::shape::MAX_QUERY, target.get(end))?;
    check_raw(&target[start..end], point)?;
    // bn-1iab: raw payload mode writes a `;` as it is.
    let also: &[u8] = if raw { b"&#" } else { b"&#;" };
    let (enc, escaped) = encode_url(&target[start..end], value, mode, also);
    let enc = with_equals(target, start, end, enc);
    let spliced = splice(target, start, end, &enc);
    // bn-26rd (review th-es91ee): the result is read again, and refused if
    // the query is cut or ambiguous (not in raw payload mode, bn-1iab).
    let edited = Layout::of(&spliced)
        .query
        .map_or(&[][..], |(s, e)| &spliced[s..e]);
    if !raw && crate::shape::query_cut(edited) {
        return Err(Refused::new(
            SkipReason::UnwritableBytes,
            "the query would not be read whole after this write (a size cap or a raw `;`)",
        ));
    }
    changes.line = Some(with_target(line, spliced));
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
    // bn-1ytd: a plain write replaces the captured bytes only, so it needs
    // the whole segment too, or the unseen suffix would stay in place.
    whole_segment(target, layout.path.1, (start, end), point)?;
    let (enc, escaped) = encode_url(&target[start..end], value, mode, b"?#");
    changes.line = Some(with_target(line, splice(target, start, end, &enc)));
    Ok(escaped)
}

/// bn-10kc (review cr-wbzw8t), bn-1ytd: a path write (appended or plain) keeps the captured
/// bytes `start..end` only when they are the whole segment and decode to
/// the point's value. Extraction reads at most `extract::MAX_PATH` bytes
/// of the path, so a segment that crosses that cut is a point holding only
/// its prefix: a tail written at the span's end would land inside the
/// segment, before bytes the value never saw (a cut inside `%2F` is worse:
/// the tail would complete the escape). So the span must end where the
/// segment does (`path_end` is the path's own end, before `?` or `#`):
/// at a `/`, at the end of the path, or at a `;jsessionid=` extraction
/// leaves out of every segment's value. Anything else is refused.
fn whole_segment(
    target: &[u8],
    path_end: usize,
    (start, end): (usize, usize),
    point: &Point,
) -> Result<()> {
    const SESSION: &[u8] = b";jsessionid=";
    let rest = target.get(end..path_end).unwrap_or_default();
    let at_end = rest.is_empty()
        || rest.first() == Some(&b'/')
        || rest
            .get(..SESSION.len())
            .is_some_and(|r| r.eq_ignore_ascii_case(SESSION));
    if !at_end {
        return Err(Refused::stale(
            "the point holds only the start of its path segment (the path is longer than \
             extraction reads): a payload after it would land inside the segment",
        ));
    }
    let decoded = crate::points::extract::path_decode(&target[start..end]);
    if String::from_utf8_lossy(&decoded) != point.value {
        return Err(Refused::stale(
            "the bytes at the point are not the point's value: its points are of another request",
        ));
    }
    Ok(())
}

/// bn-1ytd: a query or a form body is read up to `max` bytes, so over that
/// the last pair read is cut and holds only a prefix of its value. A write
/// there would replace the prefix and keep the unseen rest (and the edited
/// text, shorter, could pass the read-again check). `len` is the whole text,
/// `end` the span's end in it and `next` the byte after the span.
fn cut_pair(len: usize, end: usize, max: usize, next: Option<&u8>) -> Result<()> {
    if len > max && end >= max && next != Some(&b'&') {
        return Err(Refused::stale(
            "the point holds only the start of its value (the text is longer than extraction \
             reads): a write would leave the rest in place",
        ));
    }
    Ok(())
}

fn form(
    src: &Source<'_>,
    point: &Point,
    value: &[u8],
    mode: Mode,
    raw: bool,
    changes: &mut Changes,
) -> Result<usize> {
    let (start, end) = ranged(point, Part::Body, 0, src.body.len())?;
    cut_pair(
        src.body.len(),
        end,
        crate::shape::MAX_BODY,
        src.body.get(end),
    )?;
    check_raw(&src.body[start..end], point)?;
    // bn-1iab: raw payload mode writes a `;` as it is.
    let also: &[u8] = if raw { b"&" } else { b"&;" };
    let (enc, escaped) = encode_url(&src.body[start..end], value, mode, also);
    let enc = with_equals(src.body, start, end, enc);
    let spliced = splice(src.body, start, end, &enc);
    // bn-26rd (review th-es91ee): the form is read again, and refused if it
    // is cut or ambiguous (not in raw payload mode, bn-1iab).
    let read = crate::shape::body_analysis(&src.request.headers, &spliced);
    if !raw && (read.analysis.truncated || read.doubtful) {
        return Err(Refused::new(
            SkipReason::UnwritableBytes,
            "the form would not be read whole after this write (a size cap or a raw `;`)",
        ));
    }
    changes.body = Some(spliced);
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

/// The XML leaf paths of `body`, when the reader proves the document whole.
fn xml_whole(body: &[u8]) -> Option<Vec<crate::points::xml::Leaf>> {
    let read = crate::points::xml::read(body, crate::points::MAX_POINTS);
    read.stop.is_none().then_some(read.leaves)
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
    // bn-26rd (review th-2mfpw1): the body is read as XML again, whole, and
    // the point's path must own exactly this span.
    let Address::Xml { path } = &point.address else {
        return Err(Refused::stale("an XML point without an XML path"));
    };
    if !crate::points::extract::xml_body(&content_types(src), src.body) {
        return Err(Refused::stale("the body is no longer read as XML"));
    }
    let before = xml_whole(src.body)
        .ok_or_else(|| Refused::stale("the body is not well-formed XML read whole"))?;
    if !before
        .iter()
        .any(|l| l.path == *path && l.span == Some((start, end)))
    {
        return Err(Refused::stale(
            "the path no longer owns this span of the body",
        ));
    }
    let (bytes, escaped) = encode::xml_text(text);
    let edited = splice(src.body, start, end, &bytes);
    // The result must read whole, with the same leaf paths.
    let paths = |leaves: &[crate::points::xml::Leaf]| -> Vec<String> {
        leaves.iter().map(|l| l.path.clone()).collect()
    };
    let same = xml_whole(&edited).is_some_and(|after| paths(&after) == paths(&before));
    // And not as a body that is no longer text (a NUL is another encoding).
    let readable = {
        let read = crate::shape::body_analysis(&src.request.headers, &edited);
        !read.doubtful && !read.analysis.truncated
    };
    if !same || !readable {
        return Err(Refused::new(
            SkipReason::UnwritableBytes,
            "the payload would leave a body that does not read as the same XML",
        ));
    }
    changes.body = Some(edited);
    Ok(escaped)
}

/// The multipart boundary of the request, found as the reader found it
/// (`shape::multipart_boundary`): from the `Content-Type`, or from the body
/// when that header cannot be parsed. Reading only the header missed a
/// sniffed boundary, so a payload holding it went in and ended the part
/// (bn-21ea).
fn boundary(src: &Source<'_>) -> Option<String> {
    multipart_boundary(&content_types(src), src.body)
}

/// Every `Content-Type` field of the request.
fn content_types<'a>(src: &'a Source<'_>) -> Vec<&'a [u8]> {
    src.request.headers.get_all(b"content-type").collect()
}

/// `edited` when the reader still reads it as multipart with `boundary`.
/// With a declared boundary that always holds; with one sniffed from the
/// body (the `Content-Type` did not parse), the bytes written decide it: a
/// NUL or bytes that are not UTF-8 make `core::sniff` call the body binary,
/// and every part's point would be gone (bn-21ea).
fn still_multipart(
    src: &Source<'_>,
    boundary: Option<&str>,
    edited: Vec<u8>,
    raw: bool,
) -> Result<Vec<u8>> {
    // bn-26rd (review th-s9c2x4): and the body must still read whole, unless
    // raw payload mode asked for an ambiguous body (bn-1iab). The boundary
    // must hold in either mode.
    let read = crate::shape::body_analysis(&src.request.headers, &edited);
    let whole = raw || (!read.analysis.truncated && !read.doubtful);
    if multipart_boundary(&content_types(src), &edited).as_deref() == boundary && whole {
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
    raw: bool,
    changes: &mut Changes,
) -> Result<usize> {
    let boundary = boundary(src);
    if point.file {
        return file_name(src, point, value, boundary.as_deref(), raw, changes);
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
    changes.body = Some(still_multipart(src, boundary.as_deref(), edited, raw)?);
    Ok(0)
}

/// Most parts looked through when finding a file part.
const MAX_PARTS: usize = 2048;

/// The byte range inside the quotes of the `filename` of the `occurrence`-th
/// part named `name`, found the way `shape::params::multipart` walks parts:
/// by the one strict reader (`crate::multipart`, bn-26rd). A false boundary
/// token or a forged part header inside an earlier value is content there,
/// so it is content here and cannot be the target. A part whose headers the
/// reader cannot prove is not guessed at: no range, and the edit is
/// refused.
fn filename_range(
    body: &[u8],
    boundary: &str,
    name: &str,
    occurrence: usize,
) -> Option<(usize, usize)> {
    use crate::multipart::{disposition, disposition_fields, frame, split_head};
    let framed = frame(body, boundary, MAX_PARTS);
    if !framed.whole() {
        return None;
    }
    let mut seen = 0;
    for part in &framed.parts {
        let bytes = &body[part.start..part.end];
        let (head, _) = split_head(bytes).ok()?;
        let Some((offset, value)) = disposition(head).ok()? else {
            continue;
        };
        let fields = disposition_fields(value, 4 * MAX_NAME);
        if fields.doubtful() {
            return None;
        }
        let matches = fields.get("name").is_some_and(|f| {
            !f.value.is_empty()
                && String::from_utf8_lossy(f.value.get(..MAX_NAME).unwrap_or(&f.value)) == name
        });
        if !matches {
            continue;
        }
        if seen == occurrence {
            let file = fields.get("filename")?;
            let base = part.start + offset;
            return file
                .quoted
                .then_some((base + file.range.0, base + file.range.1));
        }
        seen += 1;
    }
    None
}

fn file_name(
    src: &Source<'_>,
    point: &Point,
    value: &[u8],
    boundary: Option<&str>,
    raw: bool,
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
    // A quote or backslash would need an escape, and parsers read an escape
    // differently (th-3ib4u6): the reader treats the result as ambiguous.
    // Raw payload mode (bn-1iab) writes them, and the bytes below, as they
    // are: that is the test.
    if !raw && value.iter().any(|b| matches!(b, b'"' | b'\\')) {
        return Err(Refused::new(
            SkipReason::UnwritableBytes,
            "a file name with a quote or a backslash needs an escape that parsers read differently",
        ));
    }
    // bn-26rd (review th-s9c2x4): the reader takes only printable ASCII in a
    // part header, and a `'` or `;` in a value is ambiguous to it.
    if !raw
        && value
            .iter()
            .any(|b| !(0x20..=0x7e).contains(b) || matches!(b, b'\'' | b';'))
    {
        return Err(Refused::new(
            SkipReason::UnwritableBytes,
            "a file name holds only printable ASCII without ' or ; (another reader may split it)",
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
    let (bytes, escaped) = if raw {
        (value.to_vec(), 0)
    } else {
        encode::quoted(value)
    };
    let edited = splice(src.body, start, end, &bytes);
    changes.body = Some(still_multipart(src, boundary, edited, raw)?);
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
        let fields = crate::multipart::disposition_fields(raw, 1024);
        let file = fields.get("filename");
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
