//! Extraction: the inventory's parameters turned into points, plus path
//! segments, configured headers, cookies with whole values, and XML leaves
//! (module doc of [`super`]).

use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value;

use super::xml;
use super::{
    AMBIENT_HEADERS, Address, Extraction, Location, MAX_HEADER_NAMES, MAX_POINT_VALUE, MAX_POINTS,
    Note, Options, Part, Parts, Point, PointClass, ValueRange,
};
use crate::codec::serialize::host_rewrite;
use crate::edit::json_path::{JsonPath, Segment};
use crate::flow::Headers;
use crate::shape::{self, Input, MAX_BODY, MAX_NAME, MAX_PARAMS, MAX_QUERY, Param};
use crate::sniff::pretty::percent_decode;
use crate::sniff::{Kind, Readable, readable_body, sniff};

/// Most path bytes read: the inventory's limit (`shape::path::MAX_PATH`,
/// private there; a test checks the two agree).
pub const MAX_PATH: usize = 8 * 1024;

/// Most path segments that are points: the inventory's template keeps this
/// many (`shape::path::MAX_SEGMENTS`).
pub const MAX_SEGMENTS: usize = 32;

/// The points so far and the notes.
struct Out {
    points: Vec<Point>,
    notes: BTreeSet<Note>,
    cut: bool,
}

impl Out {
    /// False once the cap is reached (and noted).
    fn room(&mut self) -> bool {
        let room = self.points.len() < MAX_POINTS;
        if !room {
            self.notes.insert(Note::Cap);
        }
        room
    }

    fn push(&mut self, point: Point) {
        if self.room() {
            self.points.push(point);
        }
    }
}

/// Cuts `text` to [`MAX_POINT_VALUE`] bytes on a character boundary,
/// setting `cut` when it did.
pub fn cap(mut text: String, cut: &mut bool) -> String {
    if text.len() > MAX_POINT_VALUE {
        *cut = true;
        let mut end = MAX_POINT_VALUE;
        while !text.is_char_boundary(end) {
            end -= 1;
        }
        text.truncate(end);
    }
    text
}

/// At most `max` bytes of `bytes`.
fn head(bytes: &[u8], max: usize) -> &[u8] {
    bytes.get(..max).unwrap_or(bytes)
}

pub fn run(parts: &Parts<'_>, options: &Options) -> Extraction {
    // Scheme, host and port only feed the shape key, which points do not use.
    let input = Input::new(parts.method, "http", "", 0, parts.target)
        .with_headers(parts.headers)
        .with_body(parts.body);
    let analysis = shape::analyze(&input);
    let mut out = Out {
        points: Vec::new(),
        notes: BTreeSet::new(),
        cut: false,
    };
    if analysis.params.len() >= MAX_PARAMS {
        out.notes.insert(Note::InventoryCap);
    }
    if input.query.is_some_and(|q| q.len() > MAX_QUERY) {
        out.notes.insert(Note::QueryTooLarge);
    }
    path(&mut out, input.path, analysis.shape.template());
    // bn-26rd (review th-es91ee): a query with a raw `;` is read by some
    // servers as more than one pair: no point of it is listed.
    let query_cut = input.query.is_some_and(|q| q.contains(&b';'));
    for param in analysis
        .params
        .iter()
        .filter(|p| p.location == shape::Location::Query && !query_cut)
    {
        if let Some(point) = from_param(param, &input, None, &mut out.cut) {
            out.push(point);
        }
    }
    cookies(&mut out, parts.headers, options);
    headers(&mut out, parts.headers, options);
    body(&mut out, &analysis.params, &input);
    // bn-1cea: nested points are added here, from the points above, within
    // MAX_POINTS (`out.room()`), with `Point::nested`.
    let nested = super::nested::add(&mut out.points);
    if nested.cut {
        out.notes.insert(Note::Cap);
    }
    if let Some(refusal) = nested.jwt_refused {
        out.notes.insert(Note::jwt_refused(refusal));
    }
    if out.cut {
        out.notes.insert(Note::ValueCut);
    }
    if host_rewrite(parts.method, parts.target, parts.headers).is_some() {
        out.notes.insert(Note::HostFromTarget);
    }
    Extraction {
        points: out.points,
        notes: out.notes.into_iter().collect(),
        jwt_refused: nested.jwt_refused,
    }
}

/// The bytes a [`ValueRange`] counts in.
fn part_bytes<'a>(input: &Input<'a>, part: Part) -> &'a [u8] {
    match part {
        Part::Path => input.path,
        Part::Query => input.query.unwrap_or_default(),
        Part::Body => input.body,
    }
}

/// A query, form, JSON or multipart parameter of the inventory as a point,
/// with its whole value read again where the inventory cut it.
fn from_param(
    param: &Param,
    input: &Input<'_>,
    json: Option<&Value>,
    cut: &mut bool,
) -> Option<Point> {
    let location = Location::from(param.location);
    let address = match param.location {
        shape::Location::Json => Address::Json {
            path: param.json_path.clone()?,
        },
        _ => Address::Name {
            name: param.name.clone(),
            occurrence: param.occurrence,
        },
    };
    let file = param.location == shape::Location::Multipart && param.value_range.is_none();
    let value = full_value(param, input, json, cut);
    let mut point = Point::new(
        location,
        param.name.clone(),
        address,
        location.class(),
        value,
    );
    point.file = file;
    point.span = param.value_range;
    Some(point)
}

fn full_value(param: &Param, input: &Input<'_>, json: Option<&Value>, cut: &mut bool) -> String {
    let raw = param
        .value_range
        .and_then(|r| part_bytes(input, r.part).get(r.start..r.end));
    match (param.location, raw) {
        (shape::Location::Query | shape::Location::Form, Some(raw)) => {
            // `%XX` is three bytes for one, so this much raw text is enough.
            let limit = 3 * MAX_POINT_VALUE + 3;
            *cut |= raw.len() > limit;
            let decoded = percent_decode(&String::from_utf8_lossy(head(raw, limit)));
            cap(decoded, cut)
        }
        (shape::Location::Multipart, Some(raw)) => cap(
            String::from_utf8_lossy(head(raw, MAX_POINT_VALUE + 4)).into_owned(),
            cut,
        ),
        (shape::Location::Json, _) => json
            .zip(param.json_path.as_ref())
            .and_then(|(doc, path)| json_text(doc, path))
            .map_or_else(|| param.value.clone(), |text| cap(text, cut)),
        _ => param.value.clone(),
    }
}

/// The value at `path`: a string's text, `null`, or the JSON text of
/// anything else (as the inventory writes values).
fn json_text(doc: &Value, path: &JsonPath) -> Option<String> {
    let mut value = doc;
    for segment in path.segments() {
        value = match segment {
            Segment::Key(key) => value.get(key.as_str())?,
            Segment::Index(index) => value.get(*index)?,
        };
    }
    Some(match value {
        Value::String(text) => text.clone(),
        Value::Null => "null".to_owned(),
        other => other.to_string(),
    })
}

/// Every segment of the normalised path, named by the template.
fn path(out: &mut Out, raw: &[u8], template: &str) {
    if template == "*" {
        return;
    }
    let names: Vec<&str> = template.split('/').skip(1).collect();
    for (n, (start, end)) in segments(raw).into_iter().enumerate() {
        let Some(name) = names.get(n).filter(|s| !s.is_empty()) else {
            break;
        };
        if !out.room() {
            return;
        }
        let number = n + 1;
        let decoded = path_decode(&raw[start..end]);
        let value = cap(String::from_utf8_lossy(&decoded).into_owned(), &mut out.cut);
        let mut point = Point::new(
            Location::Path,
            format!("{name}@{number}"),
            Address::Segment { number },
            PointClass::Path,
            value,
        );
        point.span = Some(ValueRange {
            part: Part::Path,
            start,
            end,
        });
        out.push(point);
    }
}

/// Raw byte ranges of the normalised path's segments, by the inventory's
/// rules (module doc of `crate::shape`, "What counts as the same path"):
/// empty and `.` segments go, `..` drops the one before, a
/// `;jsessionid=...` is cut off, at most [`MAX_SEGMENTS`] are kept, and
/// [`MAX_PATH`] bytes read.
pub(super) fn segments(path: &[u8]) -> Vec<(usize, usize)> {
    let path = head(path, MAX_PATH);
    if path == b"*" {
        return Vec::new();
    }
    let mut out: Vec<(usize, usize)> = Vec::new();
    let mut start = 0;
    for raw in path.split(|&b| b == b'/') {
        let at = start;
        start += raw.len() + 1;
        let raw = strip_session_id(raw);
        match raw {
            b"" | b"." => {}
            b".." => {
                out.pop();
            }
            _ => out.push((at, at + raw.len())),
        }
    }
    out.truncate(MAX_SEGMENTS);
    out
}

fn strip_session_id(raw: &[u8]) -> &[u8] {
    const MARK: &[u8] = b";jsessionid=";
    raw.windows(MARK.len())
        .position(|w| w.eq_ignore_ascii_case(MARK))
        .map_or(raw, |at| &raw[..at])
}

/// `%XX` as its byte; `+` stays (a path has no `+` for space).
pub(super) fn path_decode(raw: &[u8]) -> Vec<u8> {
    let hex = |b: u8| {
        char::from(b)
            .to_digit(16)
            .and_then(|d| u8::try_from(d).ok())
    };
    let mut out = Vec::with_capacity(raw.len());
    let mut at = 0;
    while let Some(&byte) = raw.get(at) {
        if byte == b'%'
            && let (Some(high), Some(low)) = (
                raw.get(at + 1).copied().and_then(hex),
                raw.get(at + 2).copied().and_then(hex),
            )
        {
            out.push(high * 16 + low);
            at += 3;
            continue;
        }
        out.push(byte);
        at += 1;
    }
    out
}

/// Cookie pairs of every `Cookie` field, by the inventory's rules (split on
/// `;`, the first `=` splits name and value, both trimmed, an empty name
/// skipped), with whole values.
fn cookies(out: &mut Out, headers: &Headers, options: &Options) {
    let mut seen: BTreeMap<String, usize> = BTreeMap::new();
    for field in headers.get_all(b"cookie") {
        for pair in field.split(|&b| b == b';') {
            let pair = pair.trim_ascii();
            let (name, value) = pair
                .iter()
                .position(|&b| b == b'=')
                .map_or((pair, &b""[..]), |eq| (&pair[..eq], &pair[eq + 1..]));
            let (name, value) = (name.trim_ascii(), value.trim_ascii());
            if name.is_empty() {
                continue;
            }
            if !out.room() {
                return;
            }
            let name = String::from_utf8_lossy(head(name, MAX_NAME)).into_owned();
            let value = cap(
                String::from_utf8_lossy(head(value, MAX_POINT_VALUE + 4)).into_owned(),
                &mut out.cut,
            );
            let count = seen.entry(name.clone()).or_default();
            let occurrence = *count;
            *count += 1;
            let class = if options.session_cookies.contains(&name) {
                PointClass::Ambient
            } else {
                PointClass::Cookie
            };
            out.push(Point::new(
                Location::Cookie,
                name.clone(),
                Address::Name { name, occurrence },
                class,
                value,
            ));
        }
    }
}

/// The configured headers, in the configured order; one point per field
/// of that name, or one absent point when the request has none.
fn headers(out: &mut Out, headers: &Headers, options: &Options) {
    let mut names: Vec<String> = Vec::new();
    for name in options.headers.iter().take(MAX_HEADER_NAMES) {
        let name = name.trim().to_ascii_lowercase();
        if !name.is_empty() && name.len() <= MAX_NAME && !names.contains(&name) {
            names.push(name);
        }
    }
    for name in names {
        let class = if AMBIENT_HEADERS.contains(&name.as_str()) {
            PointClass::Ambient
        } else {
            PointClass::Header
        };
        let mut occurrence = 0;
        for field in headers.iter().filter(|h| h.is(name.as_bytes())) {
            if !out.room() {
                return;
            }
            let value = cap(
                String::from_utf8_lossy(head(field.value(), MAX_POINT_VALUE + 4)).into_owned(),
                &mut out.cut,
            );
            out.push(Point::new(
                Location::Header,
                name.clone(),
                Address::Name {
                    name: name.clone(),
                    occurrence,
                },
                class,
                value,
            ));
            occurrence += 1;
        }
        if occurrence == 0 {
            if !out.room() {
                return;
            }
            let mut point = Point::new(
                Location::Header,
                name.clone(),
                Address::Name {
                    name,
                    occurrence: 0,
                },
                class,
                String::new(),
            );
            point.present = false;
            out.push(point);
        }
    }
}

/// Whether a body is read as XML. A declared XML type (`application/xml`,
/// `text/xml`, `+xml` but not XHTML: the gate's [`Readable::Xml`]) is believed, as the inventory believes
/// a declared form, multipart or JSON type, so what the values look like
/// never changes how the body is read (content sniffing alone would take
/// `<a><b>..` for HTML); a declared form, multipart or JSON type is never
/// XML; with any other type `core::sniff` decides from the content.
pub(super) fn xml_body(content_types: &[&[u8]], body: &[u8]) -> bool {
    // bn-26rd (review th-cvsov5): the one gate; a doubted type is no XML.
    match readable_body(content_types, body) {
        Ok(Readable::Xml) => return true,
        Ok(Readable::Other(essence)) if essence == "application/xhtml+xml" => return false,
        Ok(Readable::Absent | Readable::Html | Readable::Other(_)) => {}
        Ok(Readable::Form | Readable::Json | Readable::Multipart(_)) | Err(_) => return false,
    }
    sniff(content_types.first().copied(), body).kind == Kind::Xml
}

/// Form, JSON and multipart points from the inventory, or XML leaves.
fn body(out: &mut Out, params: &[Param], input: &Input<'_>) {
    let body = input.body;
    if body.is_empty() {
        return;
    }
    // bn-26rd (review th-2wyel3): a body the reader cannot prove whole (a cut
    // header, a cap, a missing close, a Content-Type that does not parse, a
    // charset it cannot read) lists no point: the writer would splice at
    // a place another reader may not share.
    let types = input.content_types();
    let is_xml = xml_body(&types, body);
    // bn-2k90: the content is sniffed only under the one type the gate
    // proved (never the first of two).
    let readable = is_xml
        || !params.is_empty()
        || (readable_body(&types, body).is_ok()
            && matches!(
                sniff(types.first().copied(), body).kind,
                Kind::Json | Kind::Form | Kind::Multipart { .. } | Kind::GraphQl { .. }
            ));
    if body.len() > MAX_BODY && readable {
        out.notes.insert(Note::BodyTooLarge);
    }
    if let Some(headers) = input.headers {
        let read = shape::body_analysis(headers, body);
        if read.doubtful || (read.analysis.truncated && (read.multipart || is_xml)) {
            return;
        }
    }
    // bn-26rd (review th-es91ee): a form read cut, for any reason, lists no
    // point: the writer would splice into a body another reader parses
    // differently.
    let form_cut = input
        .headers
        .is_some_and(|h| shape::body_analysis(h, body).analysis.truncated);
    let body_params: Vec<&Param> = params
        .iter()
        .filter(|p| {
            matches!(
                p.location,
                shape::Location::Json | shape::Location::Multipart
            ) || (p.location == shape::Location::Form && !form_cut)
        })
        .collect();
    if !body_params.is_empty() {
        let json = body_params
            .iter()
            .any(|p| p.location == shape::Location::Json)
            .then(|| serde_json::from_slice::<Value>(body).ok())
            .flatten();
        for param in body_params {
            if !out.room() {
                return;
            }
            if let Some(point) = from_param(param, input, json.as_ref(), &mut out.cut) {
                out.push(point);
            }
        }
        return;
    }
    if !is_xml || body.len() > MAX_BODY {
        return;
    }
    let room = MAX_POINTS.saturating_sub(out.points.len());
    let read = xml::read(body, room);
    // bn-26rd (review th-2mfpw1): a document the reader did not prove whole
    // (malformed, a limit, the leaf cap) lists no point: only the note.
    let whole = read.stop.is_none();
    match read.stop {
        Some(xml::Stop::Malformed) => out.notes.insert(Note::XmlMalformed),
        Some(xml::Stop::Limit) => out.notes.insert(Note::XmlLimit),
        Some(xml::Stop::Full) => out.notes.insert(Note::Cap),
        None => false,
    };
    out.cut |= read.value_cut;
    if !whole {
        return;
    }
    for leaf in read.leaves {
        let mut point = Point::new(
            Location::Xml,
            leaf.path.clone(),
            Address::Xml { path: leaf.path },
            PointClass::Body,
            leaf.value,
        );
        point.span = leaf.span.map(|(start, end)| ValueRange {
            part: Part::Body,
            start,
            end,
        });
        out.push(point);
    }
}
