//! Parameter extraction by location: query, form, JSON, multipart, cookies,
//! interesting headers. Every reader is bounded by the limits in
//! [`super`] and never panics.

use std::collections::BTreeSet;

use serde_json::Value;

use super::path::{PathVar, is_variable_name};
use super::{
    INTERESTING_HEADERS, Location, MAX_BODY, MAX_JSON_DEPTH, MAX_KEY_NAMES, MAX_NAME, MAX_PARAMS,
    MAX_QUERY, MAX_VALUE, Param, Part, ValueRange,
};
use crate::edit::json_path::{JsonPath, Segment};
use crate::flow::Headers;
use crate::sniff::pretty::percent_decode;

/// Collects parameters and key names under the limits.
pub struct Collector {
    /// Parameters in the order found, at most [`MAX_PARAMS`].
    pub params: Vec<Param>,
    /// Key names: the smallest [`MAX_KEY_NAMES`] `(location, name)` pairs,
    /// so the set does not depend on the order they were seen in.
    pub names: BTreeSet<(Location, String)>,
    /// A limit dropped something.
    pub truncated: bool,
}

impl Collector {
    pub const fn new() -> Self {
        Self {
            params: Vec::new(),
            names: BTreeSet::new(),
            truncated: false,
        }
    }

    /// True while another parameter would still be listed.
    const fn room(&self) -> bool {
        self.params.len() < MAX_PARAMS
    }

    fn key_name(&mut self, location: Location, shape_name: &str) {
        if !location.in_key() {
            return;
        }
        self.names.insert((location, shape_name.to_owned()));
        if self.names.len() > MAX_KEY_NAMES {
            self.names.pop_last();
            self.truncated = true;
        }
    }

    /// Adds one parameter; names and value are capped here, the occurrence
    /// is counted by the caller of the collector at the end.
    ///
    /// A cut name or value sets `truncated` (bn-24zw): bytes dropped here
    /// never reach the secret lists a caller builds from the analysis.
    fn add(&mut self, mut param: Param) {
        self.truncated |= param.shape_name.len() > MAX_NAME
            || param.name.len() > MAX_NAME
            || param.value.len() > MAX_VALUE;
        param.shape_name = cap(param.shape_name, MAX_NAME);
        self.key_name(param.location, &param.shape_name);
        if !self.room() {
            self.truncated = true;
            return;
        }
        param.name = cap(param.name, MAX_NAME);
        param.value = cap(param.value, MAX_VALUE);
        self.params.push(param);
    }
}

/// A parameter with no concrete location beyond its name.
fn plain(location: Location, name: String, shape_name: String, value: &str) -> Param {
    Param {
        location,
        name,
        shape_name,
        value: value.to_owned(),
        json_path: None,
        segment: None,
        occurrence: 0,
        value_range: None,
    }
}

const fn range(part: Part, start: usize, end: usize) -> Option<ValueRange> {
    Some(ValueRange { part, start, end })
}

/// Cuts `text` to at most `max` bytes on a character boundary.
pub fn cap(mut text: String, max: usize) -> String {
    if text.len() > max {
        let mut end = max;
        while !text.is_char_boundary(end) {
            end -= 1;
        }
        text.truncate(end);
    }
    text
}

/// What a query, form or multipart name is to the shape key (bn-3907):
/// the one decision [`pair_shape_name`] spells.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PairName {
    /// The name is itself variable (an id, a hash): the key writes `{id}`.
    Variable,
    /// A literal name, bracket indexes written `[]`; it may hold any
    /// character, `{` and `}` included.
    Literal(String),
}

/// What the query, form or multipart name `name` (as sent, decoded) is:
/// variable, or literal with its bracket indexes collapsed
/// (`items[0][qty]` is `items[][qty]`).
pub fn pair_name(name: &str) -> PairName {
    if is_variable_name(name.as_bytes()) {
        return PairName::Variable;
    }
    let mut out = String::with_capacity(name.len());
    let mut rest = name;
    while let Some(open) = rest.find('[') {
        out.push_str(&rest[..open]);
        let after = &rest[open + 1..];
        let digits = after.bytes().take_while(u8::is_ascii_digit).count();
        if digits > 0 && after.as_bytes().get(digits) == Some(&b']') {
            out.push_str("[]");
            rest = &after[digits + 1..];
        } else {
            out.push('[');
            rest = after;
        }
    }
    out.push_str(rest);
    PairName::Literal(out)
}

/// The name the key uses for a query, form or multipart name: a variable
/// name is `{id}`, a literal one its [`pair_name`].
fn pair_shape_name(name: &str) -> String {
    match pair_name(name) {
        PairName::Variable => "{id}".to_owned(),
        PairName::Literal(name) => name,
    }
}

/// Path parameters: one per templated segment, named `{id}@3` (the
/// placeholder as written and the 1-based segment number).
pub fn path(out: &mut Collector, vars: &[PathVar]) {
    for var in vars {
        let name = format!("{}@{}", var.written, var.position);
        let mut param = plain(Location::Path, name.clone(), name, &var.value);
        param.segment = Some(var.position);
        param.value_range = range(Part::Path, var.start, var.end);
        out.add(param);
    }
}

/// `a=1&b=2` pairs (query and urlencoded form): `+` is a space, `%XX` a
/// byte, read as UTF-8 (lossy). An empty pair is skipped; a pair with no
/// `=` has an empty value. Value ranges count in `part`.
pub fn pairs(out: &mut Collector, location: Location, part: Part, raw: &[u8], max: usize) {
    if raw.len() > max {
        out.truncated = true;
    }
    let raw = raw.get(..max).unwrap_or(raw);
    // bn-26rd (review th-34bbbf): a raw `;` may separate pairs on some
    // servers; the reading is not proven.
    if raw.contains(&b';') {
        out.truncated = true;
    }
    let mut start = 0;
    for pair in raw.split(|&b| b == b'&') {
        let at = start;
        start += pair.len() + 1;
        if pair.is_empty() {
            continue;
        }
        let (name, value) = split_pair(pair);
        let value_start = at + pair.len() - value.len();
        // Bytes cut before decoding are lost whatever the decoded length.
        out.truncated |= name.len() > 4 * MAX_NAME || value.len() > 4 * MAX_VALUE;
        let name = percent_decode(&String::from_utf8_lossy(cap_bytes(name, 4 * MAX_NAME)));
        if name.is_empty() {
            continue;
        }
        let decoded = percent_decode(&String::from_utf8_lossy(cap_bytes(value, 4 * MAX_VALUE)));
        let shape_name = pair_shape_name(&name);
        let mut param = plain(location, name, shape_name, &decoded);
        param.value_range = range(part, value_start, at + pair.len());
        out.add(param);
    }
}

/// The query string of a request (no `?`).
pub fn query(out: &mut Collector, raw: &[u8]) {
    pairs(out, Location::Query, Part::Query, raw, MAX_QUERY);
}

/// `name=value` split at the first `=`; no `=` is an empty value.
fn split_pair(pair: &[u8]) -> (&[u8], &[u8]) {
    pair.iter()
        .position(|&b| b == b'=')
        .map_or((pair, &b""[..]), |eq| (&pair[..eq], &pair[eq + 1..]))
}

fn cap_bytes(bytes: &[u8], max: usize) -> &[u8] {
    bytes.get(..max).unwrap_or(bytes)
}

/// `Cookie` header pairs (`a=1; b=2`), from every `Cookie` field.
pub fn cookies(out: &mut Collector, headers: &Headers) {
    for value in headers.get_all(b"cookie") {
        for pair in value.split(|&b| b == b';') {
            let pair = pair.trim_ascii();
            let (name, value) = split_pair(pair);
            let (name, value) = (name.trim_ascii(), value.trim_ascii());
            if name.is_empty() {
                continue;
            }
            out.truncated |= name.len() > MAX_NAME || value.len() > MAX_VALUE;
            let name = String::from_utf8_lossy(cap_bytes(name, MAX_NAME)).into_owned();
            let value = String::from_utf8_lossy(cap_bytes(value, MAX_VALUE));
            out.add(plain(Location::Cookie, name.clone(), name, &value));
        }
    }
}

/// The headers in [`INTERESTING_HEADERS`], named in lower case.
pub fn headers(out: &mut Collector, headers: &Headers) {
    for header in headers {
        let Some(&name) = INTERESTING_HEADERS
            .iter()
            .find(|n| header.name().eq_ignore_ascii_case(n.as_bytes()))
        else {
            continue;
        };
        out.truncated |= header.value().len() > MAX_VALUE;
        let value = String::from_utf8_lossy(cap_bytes(header.value(), MAX_VALUE));
        out.add(plain(
            Location::Header,
            name.to_owned(),
            name.to_owned(),
            &value,
        ));
    }
}

/// A JSON body: one parameter per leaf (a scalar, an empty object or an
/// empty array), named by its path (`$.items[0].qty`); the key name
/// collapses indexes (`$.items[].qty`) and writes a key that is itself
/// variable (an id used as a map key) as `{id}`. Not JSON, or longer than
/// [`MAX_BODY`]: nothing. An object that names one key twice, at any
/// depth, sets `truncated`: only its last member is a parameter. Below
/// [`MAX_JSON_DEPTH`] a subtree is one parameter whose value is its JSON
/// text.
///
/// Returns the GraphQL `operationName` of the document (or of the first
/// request of a batch), when it is a GraphQL name.
pub fn json(out: &mut Collector, body: &[u8]) -> Option<String> {
    if body.len() > MAX_BODY {
        out.truncated = true;
        return None;
    }
    // serde_json refuses nesting deeper than 128 before it can recurse
    // further, so parsing is bounded by the body's size.
    let document = serde_json::from_slice::<Value>(body).ok()?;
    // bn-3pn5 (review cr-21i0w9): `Value` keeps the last of a repeated key,
    // so a value under an earlier one would be no parameter: not read
    // the way every server reads it, so not read whole.
    out.truncated |= crate::edit::json_path::has_duplicate_key(body);
    let first = match &document {
        Value::Array(items) => items.first(),
        other => Some(other),
    };
    let operation = first
        .and_then(|v| v.get("operationName"))
        .and_then(Value::as_str)
        .and_then(graphql_name);
    // (value, concrete path, key path)
    let mut stack: Vec<(&Value, Vec<Segment>, Vec<Segment>)> =
        vec![(&document, Vec::new(), Vec::new())];
    while let Some((value, concrete, keyed)) = stack.pop() {
        let children: Vec<(Segment, Segment, &Value)> = match value {
            Value::Object(map) if !map.is_empty() && concrete.len() < MAX_JSON_DEPTH => map
                .iter()
                .map(|(k, v)| {
                    out.truncated |= k.len() > MAX_NAME;
                    let keyed = if is_variable_name(k.as_bytes()) {
                        Segment::Key("{id}".to_owned())
                    } else {
                        Segment::Key(cap(k.clone(), MAX_NAME))
                    };
                    (Segment::Key(cap(k.clone(), MAX_NAME)), keyed, v)
                })
                .collect(),
            Value::Array(items) if !items.is_empty() && concrete.len() < MAX_JSON_DEPTH => items
                .iter()
                .enumerate()
                .map(|(n, v)| (Segment::Index(n), Segment::Index(0), v))
                .collect(),
            leaf => {
                let cut = match leaf {
                    Value::Object(map) => !map.is_empty(),
                    Value::Array(items) => !items.is_empty(),
                    _ => false,
                };
                out.truncated |= cut;
                emit_leaf(out, leaf, concrete, &keyed);
                continue;
            }
        };
        // Pushed in reverse so the document order comes off the stack first.
        for (step, keyed_step, child) in children.into_iter().rev() {
            let mut c = concrete.clone();
            c.push(step);
            let mut k = keyed.clone();
            k.push(keyed_step);
            stack.push((child, c, k));
        }
    }
    operation
}

fn emit_leaf(out: &mut Collector, leaf: &Value, concrete: Vec<Segment>, keyed: &[Segment]) {
    let shape_name = JsonPath::new(keyed.to_vec()).collapsed().to_string();
    if !out.room() {
        // Still counts for the key; the parameter itself is not listed.
        out.add(plain(Location::Json, String::new(), shape_name, ""));
        return;
    }
    let value = match leaf {
        Value::String(text) => text.clone(),
        Value::Null => "null".to_owned(),
        other => other.to_string(),
    };
    out.truncated |= value.len() > MAX_VALUE;
    let value = cap(value, MAX_VALUE);
    let path = JsonPath::new(concrete);
    let name = path.rooted().to_string();
    let mut param = plain(Location::Json, name, shape_name, &value);
    param.json_path = Some(path);
    out.add(param);
}

/// A `multipart/form-data` body: one parameter per part with a `name` in
/// its `Content-Disposition`. A file part's value is its file name, not its
/// content. At most the first [`MAX_BODY`] bytes are read.
///
/// The one strict reader (`crate::multipart`) frames the body by RFC 2046
/// and reads the part headers, so a part value that holds `--<boundary>` is
/// not split. Whatever it cannot prove a server reads the same way sets
/// `truncated`, the signal that not everything was read:
///
/// * no boundary (`None`), an empty one or one over 200 bytes, or a
///   `Content-Type` that was `header_cut` before its parameters ended;
/// * a body over [`MAX_BODY`];
/// * no delimiter, a bare-LF body (it has none), no close delimiter;
/// * a part header block with a folded line, a bare LF, a duplicate
///   `Content-Disposition`, or one that has no blank CRLF line; a
///   disposition with an unterminated quote, a repeated `name` or
///   `filename`, or more fields or bytes than are read.
pub fn multipart(out: &mut Collector, body: &[u8], boundary: Option<&str>, header_cut: bool) {
    // The size check comes first: a body that cannot be read whole is cut
    // whatever its boundary is.
    if body.len() > MAX_BODY || header_cut {
        out.truncated = true;
    }
    let body = cap_bytes(body, MAX_BODY);
    let Some(boundary) = boundary else {
        out.truncated = true;
        return;
    };
    if boundary.is_empty() || boundary.len() > crate::multipart::MAX_BOUNDARY {
        out.truncated = true;
        return;
    }
    if body.is_empty() {
        return;
    }
    let framed = crate::multipart::frame(body, boundary, 2 * MAX_PARAMS);
    // No delimiter, no close delimiter or too many parts: the last part may
    // be cut, or the server may read a different body.
    out.truncated |= !framed.whole();
    for part in &framed.parts {
        part_param(out, &body[part.start..part.end], part.start);
    }
}

/// One part, which starts at byte `base` of the body.
fn part_param(out: &mut Collector, part: &[u8], base: usize) {
    use crate::multipart::{disposition, disposition_fields, split_head};
    let Ok((head, content_at)) = split_head(part) else {
        // No blank CRLF line ends the headers (a bare-LF one included): a
        // server might read the part in another way.
        out.truncated = true;
        return;
    };
    let value = match disposition(head) {
        Ok(Some((_, value))) => value,
        Ok(None) => return,
        Err(_) => {
            out.truncated = true;
            return;
        }
    };
    let content = &part[content_at..];
    let content = content.strip_suffix(b"\r\n").unwrap_or(content);
    let fields = disposition_fields(value, 4 * MAX_NAME);
    out.truncated |= fields.doubtful();
    if fields.ambiguous {
        return;
    }
    let Some(name) = fields.get("name") else {
        return;
    };
    let name = String::from_utf8_lossy(&name.value).into_owned();
    if name.is_empty() {
        return;
    }
    if fields.get("filename").is_none() {
        out.truncated |= content.len() > MAX_VALUE;
    }
    let (value, value_range) = fields.get("filename").map_or_else(
        || {
            (
                String::from_utf8_lossy(cap_bytes(content, MAX_VALUE)).into_owned(),
                range(
                    Part::Body,
                    base + content_at,
                    base + content_at + content.len(),
                ),
            )
        },
        |filename| (String::from_utf8_lossy(&filename.value).into_owned(), None),
    );
    out.truncated |= name.len() > MAX_NAME;
    let name = cap(name, MAX_NAME);
    let shape_name = pair_shape_name(&name);
    let mut param = plain(Location::Multipart, name, shape_name, &value);
    param.value_range = value_range;
    out.add(param);
}

/// A GraphQL operation name as GraphQL writes one: `[_A-Za-z][_0-9A-Za-z]*`,
/// at most 128 bytes (the rule `core::sniff` uses).
pub fn graphql_name(name: &str) -> Option<String> {
    let mut chars = name.chars();
    let first = chars.next()?;
    let ok = name.len() <= 128
        && (first == '_' || first.is_ascii_alphabetic())
        && chars.all(|c| c == '_' || c.is_ascii_alphanumeric());
    ok.then(|| name.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// bn-3907: `pair_name` of a listed name is the kind its shape name
    /// spells, so a literal `{id}` and a variable name are told apart, and
    /// the cut to `MAX_NAME` keeps the kind.
    #[test]
    fn the_pair_name_of_a_listed_name_is_the_kind_its_shape_name_spells() {
        let long = "ab".repeat(200);
        let raw = format!("debug%7Bmode%7D=1&%7Bid%7D=2&12345=3&{long}=4&%5BREDACTED%5D=5&a[0]=6");
        let mut out = Collector::new();
        query(&mut out, raw.as_bytes());
        let kinds: Vec<(PairName, String)> = out
            .params
            .iter()
            .map(|p| (pair_name(&p.name), p.shape_name.clone()))
            .collect();
        let literal = |s: &str| PairName::Literal(s.to_owned());
        assert_eq!(
            kinds,
            [
                (literal("debug{mode}"), "debug{mode}".to_owned()),
                (literal("{id}"), "{id}".to_owned()),
                (PairName::Variable, "{id}".to_owned()),
                (PairName::Variable, "{id}".to_owned()),
                (literal("[REDACTED]"), "[REDACTED]".to_owned()),
                (literal("a[]"), "a[]".to_owned()),
            ]
        );
        assert!(
            out.params[3].name.len() < long.len(),
            "the long name was cut"
        );
    }

    #[test]
    fn bracket_indexes_collapse() {
        assert_eq!(pair_shape_name("items[0][qty]"), "items[][qty]");
        assert_eq!(pair_shape_name("a[b][12]"), "a[b][]");
        assert_eq!(pair_shape_name("a[x"), "a[x");
        assert_eq!(pair_shape_name("12345"), "{id}");
        assert_eq!(pair_shape_name("q"), "q");
    }

    #[test]
    fn disposition_quotes_and_escapes() {
        use crate::multipart::disposition_fields;
        // A backslash in a quoted value is ambiguous (th-3ib4u6): the value
        // is still read, but the disposition is doubtful.
        let d = disposition_fields(br#" form-data; name="a\"b"; filename=c.txt"#, 1024);
        assert!(d.doubtful());
        let got: Vec<(&str, &[u8])> = d
            .fields
            .iter()
            .map(|f| (f.key.as_str(), f.value.as_slice()))
            .collect();
        assert_eq!(
            got,
            [
                ("form-data", &b""[..]),
                ("name", &b"a\"b"[..]),
                ("filename", &b"c.txt"[..]),
            ]
        );
    }
}
