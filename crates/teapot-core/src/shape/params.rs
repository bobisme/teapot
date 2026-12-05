//! Parameter extraction by location: query, form, JSON, multipart, cookies,
//! interesting headers. Every reader is bounded by the limits in
//! [`super`] and never panics.

use std::collections::BTreeSet;

use memchr::memmem;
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
    fn add(&mut self, mut param: Param) {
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

/// The name the key uses for a query, form or multipart name: a name that
/// is itself variable is `{id}`, and bracket indexes are `[]`
/// (`items[0][qty]` is `items[][qty]`).
fn pair_shape_name(name: &str) -> String {
    if is_variable_name(name.as_bytes()) {
        return "{id}".to_owned();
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
    out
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
    let mut start = 0;
    for pair in raw.split(|&b| b == b'&') {
        let at = start;
        start += pair.len() + 1;
        if pair.is_empty() {
            continue;
        }
        let (name, value) = split_pair(pair);
        let value_start = at + pair.len() - value.len();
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
/// [`MAX_BODY`]: nothing. Below [`MAX_JSON_DEPTH`] a subtree is one
/// parameter whose value is its JSON text.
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
        Value::String(text) => cap(text.clone(), MAX_VALUE),
        Value::Null => "null".to_owned(),
        other => cap(other.to_string(), MAX_VALUE),
    };
    let path = JsonPath::new(concrete);
    let name = path.rooted().to_string();
    let mut param = plain(Location::Json, name, shape_name, &value);
    param.json_path = Some(path);
    out.add(param);
}

/// A `multipart/form-data` body: one parameter per part with a `name` in
/// its `Content-Disposition`. A file part's value is its file name, not its
/// content. At most the first [`MAX_BODY`] bytes are read.
pub fn multipart(out: &mut Collector, body: &[u8], boundary: &str) {
    if boundary.is_empty() || boundary.len() > 200 {
        return;
    }
    if body.len() > MAX_BODY {
        out.truncated = true;
    }
    let body = cap_bytes(body, MAX_BODY);
    let delimiter = [b"--", boundary.as_bytes()].concat();
    let finder = memmem::Finder::new(&delimiter);
    let Some(mut at) = finder.find(body) else {
        return;
    };
    let mut parts = 0usize;
    loop {
        let after = at + delimiter.len();
        if body.get(after..after + 2) == Some(b"--") {
            break;
        }
        let Some(eol) = memchr::memchr(b'\n', &body[after..]) else {
            break;
        };
        let start = after + eol + 1;
        let next = finder.find(&body[start..]).map(|n| start + n);
        let part = &body[start..next.unwrap_or(body.len())];
        parts += 1;
        if parts > 2 * MAX_PARAMS {
            out.truncated = true;
            break;
        }
        part_param(out, part, start);
        match next {
            Some(n) => at = n,
            None => break,
        }
    }
}

/// One part, which starts at byte `base` of the body.
fn part_param(out: &mut Collector, part: &[u8], base: usize) {
    let (head, content_at) = match memmem::find(part, b"\r\n\r\n") {
        Some(n) => (&part[..n], n + 4),
        None => match memmem::find(part, b"\n\n") {
            Some(n) => (&part[..n], n + 2),
            None => return,
        },
    };
    let content = &part[content_at..];
    let content = content
        .strip_suffix(b"\r\n")
        .or_else(|| content.strip_suffix(b"\n"))
        .unwrap_or(content);
    let Some(disposition) = head.split(|&b| b == b'\n').find_map(|line| {
        let line = line.trim_ascii();
        let colon = line.iter().position(|&b| b == b':')?;
        line[..colon]
            .trim_ascii()
            .eq_ignore_ascii_case(b"content-disposition")
            .then(|| &line[colon + 1..])
    }) else {
        return;
    };
    let (fields, cut) = disposition_fields(disposition);
    out.truncated |= cut;
    let Some(name) = fields.iter().find(|(k, _)| k == "name").map(|(_, v)| v) else {
        return;
    };
    if name.is_empty() {
        return;
    }
    let (value, value_range) = match fields.iter().find(|(k, _)| k == "filename") {
        Some((_, filename)) => (filename.clone(), None),
        None => (
            String::from_utf8_lossy(cap_bytes(content, MAX_VALUE)).into_owned(),
            range(
                Part::Body,
                base + content_at,
                base + content_at + content.len(),
            ),
        ),
    };
    let name = cap(name.clone(), MAX_NAME);
    let shape_name = pair_shape_name(&name);
    let mut param = plain(Location::Multipart, name, shape_name, &value);
    param.value_range = value_range;
    out.add(param);
}

/// `form-data; name="a"; filename="b.txt"` as lower-case keys and values,
/// quotes removed (a backslash escapes the next character). At most 16
/// fields.
fn disposition_fields(raw: &[u8]) -> (Vec<(String, String)>, bool) {
    let text = String::from_utf8_lossy(cap_bytes(raw, 4 * MAX_NAME));
    let mut fields = Vec::new();
    let mut chars = text.chars().peekable();
    while fields.len() < 16 {
        // Key up to `=` or `;`.
        let mut key = String::new();
        while let Some(&c) = chars.peek() {
            if c == '=' || c == ';' {
                break;
            }
            key.push(c);
            chars.next();
        }
        let mut value = String::new();
        if chars.peek() == Some(&'=') {
            chars.next();
            while chars.peek() == Some(&' ') {
                chars.next();
            }
            if chars.peek() == Some(&'"') {
                chars.next();
                while let Some(c) = chars.next() {
                    match c {
                        '\\' => {
                            if let Some(escaped) = chars.next() {
                                value.push(escaped);
                            }
                        }
                        '"' => break,
                        _ => value.push(c),
                    }
                }
                while let Some(&c) = chars.peek() {
                    if c == ';' {
                        break;
                    }
                    chars.next();
                }
            } else {
                while let Some(&c) = chars.peek() {
                    if c == ';' {
                        break;
                    }
                    value.push(c);
                    chars.next();
                }
            }
        }
        let key = key.trim().to_ascii_lowercase();
        if !key.is_empty() {
            fields.push((key, value.trim().to_owned()));
        }
        if chars.next().is_none() {
            break;
        }
    }
    // bn-u8x9 (review th-2n87x7): fields past the first 16, or bytes past
    // what is read, are not read; the caller marks the analysis truncated.
    let cut = raw.len() > 4 * MAX_NAME || chars.peek().is_some();
    (fields, cut)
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
        let (fields, cut) = disposition_fields(br#" form-data; name="a\"b"; filename=c.txt"#);
        assert!(!cut);
        assert_eq!(
            fields,
            [
                ("form-data".to_owned(), String::new()),
                ("name".to_owned(), "a\"b".to_owned()),
                ("filename".to_owned(), "c.txt".to_owned()),
            ]
        );
    }
}
