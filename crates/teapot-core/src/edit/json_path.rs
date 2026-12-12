//! The JSON path of `--set json:items[0].qty=-1`: parse, walk, set; a missing
//! path fails with the path and the nearest key.
//!
//! # Path syntax
//!
//! ```text
//! path    = [ "$" ] { segment }
//! segment = [ "." ] name          a key: any characters except . [ ] =
//!         | "[" digits "]"        an array index
//!         | "[" json-string "]"   a key written as a JSON string: ["a.b"]
//! ```
//!
//! `items[0].qty`, `$.items[0].qty`, `a["b.c"][2]` are all valid. The empty
//! path (or `$`) is the whole document.
//!
//! # Setting a value
//!
//! [`replace`] does not parse and re-write the document. It finds the byte
//! span of the target value and splices the new value in, so key order,
//! whitespace, duplicate keys and number spellings elsewhere in the body stay
//! exactly as they were (serde's `Value` would sort the keys). Only a path
//! that already exists can be set: a typo in a key must fail, not add a field
//! and silently test nothing. A key that occurs twice in one object is
//! resolved to its last occurrence, which is the one most parsers use.
//!
//! # Hostile input
//!
//! The document is first checked by `serde_json` (valid UTF-8 and JSON, at
//! most 128 levels deep), and the scanner that follows holds its own depth
//! cap, never indexes past the end and never panics. Memory is bounded by the
//! document (one copy) plus a capped list of key names for an error message.

use std::borrow::Cow;
use std::fmt;

use schemars::JsonSchema;
use serde::de::IgnoredAny;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// Deepest nesting the scanner follows. `serde_json` refuses deeper documents
/// first (128), so this is a second guard.
const MAX_DEPTH: usize = 160;

/// Most key names listed in an error message.
const MAX_LISTED_KEYS: usize = 8;

/// Most keys read to find the nearest one.
const MAX_SCANNED_KEYS: usize = 4096;

/// Most members of one object or array that [`add`] and [`remove`] follow.
const MAX_MEMBERS: usize = 1 << 20;

/// Most repeats of one key that [`remove`] takes out.
const MAX_REPEATS: usize = 64;

/// Longest key prefix compared when looking for the nearest key.
const NEAREST_PREFIX: usize = 64;

/// One step of a path.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Segment {
    /// An object key.
    Key(String),
    /// An array index.
    Index(usize),
}

/// A parsed JSON path.
///
/// JSON and `Display` form: the path text (`items[0].qty`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Default)]
pub struct JsonPath {
    segments: Vec<Segment>,
}

/// Why path text did not parse.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{reason} (at byte {offset} of the path)")]
pub struct PathSyntaxError {
    /// Byte offset in the path text.
    pub offset: usize,
    /// What is wrong, with the form that is accepted.
    pub reason: &'static str,
}

impl JsonPath {
    /// The path from its steps.
    #[must_use]
    pub const fn new(segments: Vec<Segment>) -> Self {
        Self { segments }
    }

    /// The steps, outermost first.
    #[must_use]
    pub fn segments(&self) -> &[Segment] {
        &self.segments
    }

    /// True for the empty path, which is the whole document.
    #[must_use]
    pub const fn is_root(&self) -> bool {
        self.segments.is_empty()
    }

    /// Parses a whole path.
    ///
    /// # Errors
    ///
    /// [`PathSyntaxError`] when `text` is not a path.
    pub fn parse(text: &str) -> Result<Self, PathSyntaxError> {
        let (path, used) = Self::parse_prefix(text)?;
        if used == text.len() {
            Ok(path)
        } else {
            Err(PathSyntaxError {
                offset: used,
                reason: "unexpected character after the path",
            })
        }
    }

    /// Parses a path from the start of `text` and stops at the first `=`
    /// outside brackets, or at the end. Returns the path and how many bytes
    /// of `text` it used (the `=` is not used).
    ///
    /// # Errors
    ///
    /// [`PathSyntaxError`] when the text before that point is not a path.
    pub fn parse_prefix(text: &str) -> Result<(Self, usize), PathSyntaxError> {
        let bytes = text.as_bytes();
        let rooted =
            bytes.first() == Some(&b'$') && matches!(bytes.get(1), None | Some(b'.' | b'[' | b'='));
        let mut pos = usize::from(rooted);
        let mut segments = Vec::new();
        let mut first = pos == 0;
        while pos < bytes.len() && bytes[pos] != b'=' {
            match bytes[pos] {
                b'[' => {
                    let (segment, next) = parse_bracket(text, pos)?;
                    segments.push(segment);
                    pos = next;
                }
                b']' => {
                    return Err(PathSyntaxError {
                        offset: pos,
                        reason: "`]` with no `[`",
                    });
                }
                b'.' => {
                    let start = pos + 1;
                    if matches!(bytes.get(start), None | Some(b'.' | b'[' | b']' | b'=')) {
                        return Err(PathSyntaxError {
                            offset: start,
                            reason: "a key is needed after `.`",
                        });
                    }
                    let end = name_end(bytes, start);
                    segments.push(Segment::Key(text[start..end].to_owned()));
                    pos = end;
                }
                _ if first => {
                    let end = name_end(bytes, pos);
                    segments.push(Segment::Key(text[pos..end].to_owned()));
                    pos = end;
                }
                _ => {
                    return Err(PathSyntaxError {
                        offset: pos,
                        reason: "expected `.key`, `[index]` or `[\"key\"]`",
                    });
                }
            }
            first = false;
        }
        Ok((Self { segments }, pos))
    }

    /// The path of the first `count` steps.
    fn prefix(&self, count: usize) -> Self {
        Self {
            segments: self.segments[..count.min(self.segments.len())].to_vec(),
        }
    }
}

/// End of a bare key starting at `start`.
fn name_end(bytes: &[u8], start: usize) -> usize {
    bytes[start..]
        .iter()
        .position(|b| matches!(b, b'.' | b'[' | b']' | b'='))
        .map_or(bytes.len(), |n| start + n)
}

/// A `[...]` step starting at `open`; returns it and the offset after `]`.
fn parse_bracket(text: &str, open: usize) -> Result<(Segment, usize), PathSyntaxError> {
    let bytes = text.as_bytes();
    let inner = open + 1;
    match bytes.get(inner) {
        Some(b'"') => {
            let end = json_string_end(bytes, inner).ok_or(PathSyntaxError {
                offset: inner,
                reason: "unterminated quoted key",
            })?;
            let key: String =
                serde_json::from_str(&text[inner..end]).map_err(|_| PathSyntaxError {
                    offset: inner,
                    reason: "the quoted key is not a valid JSON string",
                })?;
            if bytes.get(end) != Some(&b']') {
                return Err(PathSyntaxError {
                    offset: end,
                    reason: "expected `]` after the quoted key",
                });
            }
            Ok((Segment::Key(key), end + 1))
        }
        Some(b'0'..=b'9') => {
            let digits = bytes[inner..]
                .iter()
                .take_while(|b| b.is_ascii_digit())
                .count();
            let end = inner + digits;
            if bytes.get(end) != Some(&b']') {
                return Err(PathSyntaxError {
                    offset: end,
                    reason: "expected `]` after the index",
                });
            }
            let index = text[inner..end]
                .parse::<usize>()
                .map_err(|_| PathSyntaxError {
                    offset: inner,
                    reason: "the index is too large",
                })?;
            Ok((Segment::Index(index), end + 1))
        }
        _ => Err(PathSyntaxError {
            offset: inner,
            reason: "inside `[ ]` write an index (`[0]`) or a quoted key (`[\"a b\"]`)",
        }),
    }
}

/// End (exclusive) of the JSON string whose opening quote is at `open`.
const fn json_string_end(bytes: &[u8], open: usize) -> Option<usize> {
    let mut i = open + 1;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' => i += 2,
            b'"' => return Some(i + 1),
            _ => i += 1,
        }
    }
    None
}

/// True when `key` can be written as a bare name and read back unchanged.
fn is_plain(key: &str) -> bool {
    !key.is_empty()
        && key
            .chars()
            .all(|c| c.is_alphanumeric() || c == '_' || c == '-')
}

impl JsonPath {
    /// The path written from the root, `$.items[0].qty` (`$` alone for the
    /// root). It parses back to the same path with [`JsonPath::parse`].
    /// The parameter inventory (`core::shape`, bn-2s3i) names JSON
    /// parameters this way.
    #[must_use]
    pub const fn rooted(&self) -> Rooted<'_> {
        Rooted {
            path: self,
            collapse: false,
        }
    }

    /// As [`JsonPath::rooted`], with every index written `[]`:
    /// `$.items[].qty` names the `qty` of every element. A pattern, not a
    /// path: it does not parse back. The endpoint shape key uses it
    /// (bn-2s3i).
    #[must_use]
    pub const fn collapsed(&self) -> Rooted<'_> {
        Rooted {
            path: self,
            collapse: true,
        }
    }
}

/// [`JsonPath::rooted`] and [`JsonPath::collapsed`]: the path text from `$`.
#[derive(Debug, Clone, Copy)]
pub struct Rooted<'a> {
    path: &'a JsonPath,
    collapse: bool,
}

impl fmt::Display for Rooted<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("$")?;
        write_segments(f, &self.path.segments, true, self.collapse)
    }
}

/// Writes `segments`; `dot_first` puts a `.` before a plain first key (after
/// `$`), `collapse` writes every index as `[]`.
fn write_segments(
    f: &mut fmt::Formatter<'_>,
    segments: &[Segment],
    dot_first: bool,
    collapse: bool,
) -> fmt::Result {
    for (n, segment) in segments.iter().enumerate() {
        match segment {
            Segment::Key(key) if is_plain(key) => {
                if n > 0 || dot_first {
                    f.write_str(".")?;
                }
                f.write_str(key)?;
            }
            Segment::Key(key) => {
                let quoted = serde_json::to_string(key).map_err(|_| fmt::Error)?;
                write!(f, "[{quoted}]")?;
            }
            Segment::Index(_) if collapse => f.write_str("[]")?,
            Segment::Index(index) => write!(f, "[{index}]")?,
        }
    }
    Ok(())
}

impl fmt::Display for JsonPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.segments.is_empty() {
            return f.write_str("$");
        }
        write_segments(f, &self.segments, false, false)
    }
}

impl Serialize for JsonPath {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for JsonPath {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = Cow::<str>::deserialize(deserializer)?;
        if text == "$" {
            return Ok(Self::default());
        }
        Self::parse(&text).map_err(serde::de::Error::custom)
    }
}

impl JsonSchema for JsonPath {
    fn schema_name() -> Cow<'static, str> {
        Cow::Borrowed("JsonPath")
    }

    fn json_schema(_generator: &mut schemars::SchemaGenerator) -> schemars::Schema {
        schemars::json_schema!({
            "type": "string",
            "description": "A JSON path: `items[0].qty`, `$.a[\"b.c\"]`. `$` is the whole document."
        })
    }
}

/// A byte range of a value in a document.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Span {
    /// First byte.
    pub start: usize,
    /// One past the last byte.
    pub end: usize,
}

/// Why a path could not be found in a document.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum LocateError {
    /// The document is not JSON.
    #[error("the body is not valid JSON: {0}")]
    NotJson(String),
    /// An object has no such key.
    #[error("no key `{key}` at {at}{}", missing_key_hint(.nearest.as_ref(), .keys))]
    MissingKey {
        /// The path of the object that lacks the key.
        at: JsonPath,
        /// The key asked for.
        key: String,
        /// The key of that object closest to the one asked for.
        nearest: Option<String>,
        /// Up to eight keys of that object, in document order.
        keys: Vec<String>,
    },
    /// An array is shorter than the index.
    #[error("index {index} is out of range at {at}: the array has {len} elements")]
    IndexOutOfRange {
        /// The path of the array.
        at: JsonPath,
        /// The index asked for.
        index: usize,
        /// Its length.
        len: usize,
    },
    /// A key step on something that is not an object, or an index step on
    /// something that is not an array.
    #[error("{at} is {found}, not {wanted}")]
    WrongType {
        /// The path of the value.
        at: JsonPath,
        /// What it is (`a number`, `a string`, ...).
        found: &'static str,
        /// What the step needs (`an object`, `an array`).
        wanted: &'static str,
    },
    /// The document root cannot be removed.
    #[error("the whole document cannot be removed; use --body")]
    RemoveRoot,
    /// An object or array has too many members to edit.
    #[error("more than {MAX_MEMBERS} members in one object or array")]
    TooManyMembers,
    /// More repeats of a removed key than are followed.
    #[error("the key is repeated more than {MAX_REPEATS} times")]
    TooManyRepeats,
}

fn missing_key_hint(nearest: Option<&String>, keys: &[String]) -> String {
    use std::fmt::Write as _;
    let mut out = String::new();
    if let Some(nearest) = nearest {
        let _ = write!(out, "; nearest key is `{nearest}`");
    }
    if !keys.is_empty() {
        let _ = write!(out, " (keys: {})", keys.join(", "));
    }
    out
}

/// Checks that `doc` is valid JSON (and UTF-8, and not too deep).
///
/// # Errors
///
/// [`LocateError::NotJson`] with the parser's message and position.
pub fn validate(doc: &[u8]) -> Result<(), LocateError> {
    serde_json::from_slice::<IgnoredAny>(doc)
        .map(|_| ())
        .map_err(|e| LocateError::NotJson(e.to_string()))
}

/// Whether `doc` is JSON in which some object, at any depth, names one key
/// twice (bn-3pn5, review cr-21i0w9). `false` for text that is not JSON.
///
/// Parsers differ on such a document (most keep the last member, some the
/// first, some refuse it), and every reader here (`serde_json::Value`,
/// [`locate`]) sees only the last: a value under the earlier key is read
/// by no check. A caller that writes request bytes to a file, or must
/// account for every value in them, refuses such a body. Text that is
/// cut after a repeated key counts too (fail closed). Keys are
/// compared decoded (`"a"` and `"\u0061"` are one key). Bounded like
/// [`validate`]: `serde_json` refuses nesting past 128 levels.
#[must_use]
pub fn has_duplicate_key(doc: &[u8]) -> bool {
    /// Deserialises any JSON value; fails on an object that repeats a key.
    struct Unique;

    impl<'de> Deserialize<'de> for Unique {
        fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
            d.deserialize_any(UniqueVisitor)
        }
    }

    struct UniqueVisitor;

    impl<'de> serde::de::Visitor<'de> for UniqueVisitor {
        type Value = Unique;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("any JSON value")
        }

        fn visit_bool<E>(self, _: bool) -> Result<Unique, E> {
            Ok(Unique)
        }
        fn visit_i64<E>(self, _: i64) -> Result<Unique, E> {
            Ok(Unique)
        }
        fn visit_u64<E>(self, _: u64) -> Result<Unique, E> {
            Ok(Unique)
        }
        fn visit_f64<E>(self, _: f64) -> Result<Unique, E> {
            Ok(Unique)
        }
        fn visit_str<E>(self, _: &str) -> Result<Unique, E> {
            Ok(Unique)
        }
        fn visit_unit<E>(self) -> Result<Unique, E> {
            Ok(Unique)
        }

        fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut seq: A) -> Result<Unique, A::Error> {
            while seq.next_element::<Unique>()?.is_some() {}
            Ok(Unique)
        }

        fn visit_map<A: serde::de::MapAccess<'de>>(self, mut map: A) -> Result<Unique, A::Error> {
            let mut keys = std::collections::HashSet::new();
            while let Some(key) = map.next_key::<Cow<'de, str>>()? {
                if !keys.insert(key.into_owned()) {
                    return Err(serde::de::Error::custom(DUPLICATE));
                }
                map.next_value::<Unique>()?;
            }
            Ok(Unique)
        }
    }

    const DUPLICATE: &str = "teapot: duplicate key";
    match serde_json::from_slice::<Unique>(doc) {
        Ok(Unique) => false,
        Err(e) => e.is_data() && e.to_string().starts_with(DUPLICATE),
    }
}

/// Finds the span of the value at `path`.
///
/// # Errors
///
/// [`LocateError`] when `doc` is not JSON or the path is not in it.
pub fn locate(doc: &[u8], path: &JsonPath) -> Result<Span, LocateError> {
    validate(doc)?;
    let scanner = Scan { bytes: doc };
    let start = scanner.skip_ws(0);
    let end = scanner.value_end(start, 0).ok_or_else(malformed)?;
    let mut span = Span { start, end };
    for (n, segment) in path.segments().iter().enumerate() {
        let at = path.prefix(n);
        span = match segment {
            Segment::Key(key) => scanner.find_key(span, key, &at)?,
            Segment::Index(index) => scanner.find_index(span, *index, &at)?,
        };
    }
    Ok(span)
}

/// Returns `doc` with the value at `path` replaced by `value` (JSON text,
/// spliced in as given). Everything else is copied byte for byte.
///
/// # Errors
///
/// [`LocateError`] when `doc` is not JSON or the path is not in it.
pub fn replace(doc: &[u8], path: &JsonPath, value: &[u8]) -> Result<Vec<u8>, LocateError> {
    let span = locate(doc, path)?;
    let mut out = Vec::with_capacity(doc.len() - (span.end - span.start) + value.len());
    out.extend_from_slice(&doc[..span.start]);
    out.extend_from_slice(value);
    out.extend_from_slice(&doc[span.end..]);
    Ok(out)
}

/// One member of an object (key and value) or an element of an array.
struct Member {
    /// First byte: the key's quote, or the element.
    start: usize,
    /// One past the value.
    end: usize,
    /// Whether it is the one the path step names.
    matched: bool,
}

/// Returns `doc` with `value` set at `path`, adding it if need be.
///
/// An existing value is replaced,
/// and a missing last key of an existing object, or an index one past the end
/// of an existing array, is added. The parent must exist; if it does not, the
/// error is the one [`replace`] gives (the path and the nearest key). The
/// rest of the document is copied byte for byte.
///
/// # Errors
///
/// [`LocateError`] when `doc` is not JSON, the parent is not there or is the
/// wrong type, or an array index is more than one past the end.
pub fn add(doc: &[u8], path: &JsonPath, value: &[u8]) -> Result<Vec<u8>, LocateError> {
    let Some((last, parent_path)) = split_last(path) else {
        return replace(doc, path, value);
    };
    let parent = locate(doc, &parent_path)?;
    let scanner = Scan { bytes: doc };
    let members = scanner.members(parent, last, &parent_path)?;
    let text = match last {
        Segment::Key(key) => {
            if members.iter().any(|m| m.matched) {
                return replace(doc, path, value);
            }
            let mut text =
                serde_json::to_vec(key).map_err(|e| LocateError::NotJson(e.to_string()))?;
            text.push(b':');
            text.extend_from_slice(value);
            text
        }
        Segment::Index(index) => {
            if *index < members.len() {
                return replace(doc, path, value);
            }
            if *index > members.len() {
                return Err(LocateError::IndexOutOfRange {
                    at: parent_path,
                    index: *index,
                    len: members.len(),
                });
            }
            value.to_vec()
        }
    };
    let (at, text) = match members.last() {
        Some(last_member) => (last_member.end, [b",".as_slice(), &text].concat()),
        None => (parent.start + 1, text),
    };
    let mut out = Vec::with_capacity(doc.len() + text.len());
    out.extend_from_slice(&doc[..at]);
    out.extend_from_slice(&text);
    out.extend_from_slice(&doc[at..]);
    Ok(out)
}

/// Returns `doc` with the value at `path` removed.
///
/// The key and one comma go with it. The path must exist (else the error is the one [`replace`]
/// gives). A key repeated in the object is removed everywhere (up to 64
/// repeats).
///
/// # Errors
///
/// [`LocateError`] when `doc` is not JSON, the path is not in it, or the path
/// is the whole document.
pub fn remove(doc: &[u8], path: &JsonPath) -> Result<Vec<u8>, LocateError> {
    let mut out = remove_one(doc, path)?;
    if matches!(path.segments().last(), Some(Segment::Key(_))) {
        let mut repeats = 0;
        while locate(&out, path).is_ok() {
            repeats += 1;
            if repeats > MAX_REPEATS {
                return Err(LocateError::TooManyRepeats);
            }
            out = remove_one(&out, path)?;
        }
    }
    Ok(out)
}

fn remove_one(doc: &[u8], path: &JsonPath) -> Result<Vec<u8>, LocateError> {
    let (last, parent_path) = split_last(path).ok_or(LocateError::RemoveRoot)?;
    let parent = locate(doc, &parent_path)?;
    let scanner = Scan { bytes: doc };
    let members = scanner.members(parent, last, &parent_path)?;
    let Some(target) = members.iter().rposition(|m| m.matched) else {
        return Err(match last {
            Segment::Key(key) => scanner.missing_key(parent, key, &parent_path),
            Segment::Index(index) => LocateError::IndexOutOfRange {
                at: parent_path,
                index: *index,
                len: members.len(),
            },
        });
    };
    let (from, to) = if members.len() == 1 {
        (parent.start + 1, parent.end - 1)
    } else if target + 1 < members.len() {
        (members[target].start, members[target + 1].start)
    } else {
        (members[target - 1].end, members[target].end)
    };
    let mut out = Vec::with_capacity(doc.len() - (to - from));
    out.extend_from_slice(&doc[..from]);
    out.extend_from_slice(&doc[to..]);
    Ok(out)
}

fn split_last(path: &JsonPath) -> Option<(&Segment, JsonPath)> {
    let (last, _) = path.segments().split_last()?;
    Some((last, path.prefix(path.segments().len() - 1)))
}

fn malformed() -> LocateError {
    // Unreachable after `validate`; kept as an error rather than a panic.
    LocateError::NotJson("the document could not be scanned".to_owned())
}

/// A scanner over a document `serde_json` has already accepted.
struct Scan<'a> {
    bytes: &'a [u8],
}

impl Scan<'_> {
    fn skip_ws(&self, mut i: usize) -> usize {
        while matches!(self.bytes.get(i), Some(b' ' | b'\t' | b'\r' | b'\n')) {
            i += 1;
        }
        i
    }

    /// End (exclusive) of the value starting at `i`.
    fn value_end(&self, i: usize, depth: usize) -> Option<usize> {
        if depth > MAX_DEPTH {
            return None;
        }
        match *self.bytes.get(i)? {
            b'"' => json_string_end(self.bytes, i),
            open @ (b'{' | b'[') => {
                let close = if open == b'{' { b'}' } else { b']' };
                let mut j = self.skip_ws(i + 1);
                if self.bytes.get(j) == Some(&close) {
                    return Some(j + 1);
                }
                loop {
                    if open == b'{' {
                        j = json_string_end(self.bytes, j)?;
                        j = self.skip_ws(j);
                        if self.bytes.get(j) != Some(&b':') {
                            return None;
                        }
                        j = self.skip_ws(j + 1);
                    }
                    j = self.value_end(j, depth + 1)?;
                    j = self.skip_ws(j);
                    match self.bytes.get(j)? {
                        b',' => j = self.skip_ws(j + 1),
                        c if *c == close => return Some(j + 1),
                        _ => return None,
                    }
                }
            }
            _ => {
                let len = self.bytes[i..]
                    .iter()
                    .take_while(|b| !matches!(b, b',' | b']' | b'}' | b' ' | b'\t' | b'\r' | b'\n'))
                    .count();
                (len > 0).then_some(i + len)
            }
        }
    }

    /// The decoded text of the key string spanning `[start, end)`.
    fn key_text(&self, start: usize, end: usize) -> Option<Cow<'_, str>> {
        let raw = self.bytes.get(start + 1..end.checked_sub(1)?)?;
        if raw.contains(&b'\\') {
            let text: String = serde_json::from_slice(self.bytes.get(start..end)?).ok()?;
            Some(Cow::Owned(text))
        } else {
            std::str::from_utf8(raw).ok().map(Cow::Borrowed)
        }
    }

    fn find_key(&self, within: Span, key: &str, at: &JsonPath) -> Result<Span, LocateError> {
        if self.bytes.get(within.start) != Some(&b'{') {
            return Err(self.wrong_type(within, at, "an object"));
        }
        let mut found = None;
        let mut i = self.skip_ws(within.start + 1);
        if self.bytes.get(i) != Some(&b'}') {
            loop {
                let key_end = json_string_end(self.bytes, i).ok_or_else(malformed)?;
                let name = self.key_text(i, key_end).ok_or_else(malformed)?;
                let colon = self.skip_ws(key_end);
                let value = self.skip_ws(colon + 1);
                let end = self.value_end(value, 1).ok_or_else(malformed)?;
                if name == key {
                    found = Some(Span { start: value, end });
                }
                i = self.skip_ws(end);
                if self.bytes.get(i) == Some(&b',') {
                    i = self.skip_ws(i + 1);
                } else {
                    break;
                }
            }
        }
        found.ok_or_else(|| self.missing_key(within, key, at))
    }

    fn find_index(&self, within: Span, index: usize, at: &JsonPath) -> Result<Span, LocateError> {
        if self.bytes.get(within.start) != Some(&b'[') {
            return Err(self.wrong_type(within, at, "an array"));
        }
        let mut count = 0usize;
        let mut found = None;
        let mut i = self.skip_ws(within.start + 1);
        if self.bytes.get(i) != Some(&b']') {
            loop {
                let end = self.value_end(i, 1).ok_or_else(malformed)?;
                if count == index {
                    found = Some(Span { start: i, end });
                }
                count += 1;
                i = self.skip_ws(end);
                if self.bytes.get(i) == Some(&b',') {
                    i = self.skip_ws(i + 1);
                } else {
                    break;
                }
            }
        }
        found.ok_or_else(|| LocateError::IndexOutOfRange {
            at: at.clone(),
            index,
            len: count,
        })
    }

    /// The members of the object or array at `within`, which `step` (a key
    /// or an index) is a step into.
    fn members(
        &self,
        within: Span,
        step: &Segment,
        at: &JsonPath,
    ) -> Result<Vec<Member>, LocateError> {
        let object = matches!(step, Segment::Key(_));
        let (open, close, wanted) = if object {
            (b'{', b'}', "an object")
        } else {
            (b'[', b']', "an array")
        };
        if self.bytes.get(within.start) != Some(&open) {
            return Err(self.wrong_type(within, at, wanted));
        }
        let mut out = Vec::new();
        let mut i = self.skip_ws(within.start + 1);
        if self.bytes.get(i) == Some(&close) {
            return Ok(out);
        }
        loop {
            if out.len() >= MAX_MEMBERS {
                return Err(LocateError::TooManyMembers);
            }
            let start = i;
            let mut matched = false;
            if let Segment::Key(key) = step {
                let key_end = json_string_end(self.bytes, i).ok_or_else(malformed)?;
                matched = self.key_text(i, key_end).ok_or_else(malformed)? == key.as_str();
                let colon = self.skip_ws(key_end);
                i = self.skip_ws(colon + 1);
            } else if let Segment::Index(index) = step {
                matched = *index == out.len();
            }
            let end = self.value_end(i, 1).ok_or_else(malformed)?;
            out.push(Member {
                start,
                end,
                matched,
            });
            i = self.skip_ws(end);
            if self.bytes.get(i) == Some(&b',') {
                i = self.skip_ws(i + 1);
            } else {
                return Ok(out);
            }
        }
    }

    fn wrong_type(&self, within: Span, at: &JsonPath, wanted: &'static str) -> LocateError {
        let found = match self.bytes.get(within.start) {
            Some(b'{') => "an object",
            Some(b'[') => "an array",
            Some(b'"') => "a string",
            Some(b't' | b'f') => "a boolean",
            Some(b'n') => "null",
            _ => "a number",
        };
        LocateError::WrongType {
            at: at.clone(),
            found,
            wanted,
        }
    }

    /// Builds the error for a key the object lacks, reading its keys again
    /// (capped) to name the nearest.
    fn missing_key(&self, within: Span, key: &str, at: &JsonPath) -> LocateError {
        let mut keys: Vec<String> = Vec::new();
        let mut i = self.skip_ws(within.start + 1);
        while keys.len() < MAX_SCANNED_KEYS && self.bytes.get(i) == Some(&b'"') {
            let Some(key_end) = json_string_end(self.bytes, i) else {
                break;
            };
            if let Some(name) = self.key_text(i, key_end) {
                keys.push(name.into_owned());
            }
            let colon = self.skip_ws(key_end);
            let value = self.skip_ws(colon + 1);
            let Some(end) = self.value_end(value, 1) else {
                break;
            };
            i = self.skip_ws(end);
            if self.bytes.get(i) == Some(&b',') {
                i = self.skip_ws(i + 1);
            } else {
                break;
            }
        }
        let nearest = nearest(key, keys.iter().map(String::as_str)).map(str::to_owned);
        keys.truncate(MAX_LISTED_KEYS);
        LocateError::MissingKey {
            at: at.clone(),
            key: key.to_owned(),
            nearest,
            keys,
        }
    }
}

/// The candidate closest to `wanted` by edit distance, ignoring case; the
/// first of equals. `None` when there are no candidates. Long names are
/// compared by their first 64 characters, so the cost is bounded.
#[must_use]
pub fn nearest<'a>(wanted: &str, candidates: impl Iterator<Item = &'a str>) -> Option<&'a str> {
    let wanted: Vec<char> = wanted
        .chars()
        .take(NEAREST_PREFIX)
        .flat_map(char::to_lowercase)
        .collect();
    candidates
        .take(MAX_SCANNED_KEYS)
        .map(|candidate| {
            let chars: Vec<char> = candidate
                .chars()
                .take(NEAREST_PREFIX)
                .flat_map(char::to_lowercase)
                .collect();
            (distance(&wanted, &chars), candidate)
        })
        .min_by_key(|(d, _)| *d)
        .map(|(_, candidate)| candidate)
}

/// Levenshtein distance.
fn distance(a: &[char], b: &[char]) -> usize {
    let mut row: Vec<usize> = (0..=b.len()).collect();
    for (i, ca) in a.iter().enumerate() {
        let mut diagonal = row[0];
        row[0] = i + 1;
        for (j, cb) in b.iter().enumerate() {
            let above = row[j + 1];
            row[j + 1] = (diagonal + usize::from(ca != cb))
                .min(above + 1)
                .min(row[j] + 1);
            diagonal = above;
        }
    }
    row[b.len()]
}

#[cfg(test)]
mod tests {
    #[test]
    fn duplicate_keys_are_found_at_any_depth() {
        for doc in [
            r#"{"a":1,"a":2}"#,
            r#"{"username":"alice","password":"FIRST-SECRET-123","password":"SECOND-SECRET-456"}"#,
            r#"{"x":{"y":[{"p":1,"q":2,"p":3}]}}"#,
            r#"[1,{"k":"v","k":"w"}]"#,
            r#"{"a":1,"\u0061":2}"#,
            // Cut after the repeat: found all the same (fail closed).
            r#"{"a":1,"a":2"#,
        ] {
            assert!(has_duplicate_key(doc.as_bytes()), "{doc}");
        }
        for doc in [
            r#"{"a":1,"b":{"a":2},"c":[{"a":3},{"a":4}]}"#,
            "{}",
            "[]",
            "1",
            r#""a""#,
            "not json",
            "",
            r#"{"a":1} {"a":1}"#,
        ] {
            assert!(!has_duplicate_key(doc.as_bytes()), "{doc}");
        }
    }

    use proptest::prelude::*;

    use super::*;

    fn path(text: &str) -> JsonPath {
        JsonPath::parse(text).unwrap_or_default()
    }

    #[test]
    fn parses_the_forms() {
        use Segment::{Index, Key};
        assert_eq!(
            path("items[0].qty").segments(),
            [Key("items".into()), Index(0), Key("qty".into())]
        );
        assert_eq!(path("$.a.b"), path("a.b"));
        assert_eq!(path("a[\"b.c\"][2]").segments()[1], Key("b.c".into()));
        assert!(path("").is_root());
        assert!(path("$").is_root());
        assert_eq!(path("$x").segments(), [Key("$x".into())]);
        assert_eq!(path("a-b_c").to_string(), "a-b_c");
    }

    #[test]
    fn rooted_and_collapsed_forms() {
        let p = path("items[0].qty");
        assert_eq!(p.rooted().to_string(), "$.items[0].qty");
        assert_eq!(p.collapsed().to_string(), "$.items[].qty");
        assert_eq!(JsonPath::parse(&p.rooted().to_string()), Ok(p));
        let quoted = path("[\"a.b\"][3]");
        assert_eq!(quoted.rooted().to_string(), "$[\"a.b\"][3]");
        assert_eq!(JsonPath::parse(&quoted.rooted().to_string()), Ok(quoted));
        assert_eq!(JsonPath::default().rooted().to_string(), "$");
        assert_eq!(path("[0][1]").collapsed().to_string(), "$[][]");
    }

    #[test]
    fn rejects_bad_paths() {
        for bad in [
            "a..b",
            "a.",
            "a[",
            "a[x]",
            "a[1",
            "a]b",
            "a[\"x",
            "a[99999999999999999999]",
            "a[0]c",
        ] {
            assert!(JsonPath::parse(bad).is_err(), "{bad:?} should not parse");
        }
        assert_eq!(
            path("a b[0]").segments().len(),
            2,
            "spaces are part of a bare key"
        );
    }

    #[test]
    fn prefix_stops_at_equals() {
        let (parsed, used) = JsonPath::parse_prefix("a[\"x=y\"].b=5").unwrap_or_default();
        assert_eq!(&"a[\"x=y\"].b=5"[used..], "=5");
        assert_eq!(parsed.segments().len(), 3);
    }

    fn set(doc: &str, p: &str, value: &str) -> Result<String, LocateError> {
        replace(doc.as_bytes(), &path(p), value.as_bytes())
            .map(|b| String::from_utf8(b).unwrap_or_default())
    }

    #[test]
    fn splices_without_touching_the_rest() {
        let doc = "{ \"z\": 1,\n  \"items\": [ {\"sku\":\"a\", \"qty\": 2.50 } , {\"qty\":3} ],\n  \"a\":1 , \"a\":2 }";
        assert_eq!(
            set(doc, "items[0].qty", "-1").as_deref(),
            Ok(
                "{ \"z\": 1,\n  \"items\": [ {\"sku\":\"a\", \"qty\": -1 } , {\"qty\":3} ],\n  \"a\":1 , \"a\":2 }"
            )
        );
        // The last of duplicate keys is the one that counts.
        assert_eq!(
            set(doc, "a", "9").as_deref(),
            Ok(&*doc.replace("\"a\":2", "\"a\":9"))
        );
        assert_eq!(set("[1,2]", "", "{}").as_deref(), Ok("{}"));
        assert_eq!(
            set("{\"a\\u0062\":1}", "ab", "2").as_deref(),
            Ok("{\"a\\u0062\":2}")
        );
        assert_eq!(set("{\"a\":[]}", "a", "[1]").as_deref(), Ok("{\"a\":[1]}"));
    }

    fn adds_and_removes(doc: &str, p: &str, value: Option<&str>) -> Result<String, LocateError> {
        let out = value.map_or_else(
            || remove(doc.as_bytes(), &path(p)),
            |v| add(doc.as_bytes(), &path(p), v.as_bytes()),
        );
        out.map(|b| String::from_utf8(b).unwrap_or_default())
    }

    #[test]
    fn add_sets_or_adds_with_exact_bytes() {
        let a = |d, p, v| adds_and_removes(d, p, Some(v));
        // Existing: replaced like `replace`.
        assert_eq!(a("{\"a\": 1}", "a", "2").as_deref(), Ok("{\"a\": 2}"));
        // Absent last key: added after the last member.
        assert_eq!(
            a("{ \"a\": 1 }", "b", "true").as_deref(),
            Ok("{ \"a\": 1,\"b\":true }")
        );
        assert_eq!(a("{}", "b", "\"x\"").as_deref(), Ok("{\"b\":\"x\"}"));
        assert_eq!(a("{ }", "b", "1").as_deref(), Ok("{\"b\":1 }"));
        assert_eq!(
            a("{\"u\":{\"id\":1}}", "u.admin", "true").as_deref(),
            Ok("{\"u\":{\"id\":1,\"admin\":true}}")
        );
        assert_eq!(a("{}", "[\"a b\"]", "1").as_deref(), Ok("{\"a b\":1}"));
        // Arrays: index one past the end appends.
        assert_eq!(a("[1,2]", "[2]", "3").as_deref(), Ok("[1,2,3]"));
        assert_eq!(a("[]", "[0]", "3").as_deref(), Ok("[3]"));
        assert_eq!(a("[1,2]", "[0]", "9").as_deref(), Ok("[9,2]"));
        assert!(matches!(
            a("[1,2]", "[4]", "3"),
            Err(LocateError::IndexOutOfRange {
                index: 4,
                len: 2,
                ..
            })
        ));
        // The parent must exist: the same nearest-key error.
        let err = a("{\"items\":[{\"qty\":1}]}", "itmes[0].x", "1").expect_err("no parent");
        assert!(err.to_string().contains("nearest key is `items`"), "{err}");
        let err = a("{\"a\":1}", "a.b", "1").expect_err("wrong type");
        assert_eq!(err.to_string(), "a is a number, not an object");
        assert_eq!(a("{\"a\":1}", "", "[]").as_deref(), Ok("[]"));
    }

    #[test]
    fn remove_takes_out_the_member_and_one_comma() {
        let r = |d, p| adds_and_removes(d, p, None);
        assert_eq!(
            r("{\"a\":1,\"b\":2,\"c\":3}", "b").as_deref(),
            Ok("{\"a\":1,\"c\":3}")
        );
        assert_eq!(r("{\"a\":1,\"b\":2}", "b").as_deref(), Ok("{\"a\":1}"));
        assert_eq!(r("{\"a\":1,\"b\":2}", "a").as_deref(), Ok("{\"b\":2}"));
        assert_eq!(r("{ \"a\": 1 }", "a").as_deref(), Ok("{}"));
        assert_eq!(
            r("{\n  \"a\": 1,\n  \"b\": 2\n}", "a").as_deref(),
            Ok("{\n  \"b\": 2\n}")
        );
        assert_eq!(r("[1,2,3]", "[1]").as_deref(), Ok("[1,3]"));
        assert_eq!(r("[1,2,3]", "[2]").as_deref(), Ok("[1,2]"));
        assert_eq!(r("[1]", "[0]").as_deref(), Ok("[]"));
        assert_eq!(
            r("{\"a\":1,\"a\":2,\"b\":3}", "a").as_deref(),
            Ok("{\"b\":3}")
        );
        assert_eq!(
            r("{\"i\":[{\"q\":1,\"s\":2}]}", "i[0].q").as_deref(),
            Ok("{\"i\":[{\"s\":2}]}")
        );
        let err = r("{\"csrf\":\"t\",\"user\":1}", "csrt").expect_err("absent");
        assert_eq!(
            err.to_string(),
            "no key `csrt` at $; nearest key is `csrf` (keys: csrf, user)"
        );
        assert!(matches!(
            r("[1]", "[3]"),
            Err(LocateError::IndexOutOfRange { .. })
        ));
        assert_eq!(r("{}", ""), Err(LocateError::RemoveRoot));
    }

    #[test]
    fn missing_key_names_the_path_and_nearest_key() {
        let doc = r#"{"items":[{"sku":"a","qty":2}]}"#;
        let err = set(doc, "items[0].qyt", "1").expect_err("should fail");
        assert_eq!(
            err.to_string(),
            "no key `qyt` at items[0]; nearest key is `qty` (keys: sku, qty)"
        );
        let err = set(doc, "itmes", "1").expect_err("should fail");
        assert!(matches!(&err, LocateError::MissingKey { nearest: Some(n), .. } if n == "items"));
        let err = set(doc, "items[3]", "1").expect_err("should fail");
        assert_eq!(
            err,
            LocateError::IndexOutOfRange {
                at: path("items"),
                index: 3,
                len: 1
            }
        );
        let err = set(doc, "items[0].qty.x", "1").expect_err("should fail");
        assert_eq!(err.to_string(), "items[0].qty is a number, not an object");
        assert!(set("{", "a", "1").is_err());
        assert!(set("", "a", "1").is_err());
    }

    #[test]
    fn deep_documents_are_refused_not_followed() {
        let deep = format!("{}1{}", "[".repeat(5000), "]".repeat(5000));
        assert!(matches!(
            locate(deep.as_bytes(), &JsonPath::default()),
            Err(LocateError::NotJson(_))
        ));
    }

    fn segment() -> impl Strategy<Value = Segment> {
        prop_oneof![
            (0usize..1000).prop_map(Segment::Index),
            "[a-zA-Z0-9_ .\\[\\]=\"\\\\$-]{0,6}".prop_map(Segment::Key),
        ]
    }

    proptest! {
        #[test]
        fn path_text_round_trips(segments in proptest::collection::vec(segment(), 0..6)) {
            let original = JsonPath::new(segments);
            let text = original.to_string();
            let parsed = if text == "$" { Ok(JsonPath::default()) } else { JsonPath::parse(&text) };
            prop_assert_eq!(parsed, Ok(original));
        }

        #[test]
        fn path_parser_never_panics(text in "\\PC{0,40}") {
            let _ = JsonPath::parse(&text);
            let _ = JsonPath::parse_prefix(&text);
        }

        #[test]
        fn locate_never_panics_on_any_bytes(doc in proptest::collection::vec(any::<u8>(), 0..200)) {
            let _ = locate(&doc, &path("a[0].b"));
            let _ = replace(&doc, &path(""), b"1");
        }

        #[test]
        fn add_and_remove_never_panic(doc in proptest::collection::vec(any::<u8>(), 0..200)) {
            let _ = add(&doc, &path("a[0].b"), b"1");
            let _ = add(&doc, &path("a"), b"1");
            let _ = remove(&doc, &path("a[0].b"));
            let _ = remove(&doc, &path("[1]"));
        }

        #[test]
        fn add_then_remove_gives_back_the_same_document(
            keys in proptest::collection::vec("[a-z]{1,4}", 0..5),
            value in any::<i32>(),
        ) {
            let mut unique: Vec<String> = Vec::new();
            for k in keys { if !unique.contains(&k) { unique.push(k); } }
            let body = format!(
                "{{{}}}",
                unique.iter().enumerate().map(|(i, k)| format!("\"{k}\": {i}")).collect::<Vec<_>>().join(",\n ")
            );
            let new = JsonPath::new(vec![Segment::Key("NEW".into())]);
            let added = add(body.as_bytes(), &new, value.to_string().as_bytes());
            let added = added.map_err(|e| TestCaseError::fail(e.to_string()))?;
            prop_assert!(validate(&added).is_ok());
            let removed = remove(&added, &new).map_err(|e| TestCaseError::fail(e.to_string()))?;
            let (a, b): (serde_json::Value, serde_json::Value) = (
                serde_json::from_slice(&removed).map_err(|e| TestCaseError::fail(e.to_string()))?,
                serde_json::from_str(&body).map_err(|e| TestCaseError::fail(e.to_string()))?,
            );
            prop_assert_eq!(a, b);
        }

        #[test]
        fn setting_a_leaf_keeps_the_rest(
            keys in proptest::collection::vec("[a-z]{1,5}", 1..5),
            value in any::<i32>(),
        ) {
            // A document with distinct keys, set one key to a new number: the
            // result is valid JSON and every other key keeps its text.
            let mut unique: Vec<String> = Vec::new();
            for k in keys { if !unique.contains(&k) { unique.push(k); } }
            let body = format!(
                "{{ {} }}",
                unique.iter().enumerate().map(|(i, k)| format!("\"{k}\" :  {i}")).collect::<Vec<_>>().join(" ,\n")
            );
            let target = &unique[0];
            let out = replace(body.as_bytes(), &JsonPath::new(vec![Segment::Key(target.clone())]), value.to_string().as_bytes());
            prop_assert!(out.is_ok());
            let out = String::from_utf8(out.unwrap_or_default()).unwrap_or_default();
            let expect = body.replacen(&format!("\"{target}\" :  0"), &format!("\"{target}\" :  {value}"), 1);
            prop_assert_eq!(out, expect);
        }
    }
}
