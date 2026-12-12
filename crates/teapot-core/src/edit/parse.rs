//! Parsing `--set`, `--header` and `--body` arguments into edits.
//!
//! Locations: `json:`, `form:`, `query:`, `cookie:`, `path:`, `method:`,
//! `header:`. Errors name the edit and the nearest valid location or key.
//!
//! This module reads no file. A value written `@name` (or `-` for `--body`)
//! is handed to a [`SourceReader`] the caller supplies, which returns the
//! bytes or a reason; [`NoSources`] refuses every one. `@@x` writes the literal
//! text `@x`. A value read from a file loses one trailing newline when it is
//! used as text (a JSON value that does not parse, or a form, query, cookie,
//! path, method or header value); a `--body` is taken exactly.
//!
//! Hostile input: a value over [`MAX_VALUE_BYTES`] and a list over
//! [`MAX_EDITS`] are refused; nothing here panics.
//!
//! Owner: bn-29j.

use std::num::NonZeroU32;

use super::json_path::{self, JsonPath};
use super::{
    Edit, EditList, FieldProblem, Location, MAX_BODY_BYTES, MAX_VALUE_BYTES, ParseError,
    ParseErrorKind, WholeRequest,
};
use crate::codec::event::Event;
use crate::codec::head::{Feed, HeadParser, MessageKind};
use crate::codec::limits::Limits;
use crate::codec::scan::is_tchar;
use crate::flow::{Headers, StatusLine, WireBytes};

/// Something a value can be read from besides the command line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Source {
    /// `@path`: a file.
    File(String),
    /// `-` (for `--body`) or `@-`: standard input.
    Stdin,
}

impl Source {
    fn describe(&self) -> String {
        match self {
            Self::File(path) => format!("file `{path}`"),
            Self::Stdin => "standard input".to_owned(),
        }
    }
}

/// Reads the sources the parser meets. The caller does the I/O (core has
/// none), and should read no more than [`MAX_VALUE_BYTES`] + 1 bytes: a longer
/// result is refused.
pub trait SourceReader {
    /// The bytes of `source`, or a reason it cannot be read.
    ///
    /// # Errors
    ///
    /// A message for the user.
    fn read(&mut self, source: &Source) -> Result<Vec<u8>, String>;
}

impl<F: FnMut(&Source) -> Result<Vec<u8>, String>> SourceReader for F {
    fn read(&mut self, source: &Source) -> Result<Vec<u8>, String> {
        self(source)
    }
}

/// A reader for callers with no files (a script, a test): every source is
/// refused.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoSources;

impl SourceReader for NoSources {
    fn read(&mut self, _source: &Source) -> Result<Vec<u8>, String> {
        Err("reading files is not available here".to_owned())
    }
}

/// The edit flags of one command, as the CLI parsed them.
#[derive(Debug, Clone, Copy, Default)]
pub struct EditArgs<'a> {
    /// Each `--set` argument.
    pub sets: &'a [String],
    /// Each `--header` argument.
    pub headers: &'a [String],
    /// The `--body` argument.
    pub body: Option<&'a str>,
}

/// Parses the flags of one command into an edit list, in the order they
/// apply: `--body`, each `--set`, each `--header`.
///
/// # Errors
///
/// The first argument that does not parse, as a [`ParseError`].
pub fn parse_edits(
    args: &EditArgs<'_>,
    reader: &mut dyn SourceReader,
) -> Result<EditList, ParseError> {
    let mut list = EditList::new();
    if let Some(body) = args.body {
        list.push(parse_body(body, reader)?)?;
    }
    for set in args.sets {
        list.push(parse_set(set, reader)?)?;
    }
    for header in args.headers {
        list.push(parse_header(header)?)?;
    }
    Ok(list)
}

/// Parses one `--set <location>:<path>=<value>`.
///
/// For `path:` and `method:` the whole text after the colon is the value, and
/// one leading `=` is dropped: `path:=/v2/x` and `path:/v2/x` are the same.
///
/// # Errors
///
/// A [`ParseError`] naming the argument; for an unknown location it names the
/// nearest one.
pub fn parse_set(arg: &str, reader: &mut dyn SourceReader) -> Result<Edit, ParseError> {
    parse_set_inner(arg, reader).map_err(|kind| ParseError::new(&shown_set(arg), kind))
}

/// `--set ARG` as an error names it (bn-13yf): the location, path and name
/// kept, the value withheld; a value `@FILE` is a file name and kept. A
/// value typed on a command line may be a credential under any name.
fn shown_set(arg: &str) -> String {
    const V: &str = super::VALUE_WITHHELD;
    match arg.split_once('=') {
        Some((point, value)) if value.starts_with('@') && !value.starts_with("@@") => {
            format!("--set {point}={value}")
        }
        Some((point, _)) => format!("--set {point}={V}"),
        // A removal (`query-:name`) names a field and writes nothing.
        None => match arg.split_once(':') {
            Some((location, _)) if location.trim_end().ends_with('-') => format!("--set {arg}"),
            Some((location, _)) => format!("--set {location}:{V}"),
            None => format!("--set {V}"),
        },
    }
}

/// `--header ARG` as an error names it (bn-13yf): the name kept, the value
/// withheld whatever the name. Text with no colon may be the value alone.
fn shown_header(arg: &str) -> String {
    const V: &str = super::VALUE_WITHHELD;
    match arg.split_once(':') {
        Some((name, value)) if value.trim().is_empty() => format!("--header {name}:"),
        Some((name, _)) => format!("--header {name}: {V}"),
        None => format!("--header {V}"),
    }
}

fn parse_set_inner(arg: &str, reader: &mut dyn SourceReader) -> Result<Edit, ParseErrorKind> {
    let (location_text, rest) = arg.split_once(':').ok_or(ParseErrorKind::NoLocation)?;
    if let Some((base, nth)) = location_text.split_once('#') {
        return parse_nth(base.trim(), nth.trim(), rest, reader);
    }
    let location = Location::from_name(location_text.trim()).ok_or_else(|| {
        ParseErrorKind::UnknownLocation {
            // bn-13yf: never cut before the record.
            given: crate::redact::cut_for_message(location_text, 40),
            nearest: json_path::nearest(location_text, Location::ALL.iter().map(|l| l.name())),
        }
    })?;
    match location {
        Location::Json | Location::JsonAdd => {
            let (path, used) = JsonPath::parse_prefix(rest)?;
            let value = rest[used..]
                .strip_prefix('=')
                .ok_or(ParseErrorKind::MissingValue { location })?;
            let value = resolve(value, reader)?;
            let value = json_value(&value);
            Ok(if location == Location::Json {
                Edit::Json { path, value }
            } else {
                Edit::JsonAdd { path, value }
            })
        }
        Location::JsonRemove => Ok(Edit::JsonRemove {
            path: JsonPath::parse(rest)?,
        }),
        Location::FormRemove | Location::QueryRemove | Location::CookieRemove => {
            if rest.is_empty() {
                return Err(FieldProblem::Empty { what: "name" }.into());
            }
            let name = rest.to_owned();
            Ok(match location {
                Location::FormRemove => Edit::FormRemove { name },
                Location::QueryRemove => Edit::QueryRemove { name },
                _ => Edit::CookieRemove { name },
            })
        }
        Location::Form | Location::Query | Location::Cookie => {
            let (name, value) = rest
                .split_once('=')
                .ok_or(ParseErrorKind::MissingValue { location })?;
            if name.is_empty() {
                return Err(FieldProblem::Empty { what: "name" }.into());
            }
            let value = resolve(value, reader)?.into_text()?;
            let name = name.to_owned();
            match location {
                Location::Form => Ok(Edit::Form { name, value }),
                Location::Query => Ok(Edit::Query { name, value }),
                _ => {
                    check_cookie(&name, &value)?;
                    Ok(Edit::Cookie { name, value })
                }
            }
        }
        Location::Path => {
            let value = resolve(rest.strip_prefix('=').unwrap_or(rest), reader)?.into_text()?;
            check_path(&value)?;
            Ok(Edit::Path { value })
        }
        Location::Method => {
            let value = resolve(rest.strip_prefix('=').unwrap_or(rest), reader)?.into_text()?;
            check_method(&value)?;
            Ok(Edit::Method { value })
        }
        Location::Header => {
            let (name, value) = rest
                .split_once('=')
                .ok_or(ParseErrorKind::MissingValue { location })?;
            let value = resolve(value, reader)?.into_text()?;
            Ok(header_edit(name, &value)?)
        }
    }
}

/// `form#<n>:<name>=<value>` and `query#<n>:<name>=<value>` (bn-3pn5):
/// the `n`th field of that name, from 1.
fn parse_nth(
    base: &str,
    nth: &str,
    rest: &str,
    reader: &mut dyn SourceReader,
) -> Result<Edit, ParseErrorKind> {
    let location = Location::from_name(base)
        .filter(|l| matches!(l, Location::Form | Location::Query))
        .ok_or(ParseErrorKind::BadOccurrence)?;
    let nth = nth
        .parse::<NonZeroU32>()
        .ok()
        .filter(|_| nth.bytes().all(|b| b.is_ascii_digit()))
        .ok_or(ParseErrorKind::BadOccurrence)?;
    let (name, value) = rest
        .split_once('=')
        .ok_or(ParseErrorKind::MissingValue { location })?;
    if name.is_empty() {
        return Err(FieldProblem::Empty { what: "name" }.into());
    }
    let value = resolve(value, reader)?.into_text()?;
    let name = name.to_owned();
    Ok(if location == Location::Form {
        Edit::FormNth { name, nth, value }
    } else {
        Edit::QueryNth { name, nth, value }
    })
}

/// Parses one `--header 'Name: value'`. `Name:` with nothing after the colon
/// removes the header.
///
/// # Errors
///
/// A [`ParseError`] when there is no colon or the name or value cannot be
/// written.
pub fn parse_header(arg: &str) -> Result<Edit, ParseError> {
    let wrap = |kind| ParseError::new(&shown_header(arg), kind);
    let (name, value) = arg
        .split_once(':')
        .ok_or_else(|| wrap(ParseErrorKind::HeaderNoColon))?;
    header_edit(name, value.trim_matches([' ', '\t'])).map_err(|p| wrap(p.into()))
}

fn header_edit(name: &str, value: &str) -> Result<Edit, FieldProblem> {
    check_header_name(name)?;
    let value = if value.is_empty() {
        None
    } else {
        check_header_value(value)?;
        Some(value.to_owned())
    };
    Ok(Edit::Header {
        name: name.to_owned(),
        value,
    })
}

/// Parses one `--body <text|@file|->`.
///
/// # Errors
///
/// A [`ParseError`] when the source cannot be read or the body is over
/// [`MAX_VALUE_BYTES`].
pub fn parse_body(arg: &str, reader: &mut dyn SourceReader) -> Result<Edit, ParseError> {
    let wrap = |kind| ParseError::new("--body", kind);
    let resolved = if arg == "-" {
        read_source(&Source::Stdin, reader).map_err(wrap)?
    } else {
        resolve(arg, reader).map_err(wrap)?
    };
    Ok(Edit::Body {
        content: WireBytes(resolved.bytes),
    })
}

/// Parses the TUI editor's whole request text into one edit that replaces the
/// start line, the headers and the body.
///
/// The head is read with the M1 codec, so bare LF line ends are accepted. The
/// text up to its first blank line is the head and the rest is the body; a text
/// with no blank line is all head. Content-Length need not be right: it is
/// corrected when the request is written.
///
/// # Errors
///
/// A [`ParseError`] when the text is over [`MAX_BODY_BYTES`], the head is over
/// the codec's limits, or the first line is not a request line.
pub fn parse_request_text(text: &[u8]) -> Result<Edit, ParseError> {
    let wrap = |reason: &str| {
        ParseError::new(
            "the whole-request edit",
            ParseErrorKind::Request(reason.to_owned()),
        )
    };
    if text.len() > MAX_BODY_BYTES {
        return Err(ParseError::new(
            "the whole-request edit",
            ParseErrorKind::TooLarge {
                len: text.len(),
                limit: MAX_BODY_BYTES,
            },
        ));
    }
    let mut parser = HeadParser::new(MessageKind::Request, Limits::default());
    let (done, body) = match parser.feed(text) {
        Feed::Done(done) => {
            let body = text.get(done.consumed..).unwrap_or_default();
            (done, body)
        }
        Feed::NeedMore => match parser.feed(b"\r\n\r\n") {
            Feed::Done(done) => (done, &[][..]),
            Feed::NeedMore => return Err(wrap("the head does not end")),
        },
    };
    let Event::Head(head) = done.event else {
        return Err(wrap("the head is over the size limits"));
    };
    let Some(line) = head.start.request_line().cloned() else {
        return Err(wrap("the first line is not `METHOD target HTTP/1.1`"));
    };
    Ok(Edit::Request {
        request: WholeRequest {
            line,
            headers: head.headers,
            body: WireBytes(body.to_vec()),
        },
    })
}

/// A whole response as the intercept editor writes it: status line, headers
/// and body (bn-1vwv).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResponseText {
    /// The status line.
    pub line: StatusLine,
    /// The headers, in order.
    pub headers: Headers,
    /// The body: the text after the first blank line.
    pub body: Vec<u8>,
}

/// Parses a whole response text: the status line, the headers and the body.
///
/// Read like [`parse_request_text`]: bare LF line ends are accepted, the text
/// up to the first blank line is the head, the rest is the body, and
/// `Content-Length` need not be right (it is corrected when the response is
/// written).
///
/// # Errors
///
/// A [`ParseError`] when the text is over [`MAX_BODY_BYTES`], the head is over
/// the codec's limits, or the first line is not a status line.
pub fn parse_response_text(text: &[u8]) -> Result<ResponseText, ParseError> {
    let wrap = |reason: &str| {
        ParseError::new(
            "the whole-response edit",
            ParseErrorKind::Request(reason.to_owned()),
        )
    };
    if text.len() > MAX_BODY_BYTES {
        return Err(ParseError::new(
            "the whole-response edit",
            ParseErrorKind::TooLarge {
                len: text.len(),
                limit: MAX_BODY_BYTES,
            },
        ));
    }
    let mut parser = HeadParser::new(MessageKind::Response, Limits::default());
    let (done, body) = match parser.feed(text) {
        Feed::Done(done) => {
            let body = text.get(done.consumed..).unwrap_or_default();
            (done, body)
        }
        Feed::NeedMore => match parser.feed(b"\r\n\r\n") {
            Feed::Done(done) => (done, &[][..]),
            Feed::NeedMore => return Err(wrap("the head does not end")),
        },
    };
    let Event::Head(head) = done.event else {
        return Err(wrap("the head is over the size limits"));
    };
    let Some(line) = head.start.status_line().cloned() else {
        return Err(wrap("the first line is not `HTTP/1.1 STATUS reason`"));
    };
    Ok(ResponseText {
        line,
        headers: head.headers,
        body: body.to_vec(),
    })
}

/// A value after `@file` resolution.
struct Resolved {
    bytes: Vec<u8>,
    /// What it was read from, when it was read.
    source: Option<Source>,
}

impl Resolved {
    /// The value as text: UTF-8, one trailing newline dropped for a file.
    fn into_text(self) -> Result<String, ParseErrorKind> {
        let what = self.source.as_ref().map(Source::describe);
        let mut text = String::from_utf8(self.bytes).map_err(|_| ParseErrorKind::NotUtf8 {
            what: what.clone().unwrap_or_else(|| "the argument".to_owned()),
        })?;
        if what.is_some() {
            trim_one_newline(&mut text);
        }
        Ok(text)
    }
}

fn trim_one_newline(text: &mut String) {
    if text.ends_with('\n') {
        text.pop();
        if text.ends_with('\r') {
            text.pop();
        }
    }
}

fn read_source(source: &Source, reader: &mut dyn SourceReader) -> Result<Resolved, ParseErrorKind> {
    let bytes = reader
        .read(source)
        .map_err(|reason| ParseErrorKind::Source {
            what: source.describe(),
            reason,
        })?;
    check_len(bytes.len())?;
    Ok(Resolved {
        bytes,
        source: Some(source.clone()),
    })
}

const fn check_len(len: usize) -> Result<(), ParseErrorKind> {
    if len > MAX_VALUE_BYTES {
        Err(ParseErrorKind::TooLarge {
            len,
            limit: MAX_VALUE_BYTES,
        })
    } else {
        Ok(())
    }
}

/// Resolves `@file`, `@-` and `@@literal`; anything else is itself.
fn resolve(raw: &str, reader: &mut dyn SourceReader) -> Result<Resolved, ParseErrorKind> {
    if let Some(literal) = raw.strip_prefix("@@") {
        let text = format!("@{literal}");
        check_len(text.len())?;
        return Ok(Resolved {
            bytes: text.into_bytes(),
            source: None,
        });
    }
    if raw == "@-" {
        return read_source(&Source::Stdin, reader);
    }
    if let Some(path) = raw.strip_prefix('@').filter(|path| !path.is_empty()) {
        return read_source(&Source::File(path.to_owned()), reader);
    }
    check_len(raw.len())?;
    Ok(Resolved {
        bytes: raw.as_bytes().to_vec(),
        source: None,
    })
}

/// A `json:` value: JSON when it parses, else a string.
fn json_value(value: &Resolved) -> serde_json::Value {
    serde_json::from_slice(&value.bytes).unwrap_or_else(|_| {
        let mut text = String::from_utf8_lossy(&value.bytes).into_owned();
        if value.source.is_some() {
            trim_one_newline(&mut text);
        }
        serde_json::Value::String(text)
    })
}

fn first_bad(bytes: &[u8], bad: impl Fn(u8) -> bool) -> Option<(usize, u8)> {
    bytes.iter().position(|&b| bad(b)).map(|i| (i, bytes[i]))
}

/// A header name: a non-empty token.
pub(crate) fn check_header_name(name: &str) -> Result<(), FieldProblem> {
    check_token("header name", name.as_bytes())
}

/// A method: a non-empty token.
pub(crate) fn check_method(method: &str) -> Result<(), FieldProblem> {
    check_token("method", method.as_bytes())
}

pub(crate) fn check_token(what: &'static str, bytes: &[u8]) -> Result<(), FieldProblem> {
    if bytes.is_empty() {
        return Err(FieldProblem::Empty { what });
    }
    match first_bad(bytes, |b| !is_tchar(b)) {
        Some((offset, byte)) => Err(FieldProblem::Byte { what, byte, offset }),
        None => Ok(()),
    }
}

/// A header value: no CR, LF, NUL or other control byte but tab.
pub(crate) fn check_header_value(value: &str) -> Result<(), FieldProblem> {
    check_text("header value", value.as_bytes())
}

pub(crate) fn check_text(what: &'static str, bytes: &[u8]) -> Result<(), FieldProblem> {
    match first_bad(bytes, |b| (b < 0x20 && b != b'\t') || b == 0x7f) {
        Some((offset, byte)) => Err(FieldProblem::Byte { what, byte, offset }),
        None => Ok(()),
    }
}

/// A request path: starts with `/`, no space, control byte, `?` or `#`.
pub(crate) fn check_path(path: &str) -> Result<(), FieldProblem> {
    if !path.starts_with('/')
        || first_bad(path.as_bytes(), |b| {
            b <= b' ' || b == 0x7f || b == b'?' || b == b'#'
        })
        .is_some()
    {
        return Err(FieldProblem::PathForm);
    }
    Ok(())
}

/// A cookie: a token name and a value with no `;` and no control byte.
pub(crate) fn check_cookie(name: &str, value: &str) -> Result<(), FieldProblem> {
    check_token("cookie name", name.as_bytes())?;
    check_text("cookie value", value.as_bytes())?;
    match first_bad(value.as_bytes(), |b| b == b';') {
        Some((offset, byte)) => Err(FieldProblem::Byte {
            what: "cookie value",
            byte,
            offset,
        }),
        None => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn set(arg: &str) -> Result<Edit, ParseError> {
        parse_set(arg, &mut NoSources)
    }

    /// TESTMARKER-13yf-edit-display: one edit of every kind, each value a
    /// marker; neither `Display` nor `Debug` shows a value. The match has no
    /// wildcard: a new kind of edit does not compile until it is here.
    #[test]
    fn no_edit_shows_its_value() {
        const M: &str = "OPAQUE-M13";
        let path = JsonPath::parse_prefix("a").expect("path").0;
        let every = vec![
            Edit::Json {
                path: path.clone(),
                value: json!(M),
            },
            Edit::JsonAdd {
                path: path.clone(),
                value: json!({ "k": M }),
            },
            Edit::JsonRemove { path },
            Edit::FormRemove { name: "f".into() },
            Edit::QueryRemove { name: "q".into() },
            Edit::CookieRemove { name: "c".into() },
            Edit::Form {
                name: "f".into(),
                value: M.into(),
            },
            Edit::Query {
                name: "q".into(),
                value: M.into(),
            },
            Edit::FormNth {
                name: "f".into(),
                nth: NonZeroU32::MIN,
                value: M.into(),
            },
            Edit::QueryNth {
                name: "q".into(),
                nth: NonZeroU32::MIN,
                value: M.into(),
            },
            Edit::Cookie {
                name: "c".into(),
                value: M.into(),
            },
            Edit::Path {
                value: format!("/{M}"),
            },
            Edit::Method { value: M.into() },
            Edit::Header {
                name: "X-A".into(),
                value: Some(M.into()),
            },
            Edit::Body {
                content: WireBytes::new(M.as_bytes().to_vec()),
            },
            parse_request_text(format!("{M} /{M} HTTP/1.1\r\nX-A: {M}\r\n\r\n{M}").as_bytes())
                .expect("a request"),
        ];
        let mut seen = [false; 16];
        for edit in &every {
            let at = match edit {
                Edit::Json { .. } => 0,
                Edit::JsonAdd { .. } => 1,
                Edit::JsonRemove { .. } => 2,
                Edit::FormRemove { .. } => 3,
                Edit::QueryRemove { .. } => 4,
                Edit::CookieRemove { .. } => 5,
                Edit::Form { .. } => 6,
                Edit::Query { .. } => 7,
                Edit::Cookie { .. } => 8,
                Edit::Path { .. } => 9,
                Edit::Method { .. } => 10,
                Edit::Header { .. } => 11,
                Edit::Body { .. } => 12,
                Edit::Request { .. } => 13,
                Edit::FormNth { .. } => 14,
                Edit::QueryNth { .. } => 15,
            };
            seen[at] = true;
            let shown = edit.to_string();
            assert!(!shown.contains("OPAQUE"), "{shown}");
            let debug = format!("{edit:?} {every:?}");
            assert!(!debug.contains("OPAQUE"), "{debug}");
            let failed = crate::edit::ApplyError {
                index: 0,
                edit: edit.to_string(),
                kind: crate::edit::ApplyErrorKind::EmptyBody,
            };
            assert!(!format!("{failed} {failed:?}").contains("OPAQUE"));
        }
        assert!(seen.iter().all(|s| *s), "one edit of every kind");
    }

    #[test]
    fn a_whole_response_text_is_status_headers_and_body() {
        let text = parse_response_text(b"HTTP/1.1 418 Teapot\nX-A: 1\n\nbody").expect("parses");
        assert_eq!(text.line.status, 418);
        assert_eq!(text.headers.get(b"x-a"), Some(&b"1"[..]));
        assert_eq!(text.body, b"body");
        let head_only = parse_response_text(b"HTTP/1.1 204 No Content").expect("head only");
        assert_eq!(head_only.body.len(), 0);
        assert!(parse_response_text(b"GET / HTTP/1.1\r\n\r\n").is_err());
        assert!(parse_response_text(b"").is_err());
        assert!(parse_response_text(&vec![b'a'; MAX_BODY_BYTES + 1]).is_err());
    }

    #[test]
    fn json_values_are_json_when_they_parse() {
        let value = |arg: &str| match set(arg) {
            Ok(Edit::Json { value, .. }) => value,
            other => panic!("not a json edit: {other:?}"),
        };
        assert_eq!(value("json:a=-1"), json!(-1));
        assert_eq!(value("json:a=true"), json!(true));
        assert_eq!(value("json:a=\"x\""), json!("x"));
        assert_eq!(value("json:a=null"), json!(null));
        assert_eq!(value("json:a={\"b\":[1]}"), json!({"b":[1]}));
        assert_eq!(value("json:a=hello"), json!("hello"));
        assert_eq!(value("json:a=01"), json!("01"));
        assert_eq!(value("json:a="), json!(""));
        assert_eq!(value("json:a==b"), json!("=b"));
        assert_eq!(value("json:a[\"x=y\"]=1"), json!(1));
    }

    #[test]
    fn the_plan_example_parses() {
        assert_eq!(
            set("json:items[0].qty=-1"),
            Ok(Edit::Json {
                path: JsonPath::parse("items[0].qty").unwrap_or_default(),
                value: json!(-1),
            })
        );
    }

    #[test]
    fn every_location_parses() {
        for location in Location::ALL {
            assert!(set(location.example()).is_ok(), "{}", location.example());
        }
        assert_eq!(
            set("path:/v2/x?"),
            Err(ParseError::new(
                "--set path:[REDACTED]",
                ParseErrorKind::Invalid(FieldProblem::PathForm)
            ))
        );
        assert_eq!(
            set("path:/a=b"),
            Ok(Edit::Path {
                value: "/a=b".into()
            })
        );
        assert_eq!(set("PATH:=/a"), Ok(Edit::Path { value: "/a".into() }));
        assert_eq!(
            set("header:X-A=1"),
            Ok(Edit::Header {
                name: "X-A".into(),
                value: Some("1".into())
            })
        );
        assert_eq!(
            set("header:X-A="),
            Ok(Edit::Header {
                name: "X-A".into(),
                value: None
            })
        );
    }

    #[test]
    fn nth_forms_parse_after_form_and_query_only() {
        let two = NonZeroU32::new(2).expect("two");
        assert_eq!(
            set("form#2:pass=a&b"),
            Ok(Edit::FormNth {
                name: "pass".into(),
                nth: two,
                value: "a&b".into(),
            })
        );
        assert_eq!(
            set("QUERY#2:p=="),
            Ok(Edit::QueryNth {
                name: "p".into(),
                nth: two,
                value: "=".into(),
            })
        );
        for bad in [
            "form#0:p=1",
            "form#:p=1",
            "form#+2:p=1",
            "form#x:p=1",
            "cookie#2:p=1",
            "header#2:X=1",
            "json#2:a=1",
            "form-#2:p",
        ] {
            assert_eq!(
                set(bad).map_err(|e| e.kind),
                Err(ParseErrorKind::BadOccurrence),
                "{bad}"
            );
        }
        assert_eq!(
            set("form#2:p").map_err(|e| e.kind),
            Err(ParseErrorKind::MissingValue {
                location: Location::Form
            })
        );
        assert!(set("form#2:=1").is_err());
        // A value is withheld from the message.
        let shown = set("form#0:p=OPAQUE-M13").map_err(|e| e.to_string());
        assert!(shown.is_err_and(|e| !e.contains("OPAQUE")));
    }

    #[test]
    fn add_and_remove_forms_parse() {
        assert_eq!(
            set("json+:items[0].note=\"x\""),
            Ok(Edit::JsonAdd {
                path: JsonPath::parse("items[0].note").unwrap_or_default(),
                value: json!("x"),
            })
        );
        assert_eq!(
            set("json-:a.b"),
            Ok(Edit::JsonRemove {
                path: JsonPath::parse("a.b").unwrap_or_default()
            })
        );
        assert_eq!(
            set("form-:csrf"),
            Ok(Edit::FormRemove {
                name: "csrf".into()
            })
        );
        assert_eq!(
            set("query-:debug"),
            Ok(Edit::QueryRemove {
                name: "debug".into()
            })
        );
        assert_eq!(
            set("cookie-:t"),
            Ok(Edit::CookieRemove { name: "t".into() })
        );
        assert!(matches!(
            set("json+:a").expect_err("no value").kind,
            ParseErrorKind::MissingValue { .. }
        ));
        assert!(set("json-:a=1").is_err(), "removal takes no value");
        assert!(set("form-:").is_err());
        let err = set("jsn-:a").expect_err("unknown");
        assert!(err.to_string().contains("did you mean `json-`?"), "{err}");
    }

    /// bn-13yf: an edit that does not parse or apply is named by where it
    /// goes; the value typed is withheld whatever its name, because a value
    /// under a neutral name may be a credential all the same.
    #[test]
    fn errors_never_show_the_value_typed() {
        const V: &str = "N13yfValue-6b2d";
        let mut shown = Vec::new();
        for arg in [
            format!("jsn:ref={V}"),
            format!("query:ref={V}"),
            format!("path:/a?{V}"),
            format!("method:{V}\u{7f}"),
            V.to_owned(),
        ] {
            if let Err(e) = set(&arg) {
                shown.push((arg, e.to_string()));
            }
        }
        for arg in [
            format!("X-Thing {V}"),
            format!("X Thing: {V}"),
            format!("X-A: {V}\u{1}"),
        ] {
            let e = parse_header(&arg).expect_err("does not parse");
            shown.push((arg, e.to_string()));
        }
        assert!(shown.len() >= 7, "{shown:?}");
        for (arg, text) in &shown {
            assert!(!text.contains(V), "{arg:?}: {text}");
        }
        // The point, the header name and a file stay.
        assert_eq!(
            shown_set("query:ref=@vals.txt"),
            "--set query:ref=@vals.txt"
        );
        assert_eq!(shown_set("query-:ref"), "--set query-:ref");
        assert_eq!(shown_header("X-Debug:"), "--header X-Debug:");
        assert_eq!(
            shown_header("X-Api-Key: v"),
            "--header X-Api-Key: [REDACTED]"
        );
        // An applied edit as a message: no value either.
        for edit in [
            Edit::Query {
                name: "ref".into(),
                value: V.into(),
            },
            Edit::Header {
                name: "X-Thing".into(),
                value: Some(V.into()),
            },
            Edit::Path {
                value: format!("/{V}"),
            },
            Edit::Json {
                path: JsonPath::parse("a").expect("path"),
                value: serde_json::json!(V),
            },
        ] {
            assert!(!edit.to_string().contains(V), "{edit}");
        }
    }

    #[test]
    fn errors_name_the_edit_and_the_nearest_location() {
        let err = set("jsn:a=1").expect_err("should fail");
        assert_eq!(err.arg, "--set jsn:a=[REDACTED]");
        assert!(matches!(
            err.kind,
            ParseErrorKind::UnknownLocation {
                nearest: Some("json"),
                ..
            }
        ));
        assert!(err.to_string().contains("did you mean `json`?"), "{err}");
        assert!(matches!(
            set("a=1").expect_err("should fail").kind,
            ParseErrorKind::NoLocation
        ));
        assert!(matches!(
            set("form:a").expect_err("should fail").kind,
            ParseErrorKind::MissingValue {
                location: Location::Form
            }
        ));
        assert!(matches!(
            set("json:a[=1").expect_err("should fail").kind,
            ParseErrorKind::BadPath(_)
        ));
        assert!(matches!(
            set("json:a.b").expect_err("should fail").kind,
            ParseErrorKind::MissingValue { .. }
        ));
        assert!(matches!(
            set("method:GE T").expect_err("should fail").kind,
            ParseErrorKind::Invalid(_)
        ));
        assert!(matches!(
            set("cookie:a=b;c").expect_err("should fail").kind,
            ParseErrorKind::Invalid(_)
        ));
        assert!(matches!(
            set("form:=x").expect_err("should fail").kind,
            ParseErrorKind::Invalid(_)
        ));
    }

    #[test]
    fn headers() {
        assert_eq!(
            parse_header("X-Token:  abc "),
            Ok(Edit::Header {
                name: "X-Token".into(),
                value: Some("abc".into())
            })
        );
        assert_eq!(
            parse_header("X-Token:"),
            Ok(Edit::Header {
                name: "X-Token".into(),
                value: None
            })
        );
        assert_eq!(
            parse_header("Host: a:8080"),
            Ok(Edit::Header {
                name: "Host".into(),
                value: Some("a:8080".into())
            })
        );
        assert!(matches!(
            parse_header("nocolon").expect_err("should fail").kind,
            ParseErrorKind::HeaderNoColon
        ));
        assert!(parse_header("Bad Name: x").is_err());
        assert!(parse_header("X: a\r\nInjected: b").is_err());
        assert!(parse_header(": x").is_err());
    }

    #[test]
    fn files_go_through_the_reader() {
        let mut reader = |source: &Source| match source {
            Source::File(name) if name == "v.json" => Ok(b"{\"a\":1}\n".to_vec()),
            Source::File(name) if name == "t.txt" => Ok(b"line\n".to_vec()),
            Source::Stdin => Ok(b"from stdin\n".to_vec()),
            Source::File(_) => Err("no such file".to_owned()),
        };
        assert_eq!(
            parse_set("json:a=@v.json", &mut reader),
            Ok(Edit::Json {
                path: JsonPath::parse("a").unwrap_or_default(),
                value: json!({"a":1})
            })
        );
        assert_eq!(
            parse_set("json:a=@t.txt", &mut reader),
            Ok(Edit::Json {
                path: JsonPath::parse("a").unwrap_or_default(),
                value: json!("line")
            })
        );
        assert_eq!(
            parse_set("form:a=@t.txt", &mut reader),
            Ok(Edit::Form {
                name: "a".into(),
                value: "line".into()
            })
        );
        assert_eq!(
            parse_body("@t.txt", &mut reader),
            Ok(Edit::Body {
                content: WireBytes(b"line\n".to_vec())
            })
        );
        assert_eq!(
            parse_body("-", &mut reader),
            Ok(Edit::Body {
                content: WireBytes(b"from stdin\n".to_vec())
            })
        );
        assert_eq!(
            parse_body("@@literal", &mut reader),
            Ok(Edit::Body {
                content: WireBytes(b"@literal".to_vec())
            })
        );
        assert_eq!(
            parse_body("plain", &mut reader),
            Ok(Edit::Body {
                content: WireBytes(b"plain".to_vec())
            })
        );
        let err = parse_set("json:a=@missing", &mut reader).expect_err("should fail");
        assert!(
            err.to_string()
                .contains("cannot read file `missing`: no such file"),
            "{err}"
        );
        assert!(matches!(
            parse_set("json:a=@x", &mut NoSources)
                .expect_err("should fail")
                .kind,
            ParseErrorKind::Source { .. }
        ));
    }

    #[test]
    fn values_over_the_limit_are_refused() {
        let mut reader = |_: &Source| Ok(vec![b'a'; MAX_VALUE_BYTES + 1]);
        assert!(matches!(
            parse_body("@big", &mut reader)
                .expect_err("should fail")
                .kind,
            ParseErrorKind::TooLarge { .. }
        ));
        let mut binary = |_: &Source| Ok(vec![0xff, 0xfe]);
        assert!(matches!(
            parse_set("form:a=@bin", &mut binary)
                .expect_err("should fail")
                .kind,
            ParseErrorKind::NotUtf8 { .. }
        ));
    }

    #[test]
    fn edits_apply_in_the_documented_order() {
        let sets = vec!["method:=PUT".to_owned()];
        let headers = vec!["X-A: 1".to_owned()];
        let list = parse_edits(
            &EditArgs {
                sets: &sets,
                headers: &headers,
                body: Some("hi"),
            },
            &mut NoSources,
        );
        let kinds: Vec<&str> = list
            .iter()
            .flat_map(EditList::as_slice)
            .map(|e| match e {
                Edit::Body { .. } => "body",
                Edit::Method { .. } => "method",
                Edit::Header { .. } => "header",
                _ => "other",
            })
            .collect();
        assert_eq!(kinds, ["body", "method", "header"]);
        let many: Vec<String> = (0..300).map(|_| "method:=GET".to_owned()).collect();
        assert!(matches!(
            parse_edits(
                &EditArgs {
                    sets: &many,
                    ..EditArgs::default()
                },
                &mut NoSources
            )
            .expect_err("should fail")
            .kind,
            ParseErrorKind::TooMany { .. }
        ));
    }

    #[test]
    fn whole_request_text() {
        let text = b"POST /a?b=1 HTTP/1.1\nHost: x\nContent-Length: 99\n\n{\"a\":1}\n";
        let Ok(Edit::Request { request }) = parse_request_text(text) else {
            panic!("did not parse");
        };
        assert_eq!(request.line.method.as_bytes(), b"POST");
        assert_eq!(request.line.target.as_bytes(), b"/a?b=1");
        assert_eq!(request.headers.len(), 2);
        assert_eq!(request.body.as_bytes(), b"{\"a\":1}\n");
        // No blank line: all head.
        let Ok(Edit::Request { request }) = parse_request_text(b"GET / HTTP/1.1\nHost: x") else {
            panic!("did not parse");
        };
        assert_eq!(request.body.as_bytes(), b"");
        assert_eq!(request.headers.get(b"host"), Some(&b"x"[..]));
        assert!(parse_request_text(b"nonsense").is_err());
        assert!(parse_request_text(b"").is_err());
        assert!(parse_request_text(&vec![b'a'; 100_000]).is_err());
    }

    mod props {
        use proptest::prelude::*;

        use super::*;

        proptest! {
            #[test]
            fn arguments_never_panic(arg in "\\PC{0,60}") {
                let _ = parse_set(&arg, &mut NoSources);
                let _ = parse_header(&arg);
                let _ = parse_body(&arg, &mut NoSources);
            }

            #[test]
            fn request_text_never_panics(text in proptest::collection::vec(any::<u8>(), 0..300)) {
                let _ = parse_request_text(&text);
            }

            #[test]
            fn location_prefix_always_ends_in_a_typed_result(
                location in prop_oneof![Just("json"), Just("form"), Just("query"), Just("cookie"), Just("path"), Just("method"), Just("header"), Just("json+"), Just("json-"), Just("form-"), Just("query-"), Just("cookie-")],
                rest in "[ -~]{0,30}",
            ) {
                let arg = format!("{location}:{rest}");
                match parse_set(&arg, &mut NoSources) {
                    Ok(edit) => prop_assert!(edit.to_string().starts_with("--")),
                    Err(err) => prop_assert!(!err.to_string().is_empty()),
                }
            }
        }
    }
}
