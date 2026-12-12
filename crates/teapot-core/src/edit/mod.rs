//! Request edit language (plan 7.1, 7.3):
//!
//! `--set <location>:<path>=<value>`, `--header 'Name: value'` and `--body`,
//! parsed into a typed edit list and applied to a stored request, which is
//! re-serialised with `Content-Length` corrected (bn-2u3). One model for
//! replay, intercept resume and the TUI editors.
//!
//! Sans-io like the rest of core: `@file` and `-` are read by the caller (CLI or
//! engine) and handed in as bytes.
//!
//! # The flow
//!
//! 1. [`parse::parse_edits`] turns the flags into an [`EditList`] (or
//!    [`parse::parse_request_text`] turns the TUI's whole-request text into
//!    one edit). Typed [`ParseError`]s name the edit and the nearest valid
//!    location.
//! 2. [`EditList::apply`] applies it to a stored [`Request`] and the body bytes
//!    the caller loaded, giving an [`Edited`] request and a list of [`Note`]s
//!    (what the flow must say about decoding). Typed [`ApplyError`]s name the
//!    edit that failed and, for JSON, the path and the nearest key.
//! 3. [`Edited::to_wire`] writes it with the next-hop serializer, with
//!    `Content-Length` corrected; with no edits it returns the original bytes.
//!
//! # Locations
//!
//! | `--set` | meaning |
//! |---|---|
//! | `json:items[0].qty=-1` | a value in a JSON body; the path must exist |
//! | `json+:items[0].note="x"` | as `json:`, adding the last key or the next index |
//! | `json-:csrf` | removes a JSON value and its key; it must exist |
//! | `form-:name`, `query-:name`, `cookie-:name` | remove one; it must exist |
//! | `form:name=value` | a field of a urlencoded body; added when absent |
//! | `query:name=value` | a query parameter of the target; added when absent |
//! | `form#2:name=value`, `query#2:name=value` | the second field or parameter of that name; every other one is kept; it must exist |
//! | `cookie:name=value` | a cookie of the `Cookie` header; added when absent |
//! | `path:=/v2/items` | the whole path of the target (the query is kept) |
//! | `method:=PUT` | the method |
//! | `header:Name=value` | as `--header 'Name: value'`; an empty value removes |
//!
//! Values: for `json:` a value is JSON when it parses (`-1`, `true`, `"x"`,
//! `{"a":1}`, `null`) and a string otherwise. A value that starts with `@` is
//! a file read by the caller (`@@` writes a literal `@`). The edits of one
//! command apply in this order: `--body`, then each `--set`, then each
//! `--header`, in the order given.
//!
//! Applying works on decoded content: a gzip JSON body is decoded (bn-3tf),
//! edited and sent uncompressed with `Content-Encoding` removed, and the
//! result says so ([`Note::DecodedBody`], [`Note::ContentEncodingRemoved`]).
//!
//! Owner: bn-29j.

use std::fmt;
use std::num::NonZeroU32;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::flow::{Headers, RequestLine, WireBytes};

pub mod apply;
pub mod json_path;
pub mod parse;

pub use apply::{ApplyOptions, Edited, Wire};
pub use json_path::{JsonPath, LocateError, Segment};
pub use parse::{EditArgs, NoSources, Source, SourceReader, parse_edits};

/// Most bytes in one edit value (a `--body`, a `--set` value, a file).
pub const MAX_VALUE_BYTES: usize = 4 * 1024 * 1024;

/// Most bytes in a body while editing it. An edit that would grow the body
/// past this fails; the bound holds however many edits there are.
pub const MAX_BODY_BYTES: usize = 32 * 1024 * 1024;

/// Most edits in one list.
pub const MAX_EDITS: usize = 256;

/// Help text for `--set`, `--header` and `--body`, for the commands that take
/// them (`flows replay`, `requests send`, `intercept queue resume`), so their
/// help and the guide say the same thing.
pub const HELP: &str = "\
--set LOCATION:PATH=VALUE edits the request (repeatable). Locations:
  json:items[0].qty=-1    a value in a JSON body; the path must exist
                          (a value is JSON when it parses, else a string)
  json+:items[0].note=\"x\"  as json:, and adds the last key (or the index one
                          past the end); the parent must exist
  json-:csrf              removes a JSON value and its key; it must exist
  form-:name  query-:name  cookie-:name
                          remove a field, parameter or cookie; it must exist
  form:name=value         a field of a urlencoded body (added when absent)
  query:page=2            a query parameter (added when absent)
  form#2:name=value  query#2:page=3
                          the 2nd field or parameter of that name; the others
                          are kept; it must exist
  cookie:session=abc      a cookie in the Cookie header (added when absent)
  path:=/v2/items         the path of the target (the query is kept)
  method:=PUT             the method
  header:Name=value       same as --header (an empty value removes it)
--header 'Name: value' replaces every header of that name; 'Name:' removes it.
--body TEXT|@FILE|-     replaces the body. @FILE reads a file; @@x is a literal @x.
Edits apply in this order: --body, each --set, each --header. A coded body is
decoded to be edited and sent uncompressed with Content-Encoding removed.
Content-Length is corrected.";

/// The places `--set` can write to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Location {
    /// A value in a JSON body.
    Json,
    /// A field of a urlencoded form body.
    Form,
    /// A query parameter.
    Query,
    /// A cookie in the `Cookie` header.
    Cookie,
    /// The path of the request target.
    Path,
    /// The request method.
    Method,
    /// A header (alias of `--header`).
    Header,
    /// `json+:` sets a JSON value, adding it when the last key is absent.
    JsonAdd,
    /// `json-:` removes a JSON value.
    JsonRemove,
    /// `form-:` removes a urlencoded field.
    FormRemove,
    /// `query-:` removes a query parameter.
    QueryRemove,
    /// `cookie-:` removes a cookie.
    CookieRemove,
}

impl Location {
    /// Every location, in help order.
    pub const ALL: [Self; 12] = [
        Self::Json,
        Self::Form,
        Self::Query,
        Self::Cookie,
        Self::Path,
        Self::Method,
        Self::Header,
        Self::JsonAdd,
        Self::JsonRemove,
        Self::FormRemove,
        Self::QueryRemove,
        Self::CookieRemove,
    ];

    /// The name used before the colon in `--set`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Json => "json",
            Self::Form => "form",
            Self::Query => "query",
            Self::Cookie => "cookie",
            Self::Path => "path",
            Self::Method => "method",
            Self::Header => "header",
            Self::JsonAdd => "json+",
            Self::JsonRemove => "json-",
            Self::FormRemove => "form-",
            Self::QueryRemove => "query-",
            Self::CookieRemove => "cookie-",
        }
    }

    /// The location named `name` (ASCII case-insensitive).
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|location| location.name().eq_ignore_ascii_case(name))
    }

    /// One example of the `--set` form, for help and error messages.
    #[must_use]
    pub const fn example(self) -> &'static str {
        match self {
            Self::Json => "json:items[0].qty=-1",
            Self::Form => "form:name=value",
            Self::Query => "query:page=2",
            Self::Cookie => "cookie:session=abc",
            Self::Path => "path:=/v2/items",
            Self::Method => "method:=PUT",
            Self::Header => "header:X-Debug=1",
            Self::JsonAdd => "json+:items[0].note=\"x\"",
            Self::JsonRemove => "json-:csrf",
            Self::FormRemove => "form-:csrf",
            Self::QueryRemove => "query-:debug",
            Self::CookieRemove => "cookie-:tracking",
        }
    }
}

/// A whole request as the TUI editor shows it: start line, headers and body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct WholeRequest {
    /// The request line.
    pub line: RequestLine,
    /// The headers, in order.
    pub headers: Headers,
    /// The body as text bytes: decoded content, sent uncompressed.
    pub body: WireBytes,
}

/// One edit.
///
/// JSON form: an object with an `op` name and its fields. Applying checks
/// every field again, so a list read from JSON is as safe as a parsed one.
///
/// `Debug` shows what `Display` shows (bn-13yf): a value is withheld in a
/// debug line too, since a log or a panic message is a message.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum Edit {
    /// `--set json:<path>=<value>`: replace the value at an existing path.
    Json {
        /// Where.
        path: JsonPath,
        /// The new value.
        value: serde_json::Value,
    },
    /// `--set json+:<path>=<value>`: as `json`, and when the last key of an
    /// existing object is absent, or the index is one past the end of an
    /// existing array, add it.
    JsonAdd {
        /// Where; the parent must exist.
        path: JsonPath,
        /// The value.
        value: serde_json::Value,
    },
    /// `--set json-:<path>`: remove a JSON value (and its key); it must exist.
    JsonRemove {
        /// Where.
        path: JsonPath,
    },
    /// `--set form-:<name>`: remove a urlencoded field; it must exist.
    FormRemove {
        /// The field name, decoded.
        name: String,
    },
    /// `--set query-:<name>`: remove a query parameter; it must exist.
    QueryRemove {
        /// The parameter name, decoded.
        name: String,
    },
    /// `--set cookie-:<name>`: remove a cookie; it must exist.
    CookieRemove {
        /// The cookie name.
        name: String,
    },
    /// `--set form:<name>=<value>`: set a urlencoded field (the first match
    /// keeps its place, repeats are removed, absent is appended).
    Form {
        /// The field name, decoded.
        name: String,
        /// The new value, decoded.
        value: String,
    },
    /// `--set query:<name>=<value>`: as `form`, in the target's query.
    Query {
        /// The parameter name, decoded.
        name: String,
        /// The new value, decoded.
        value: String,
    },
    /// `--set form#<n>:<name>=<value>` (bn-3pn5): set the `n`th field of
    /// that name (from 1) and keep every other field, repeats included;
    /// it must exist. What a substitution writes when a name repeats.
    FormNth {
        /// The field name, decoded.
        name: String,
        /// Which field of that name, from 1.
        nth: NonZeroU32,
        /// The new value, decoded.
        value: String,
    },
    /// `--set query#<n>:<name>=<value>`: as `form#<n>`, in the target's
    /// query.
    QueryNth {
        /// The parameter name, decoded.
        name: String,
        /// Which parameter of that name, from 1.
        nth: NonZeroU32,
        /// The new value, decoded.
        value: String,
    },
    /// `--set cookie:<name>=<value>`: set a cookie.
    Cookie {
        /// The cookie name.
        name: String,
        /// The new value, written as given.
        value: String,
    },
    /// `--set path:=<path>`: replace the target's path, keeping its query.
    Path {
        /// The new path, starting with `/`.
        value: String,
    },
    /// `--set method:=<method>`.
    Method {
        /// The new method.
        value: String,
    },
    /// `--header 'Name: value'` (and `--set header:Name=value`): replace
    /// every header of that name (the first keeps its place, the name is
    /// written as given); `null` removes them.
    Header {
        /// The header name.
        name: String,
        /// The new value; null removes.
        value: Option<String>,
    },
    /// `--body`: replace the body.
    Body {
        /// The new body bytes, sent uncompressed.
        content: WireBytes,
    },
    /// The TUI editor's whole request text.
    Request {
        /// The edited request.
        request: WholeRequest,
    },
}

pub(crate) fn clip(text: &str, max: usize) -> String {
    match text.char_indices().nth(max) {
        Some((end, _)) => cut_or_withheld(text, end),
        None => text.to_owned(),
    }
}

/// `text` cut at byte `end` with `...`, for a message (bn-13yf). A cut can
/// split a URL's user information from its `@`, or an AWS key from its
/// pattern, and the rules that record the message would no longer see
/// them: text that holds a URL or a secret format is withheld whole
/// ([`VALUE_WITHHELD`]) instead of cut.
pub(crate) fn cut_or_withheld(text: &str, end: usize) -> String {
    if text.contains("://") || crate::redact::Redactor::standard().text(text) != text {
        return VALUE_WITHHELD.to_owned();
    }
    format!("{}...", &text[..end])
}

/// What an edit's message shows in place of a value (bn-13yf): a value
/// typed on a command line may be a credential under any name, so a message
/// names where the edit goes and never what it writes.
pub const VALUE_WITHHELD: &str = "[REDACTED]";

impl fmt::Display for Edit {
    /// The edit as a command-line flag, for messages: the location, the
    /// path and the name kept, the value withheld ([`VALUE_WITHHELD`]).
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        const V: &str = VALUE_WITHHELD;
        match self {
            Self::Json { path, .. } => write!(f, "--set json:{path}={V}"),
            Self::JsonAdd { path, .. } => write!(f, "--set json+:{path}={V}"),
            Self::JsonRemove { path } => write!(f, "--set json-:{path}"),
            Self::FormRemove { name } => write!(f, "--set form-:{}", clip(name, 40)),
            Self::QueryRemove { name } => write!(f, "--set query-:{}", clip(name, 40)),
            Self::CookieRemove { name } => write!(f, "--set cookie-:{}", clip(name, 40)),
            Self::Form { name, .. } => write!(f, "--set form:{}={V}", clip(name, 40)),
            Self::Query { name, .. } => write!(f, "--set query:{}={V}", clip(name, 40)),
            Self::FormNth { name, nth, .. } => {
                write!(f, "--set form#{nth}:{}={V}", clip(name, 40))
            }
            Self::QueryNth { name, nth, .. } => {
                write!(f, "--set query#{nth}:{}={V}", clip(name, 40))
            }
            Self::Cookie { name, .. } => write!(f, "--set cookie:{}={V}", clip(name, 40)),
            Self::Path { .. } => write!(f, "--set path:={V}"),
            // bn-13yf: a method is a typed value like any other: an opaque
            // token typed as a method must not come back in a message.
            Self::Method { .. } => write!(f, "--set method:={V}"),
            Self::Header { name, value } => {
                write!(
                    f,
                    "--header '{}:{}'",
                    clip(name, 40),
                    if value.is_some() { " [REDACTED]" } else { "" },
                )
            }
            Self::Body { content } => write!(f, "--body ({} bytes)", content.as_bytes().len()),
            Self::Request { .. } => f.write_str("the whole-request edit"),
        }
    }
}

impl fmt::Debug for Edit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Edit({self})")
    }
}

/// An ordered list of edits.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(transparent)]
pub struct EditList {
    edits: Vec<Edit>,
}

impl EditList {
    /// An empty list: applying it changes nothing.
    #[must_use]
    pub const fn new() -> Self {
        Self { edits: Vec::new() }
    }

    /// Appends an edit.
    ///
    /// # Errors
    ///
    /// [`ParseErrorKind::TooMany`] past [`MAX_EDITS`].
    pub fn push(&mut self, edit: Edit) -> Result<(), ParseError> {
        if self.edits.len() >= MAX_EDITS {
            return Err(ParseError::new(
                &edit.to_string(),
                ParseErrorKind::TooMany { limit: MAX_EDITS },
            ));
        }
        self.edits.push(edit);
        Ok(())
    }

    /// The edits in order.
    #[must_use]
    pub fn as_slice(&self) -> &[Edit] {
        &self.edits
    }

    /// Iterates the edits in order.
    pub fn iter(&self) -> std::slice::Iter<'_, Edit> {
        self.edits.iter()
    }

    /// True when there are no edits.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.edits.is_empty()
    }

    /// How many edits.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.edits.len()
    }
}

impl<'a> IntoIterator for &'a EditList {
    type Item = &'a Edit;
    type IntoIter = std::slice::Iter<'a, Edit>;

    fn into_iter(self) -> Self::IntoIter {
        self.edits.iter()
    }
}

/// What the edit did that the flow should say (plan 7.1: "and the flow says
/// so").
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "note", rename_all = "snake_case")]
pub enum Note {
    /// The body was `Content-Encoding`-coded and was decoded to be edited.
    /// It is sent uncompressed.
    DecodedBody {
        /// The codings undone, in decode order (`gzip`, `br`, ...).
        codings: Vec<String>,
    },
    /// `Content-Encoding` was removed because the body now goes uncompressed.
    ContentEncodingRemoved,
    /// A `form`, `query` or `cookie` edit found no such name and added it.
    FieldAdded {
        /// Index of the edit in the list.
        edit: usize,
        /// The location.
        location: Location,
        /// The name added.
        name: String,
    },
}

impl fmt::Display for Note {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DecodedBody { codings } => write!(
                f,
                "the body was {}-encoded: it was decoded for the edit and is sent uncompressed",
                codings.join("+")
            ),
            Self::ContentEncodingRemoved => f.write_str("Content-Encoding was removed"),
            Self::FieldAdded {
                edit,
                location,
                name,
            } => write!(
                f,
                "edit {edit}: no {} `{name}` was there, so it was added",
                location.name()
            ),
        }
    }
}

/// Something wrong with one field of an edit.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum FieldProblem {
    /// A part that must not be empty is.
    #[error("the {what} is empty")]
    Empty {
        /// Which part.
        what: &'static str,
    },
    /// A byte the part may not hold.
    #[error("the {what} has byte 0x{byte:02x} at offset {offset}")]
    Byte {
        /// Which part.
        what: &'static str,
        /// The byte.
        byte: u8,
        /// Its offset.
        offset: usize,
    },
    /// A path that cannot be a request path.
    #[error(
        "the path must start with `/` and hold no space, `?` or `#`; use `query:` for the query"
    )]
    PathForm,
}

/// Why an edit argument did not parse.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum ParseErrorKind {
    /// No `location:` prefix.
    #[error(
        "write <location>:<path>=<value> with a location from json, form, query, cookie, path, method, header (for example `json:items[0].qty=-1`)"
    )]
    NoLocation,
    /// A location that does not exist.
    #[error("unknown location `{given}`{}; the locations are json, form, query, cookie, path, method, header",
        .nearest.map_or_else(String::new, |n| format!(" (did you mean `{n}`?)")))]
    UnknownLocation {
        /// What was written.
        given: String,
        /// The closest location.
        nearest: Option<&'static str>,
    },
    /// A `#<n>` after a location that is not `form` or `query`, or an `n`
    /// that is not a whole number from 1 (bn-3pn5).
    #[error(
        "`#<n>` picks the n-th field of a name, from 1, and only after form or query (for example `form#2:password=x`)"
    )]
    BadOccurrence,
    /// No `=value`.
    #[error("no `=value` after the {} name; write `{}`", .location.name(), .location.example())]
    MissingValue {
        /// The location.
        location: Location,
    },
    /// A JSON path that does not parse.
    #[error("bad JSON path: {0}; write for example `items[0].qty` or `a[\"b.c\"]`")]
    BadPath(#[from] json_path::PathSyntaxError),
    /// A name or value that cannot be written.
    #[error(transparent)]
    Invalid(#[from] FieldProblem),
    /// A header with no colon.
    #[error("a header is written 'Name: value'; 'Name:' removes it")]
    HeaderNoColon,
    /// A value over the size limit.
    #[error("the value is {len} bytes, over the {limit}-byte limit")]
    TooLarge {
        /// Its size.
        len: usize,
        /// The limit.
        limit: usize,
    },
    /// `@file` or `-` could not be read.
    #[error("cannot read {what}: {reason}")]
    Source {
        /// The file name, or `standard input`.
        what: String,
        /// Why.
        reason: String,
    },
    /// A text value whose bytes are not UTF-8.
    #[error("the value read from {what} is not UTF-8 text")]
    NotUtf8 {
        /// The file name, or `standard input`.
        what: String,
    },
    /// More edits than [`MAX_EDITS`].
    #[error("more than {limit} edits")]
    TooMany {
        /// The limit.
        limit: usize,
    },
    /// The whole-request text did not parse as a request.
    #[error("not a request: {0}")]
    Request(String),
}

/// An edit argument that did not parse.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{arg}: {kind}")]
pub struct ParseError {
    /// The argument as given, clipped.
    pub arg: String,
    /// What is wrong.
    #[source]
    pub kind: ParseErrorKind,
}

impl ParseError {
    pub(crate) fn new(arg: &str, kind: ParseErrorKind) -> Self {
        Self {
            arg: clip(arg, 100),
            kind,
        }
    }
}

/// Why an edit could not be applied.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum ApplyErrorKind {
    /// A field of the edit cannot be written.
    #[error(transparent)]
    Invalid(#[from] FieldProblem),
    /// The stored request has no parsed request line.
    #[error("the request has no parsed request line")]
    NoRequestLine,
    /// A body edit on a request whose body is empty.
    #[error("the request has no body to edit")]
    EmptyBody,
    /// The request has a stored body but its bytes were not supplied.
    #[error("the body bytes were not supplied")]
    BodyMissing,
    /// Only part of the body was captured.
    #[error(transparent)]
    Incomplete(#[from] crate::flow::IncompleteBody),
    /// The `Content-Encoding` cannot be decoded.
    #[error("cannot decode the body to edit it: {0}")]
    Decode(String),
    /// Decoding stopped early or failed.
    #[error("the body did not decode completely ({0}), so it cannot be edited")]
    DecodeIncomplete(String),
    /// The body would be over [`MAX_BODY_BYTES`].
    #[error("the edited body would be over {limit} bytes")]
    TooLarge {
        /// The limit.
        limit: usize,
    },
    /// The JSON path or body problem.
    #[error(transparent)]
    Json(Box<LocateError>),
    /// A `form:` edit on a body that says it is something else.
    #[error(
        "form: edits need an application/x-www-form-urlencoded body, but Content-Type is `{found}`"
    )]
    NotAForm {
        /// The `Content-Type` found.
        found: String,
    },
    /// A field to remove that is not there.
    #[error("no {} `{name}` to remove{}", .what, name_hint(.nearest.as_ref(), .present))]
    NoSuchField {
        /// `form field`, `query parameter` or `cookie`.
        what: &'static str,
        /// The name asked for.
        name: String,
        /// The closest name that is there.
        nearest: Option<String>,
        /// Up to eight names that are there.
        present: Vec<String>,
    },
    /// A `form#<n>:` or `query#<n>:` edit whose name is there fewer than
    /// `n` times (bn-3pn5).
    #[error("no {what} `{name}` number {nth}: there {}", match .found { 1 => "is 1".to_owned(), n => format!("are {n}") })]
    NoSuchOccurrence {
        /// `form field` or `query parameter`.
        what: &'static str,
        /// The name asked for.
        name: String,
        /// Which occurrence, from 1.
        nth: NonZeroU32,
        /// How many there are.
        found: usize,
    },
    /// The request target has no path or query to edit.
    #[error("the request target `{target}` has no {part} to edit")]
    TargetForm {
        /// What was wanted (`path` or `query`).
        part: &'static str,
        /// The target, clipped.
        target: String,
    },
}

impl From<LocateError> for ApplyErrorKind {
    fn from(error: LocateError) -> Self {
        Self::Json(Box::new(error))
    }
}

/// An edit that could not be applied.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("edit {index} ({edit}); {kind}")]
pub struct ApplyError {
    /// Index of the edit in the list.
    pub index: usize,
    /// The edit as a flag, clipped.
    pub edit: String,
    /// What is wrong.
    #[source]
    pub kind: ApplyErrorKind,
}

/// Why an edited request could not be written.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum WireError {
    /// The request has no parsed request line.
    #[error("the request has no parsed request line")]
    NoRequestLine,
    /// The body is truncated or interrupted, so a `Content-Length` computed
    /// from it would be wrong.
    #[error(transparent)]
    Incomplete(#[from] crate::flow::IncompleteBody),
    /// The body bytes were not supplied.
    #[error("the body bytes were not supplied")]
    BodyMissing,
    /// The serializer refused the message.
    #[error(transparent)]
    Forward(#[from] crate::codec::serialize::ForwardError),
}

fn name_hint(nearest: Option<&String>, present: &[String]) -> String {
    use std::fmt::Write as _;
    let mut out = String::new();
    if let Some(nearest) = nearest {
        let _ = write!(out, "; nearest is `{nearest}`");
    }
    if !present.is_empty() {
        let _ = write!(out, " (there: {})", present.join(", "));
    }
    out
}
