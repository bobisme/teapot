//! Insertion points (plan 9.2): every place in a request a payload can go,
//! sans-io.
//!
//! [`points`] (or [`extract`], which also gives the [`Note`]s) reads one
//! request and gives its [`Point`]s. A point has a [`Location`] (query,
//! form, json, xml, multipart, cookie, header, path segment, nested), a
//! name, the concrete [`Address`] the edit language writes (`$.a[0].b`, a
//! segment number, a name and occurrence), the original value, a
//! [`PointClass`] (`query`, `body`, `path`, `cookie`, `header`, `ambient`)
//! and a stable [`PointId`] built from the location and address, never the
//! value.
//!
//! Contract other bones share: [`PointId`]'s text is the `point_id` column
//! of `findings`, `leads` and `endpoint_tests` (`sql/v8_m5.sql`) and an
//! input of `crate::findings` fingerprints, so it never changes once M5
//! ships; [`Point`] serialises to the `point` JSON column (without its value
//! and byte span: see "Values").
//!
//! | Module | What | Bone |
//! |---|---|---|
//! | `mod.rs` | `Point`, `PointClass`, `PointId`, `points()` | bn-2ovj |
//! | `nested.rs` | values that decode into inner points, with the chain | bn-1cea |
//! | `write.rs` | [`write::write`]: a payload at a point, as an `Edited` request; markers | bn-3ig5 |
//! | `spec.rs` | [`spec::select`]: `--at` specs; [`spec::Template`]: `§markers§` raw templates | bn-3ig5 |
//!
//! # Which points a request has
//!
//! The parameter rules are M4's inventory ([`crate::shape::analyze`],
//! `params list`): names, decoding, which body is read as what, repeated
//! names and their occurrences, JSON paths, multipart parts. A point is a
//! parameter of the inventory, with these differences, each on purpose:
//!
//! * **Path**: every segment of the normalised path is a point (the first
//!   32, as the template keeps), not only the templated ones: a payload can
//!   go into `/download/report.pdf` as well as into `/item/42`. The name is
//!   the template's segment and its 1-based number (`{id}@2`, `users@1`),
//!   so a planner tells a variable segment by its `{`.
//! * **Headers**: the names in [`Options::headers`] (`[scan] headers`,
//!   default [`DEFAULT_HEADERS`]), not the inventory's credential headers
//!   (writing a payload into `Authorization` only ends the session). A
//!   configured header the request does not carry is still a point, with an
//!   empty value and [`Point::present`] false: writing there adds it (the
//!   forwarding headers are rarely sent by a browser, and are what host
//!   header checks write).
//! * **XML**: an XML body (a declared `application/xml`, `text/xml` or
//!   `+xml` type is believed, as the inventory believes a declared form or
//!   JSON type; with no such type `core::sniff` decides) gives one point per leaf
//!   element (one with no child element; its text, CDATA included) and one
//!   per attribute (namespace declarations excluded). The inventory reads no
//!   XML.
//! * **Nested** values (JSON inside base64 inside a cookie) are added by
//!   `nested.rs` (bn-1cea) within the same cap.
//! * **Values** are the whole decoded value up to [`MAX_POINT_VALUE`] bytes,
//!   read again from the request where the inventory cut its 1 KiB copy, so
//!   a long token can be decoded for nested points.
//!
//! The order is fixed: path, query, cookie, header, then the body (form,
//! multipart and XML in document order; JSON as the inventory walks it,
//! object keys in byte order and array items in order). Same input, same points, in
//! the same order, on every run.
//!
//! # Classes
//!
//! The class decides which checks run at a point and how often
//! (`--points query,body,path`, [`PointClass::parse_list`]):
//!
//! | Location | Class |
//! |---|---|
//! | query | `query` |
//! | form, json, xml, multipart | `body` |
//! | path | `path` |
//! | cookie | `cookie`; `ambient` for a cookie named in [`Options::session_cookies`] |
//! | header | `header`; `ambient` for `User-Agent` and `Referer` ([`AMBIENT_HEADERS`]) |
//! | nested | the class of the outermost point it came from |
//!
//! Ambient points are tested once per host and session, not once per
//! endpoint, except in the `thorough` profile (the planner, bn-z0m3).
//!
//! # The point id
//!
//! Stable text naming a point within its endpoint. A finding's fingerprint
//! is the endpoint's shape key plus this id, so the id itself names no
//! endpoint. Grammar (ABNF):
//!
//! ```text
//! point-id  = "p1:" chain [ "~" 32hexdig-lower ]
//! chain     = step *( ">" encoding ">" step )
//! step      = location ":" address
//! location  = "query" / "form" / "json" / "xml" / "multipart"
//!           / "cookie" / "header" / "path"
//! encoding  = 1*32( %x61-7A / DIGIT / "-" )          ; bn-1cea names them
//! address   = name [ "#" occurrence ]                ; query form multipart cookie header
//!           / json-path                              ; json: $.a[0].b
//!           / xml-path                               ; xml: /a/b[2]/@id
//!           / segment                                ; path: 1-based number
//! occurrence = %x31-39 *DIGIT                        ; 1 or more; 0 is not written
//! ```
//!
//! * `name` is the decoded name (a header's in lower case); `json-path` is
//!   the edit language's path from the root ([`JsonPath::rooted`]; keys that
//!   are not plain are quoted JSON strings); `xml-path` is `/` and each
//!   element's qualified name with `[n]` when it is the n-th (n > 1) child
//!   of that name, then `/@name` for an attribute.
//! * Every address is escaped: a byte outside `!`..`~`, and `%`, `#`, `>`
//!   and `~`, is written `%XX` (upper-case hex). So the text is printable
//!   ASCII with no space, and `#`, `>`, `~` only ever mean what the grammar
//!   says.
//! * The occurrence counts the earlier points of the same location and name
//!   in the request (`?a=1&b=2&a=3`: `query:a` and `query:a#1`).
//! * An id longer than [`MAX_ID_LEN`] bytes is cut and ends in `~` and the
//!   first 128 bits of the SHA-256 of the whole text, in hex: still unique,
//!   still bounded.
//! * A nested point's chain starts at the outermost point (`cookie:data`)
//!   and adds each decoding and the inner step:
//!   `p1:cookie:data>base64>json:$.role`. `nested` itself never appears.
//!
//! **Stable against**: other parameters added, removed or reordered (an
//! occurrence counts only its own name); any value changing (no value is
//! ever in an id, since values can be credentials); another flow of the
//! same endpoint shape (the shape fixes the names and the path template).
//! **Changed by**: the name, the location (the same field sent as form
//! instead of JSON is another point), a JSON array index or XML position,
//! an earlier copy of a repeated name added or removed, the path segment
//! number, and the version (`p1`). A rule change that can change an id for
//! some input bumps the version; the golden vectors in the tests pin it.
//!
//! Test vectors:
//!
//! | Point | Id |
//! |---|---|
//! | `?id=7` | `p1:query:id` |
//! | second `a` of `?a=1&a=2` | `p1:query:a#1` |
//! | form field `user name` | `p1:form:user%20name` |
//! | JSON `{"items":[{"qty":1}]}` qty | `p1:json:$.items[0].qty` |
//! | JSON key `a b` | `p1:json:$["a%20b"]` |
//! | XML `<r><id>1</id><id>2</id></r>`, second `id` | `p1:xml:/r/id[2]` |
//! | XML attribute `<r lang="en"/>` | `p1:xml:/r/@lang` |
//! | multipart part `avatar` | `p1:multipart:avatar` |
//! | cookie `sid` | `p1:cookie:sid` |
//! | header `User-Agent` | `p1:header:user-agent` |
//! | `/users/42/edit`, the `42` | `p1:path:2` |
//! | base64 JSON in cookie `data`, its `role` | `p1:cookie:data>base64>json:$.role` |
//!
//! # Hostile input
//!
//! Nothing here panics, on any bytes, and work and output are bounded: at
//! most [`MAX_POINTS`] points per request (nested ones included; the rest
//! are dropped with [`Note::Cap`]); bodies read up to
//! [`crate::shape::MAX_BODY`] (the inventory's limit: a longer JSON or XML
//! body gives no body points, [`Note::BodyTooLarge`], and the points found
//! before the body stay); values cut at [`MAX_POINT_VALUE`]; XML followed
//! [`MAX_XML_DEPTH`] levels and [`MAX_XML_ELEMENTS`] elements
//! ([`Note::XmlLimit`]); malformed XML gives the leaves before the error
//! ([`Note::XmlMalformed`]); the configured header list read up to
//! [`MAX_HEADER_NAMES`] names.
//!
//! Owner: bn-2ovj. M5, notes/m5-layout.md (bn-2qw2 wrote the module list).

mod extract;
/// The path bounds of point extraction (bn-8ejx: a directory claim needs
/// the last point to be the last segment).
pub(crate) use extract::{MAX_PATH as MAX_POINT_PATH, MAX_SEGMENTS as MAX_POINT_SEGMENTS};
mod id;
pub mod nested;
pub mod provenance;
pub mod spec;
#[cfg(test)]
mod tests;
pub mod write;
mod xml;

use std::fmt;
use std::str::FromStr;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

pub use crate::edit::json_path::JsonPath;
use crate::flow::{Headers, Request};
pub use crate::shape::{Part, ValueRange};
pub use id::{BadPointId, ID_VERSION, MAX_ID_LEN, PointId};

/// Most points one request gives, nested points included.
pub const MAX_POINTS: usize = 512;

/// Longest original value kept, in bytes (cut on a character boundary).
pub const MAX_POINT_VALUE: usize = 64 * 1024;

/// Deepest XML element nesting followed; deeper input stops the XML reader
/// (a document nested this deep is an attack on parsers, not a form).
pub const MAX_XML_DEPTH: usize = 32;

/// Most XML elements read; the reader stops after them, so the work per
/// body is bounded whatever its shape.
pub const MAX_XML_ELEMENTS: usize = 10_000;

/// Most names read from [`Options::headers`].
pub const MAX_HEADER_NAMES: usize = 64;

/// Header points when `[scan] headers` is not set.
pub const DEFAULT_HEADERS: &[&str] = &[
    "User-Agent",
    "Referer",
    "X-Forwarded-For",
    "X-Forwarded-Host",
    "Origin",
];

/// Headers whose points are `ambient` (lower case): every request of a
/// client sends the same value, so testing them once per host and session
/// covers every endpoint.
pub const AMBIENT_HEADERS: &[&str] = &["user-agent", "referer"];

/// Where a point is.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "lowercase")]
#[non_exhaustive]
pub enum Location {
    /// A query parameter.
    Query,
    /// A field of an `application/x-www-form-urlencoded` body.
    Form,
    /// A leaf of a JSON body.
    Json,
    /// A leaf element or attribute of an XML body.
    Xml,
    /// A part of a `multipart/form-data` body.
    Multipart,
    /// A `Cookie` pair.
    Cookie,
    /// A header from [`Options::headers`].
    Header,
    /// A segment of the path.
    Path,
    /// A value inside another point's decoded value (bn-1cea).
    Nested,
}

impl Location {
    /// Every location.
    pub const ALL: &'static [Self] = &[
        Self::Query,
        Self::Form,
        Self::Json,
        Self::Xml,
        Self::Multipart,
        Self::Cookie,
        Self::Header,
        Self::Path,
        Self::Nested,
    ];

    /// The name: JSON, text and id form. The same words as
    /// [`crate::shape::Location`] for the locations both have.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Query => "query",
            Self::Form => "form",
            Self::Json => "json",
            Self::Xml => "xml",
            Self::Multipart => "multipart",
            Self::Cookie => "cookie",
            Self::Header => "header",
            Self::Path => "path",
            Self::Nested => "nested",
        }
    }

    /// The class of a point here, before the ambient rules.
    #[must_use]
    pub const fn class(self) -> PointClass {
        match self {
            Self::Query => PointClass::Query,
            Self::Form | Self::Json | Self::Xml | Self::Multipart | Self::Nested => {
                PointClass::Body
            }
            Self::Cookie => PointClass::Cookie,
            Self::Header => PointClass::Header,
            Self::Path => PointClass::Path,
        }
    }
}

impl From<crate::shape::Location> for Location {
    fn from(location: crate::shape::Location) -> Self {
        use crate::shape::Location as S;
        match location {
            S::Query => Self::Query,
            S::Form => Self::Form,
            S::Json => Self::Json,
            S::Multipart => Self::Multipart,
            S::Cookie => Self::Cookie,
            S::Header => Self::Header,
            // `Path`, and any location the inventory adds later: a path
            // segment is the only other kind it has.
            _ => Self::Path,
        }
    }
}

impl fmt::Display for Location {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// What kind of position a point is; selects checks and how often they run
/// (module doc, "Classes").
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "lowercase")]
pub enum PointClass {
    /// Query parameters.
    Query,
    /// Body values: form, JSON, XML, multipart.
    Body,
    /// Path segments.
    Path,
    /// Cookies other than the session's.
    Cookie,
    /// Configured headers other than the ambient ones.
    Header,
    /// The same on every request of a client: `User-Agent`, `Referer`, the
    /// session cookie. Tested once per host and session.
    Ambient,
}

impl PointClass {
    /// Every class, in `--points` help order.
    pub const ALL: &'static [Self] = &[
        Self::Query,
        Self::Body,
        Self::Path,
        Self::Cookie,
        Self::Header,
        Self::Ambient,
    ];

    /// The name `--points` takes.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Query => "query",
            Self::Body => "body",
            Self::Path => "path",
            Self::Cookie => "cookie",
            Self::Header => "header",
            Self::Ambient => "ambient",
        }
    }

    /// A `--points` list: class names separated by commas (`query,body`),
    /// spaces around a name ignored, each class once in the result, in the
    /// order first given.
    ///
    /// # Errors
    ///
    /// [`ClassError`] for an empty list or item, or an unknown name (with
    /// the nearest class name when one is close).
    pub fn parse_list(text: &str) -> Result<Vec<Self>, ClassError> {
        if text.trim().is_empty() {
            return Err(ClassError::Empty);
        }
        let mut out = Vec::new();
        for item in text.split(',') {
            let class: Self = item.trim().parse()?;
            if !out.contains(&class) {
                out.push(class);
            }
        }
        Ok(out)
    }
}

impl fmt::Display for PointClass {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for PointClass {
    type Err = ClassError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        if text.is_empty() {
            return Err(ClassError::Empty);
        }
        Self::ALL
            .iter()
            .copied()
            .find(|c| c.as_str().eq_ignore_ascii_case(text))
            .ok_or_else(|| {
                let nearest =
                    crate::filter::error::nearest(text, Self::ALL.iter().map(|c| c.as_str()));
                ClassError::Unknown {
                    given: crate::redact::cut_for_message(text, 64),
                    nearest,
                }
            })
    }
}

/// A `--points` value that is not a class list.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ClassError {
    /// An empty list, or an empty item (`query,,body`).
    #[error("empty point class (one of query, body, path, cookie, header, ambient)")]
    Empty,
    /// Not a class name.
    #[error(
        "unknown point class {given:?}{} (one of query, body, path, cookie, header, ambient)",
        nearest.map_or_else(String::new, |n| format!("; did you mean {n:?}?"))
    )]
    Unknown {
        /// What was given (at most 64 characters).
        given: String,
        /// The class name it is closest to, when it looks like a typo.
        nearest: Option<&'static str>,
    },
}

/// Where exactly a point is in its request: what the edit language writes
/// (bn-3ig5) and what the id is made of. JSON form: tagged by `kind`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Address {
    /// A named value (query, form, multipart, cookie, header): the decoded
    /// name (a header's in lower case) and which occurrence of that name in
    /// its location it is, from 0.
    Name {
        /// The name.
        name: String,
        /// 0 for the first value of this name, 1 for the second, ...
        occurrence: usize,
    },
    /// A JSON leaf: the concrete path (`items[0].qty`).
    Json {
        /// The path, ready for `--set json:<path>=...`.
        path: JsonPath,
    },
    /// An XML leaf element or attribute: `/a/b[2]` or `/a/b/@id` (module
    /// doc, "The point id").
    Xml {
        /// The path.
        path: String,
    },
    /// A path segment: its 1-based number in the normalised path.
    Segment {
        /// The segment number.
        number: usize,
    },
    /// A value inside the decoded value of `outer` (bn-1cea): `encoding` is
    /// the decoding applied to the outer value, `inner` the point inside
    /// it. `outer` can itself be nested, giving a chain.
    Nested {
        /// The point whose value holds this one.
        outer: Box<Step>,
        /// How the outer value is decoded (`base64`, `text`, `jwt`;
        /// lower-case ASCII letters, digits and `-`, at most 32 bytes).
        encoding: String,
        /// Where this point is in the decoded value.
        inner: Box<Step>,
    },
}

/// One location and address: a link of a nested chain.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
pub struct Step {
    /// Where.
    pub location: Location,
    /// Exactly where.
    pub address: Address,
}

/// One insertion point of one request.
///
/// JSON form (the `point` column): every field but [`Point::value`] and
/// [`Point::span`], which are this request's, and the value can be a
/// credential. `Debug` prints the value's length only, for the same reason.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Point {
    /// The stable id (module doc, "The point id").
    pub id: PointId,
    /// Where it is.
    pub location: Location,
    /// A name for people: the parameter name, the JSON or XML path, the
    /// lower-case header name, the path segment as the template writes it
    /// and its number (`{id}@2`).
    pub name: String,
    /// Exactly where it is.
    pub address: Address,
    /// The class (module doc, "Classes").
    pub class: PointClass,
    /// False for a configured header the request does not carry (writing
    /// there adds it). True for every other point.
    #[serde(default = "yes")]
    pub present: bool,
    /// A multipart file part: the point is its file name, and
    /// [`Point::value`] is that name, not the content.
    #[serde(default)]
    pub file: bool,
    /// The original value, decoded (percent-decoding for query, form and
    /// path; a JSON string's text or the JSON text of anything else; XML
    /// text with entities and CDATA read), at most [`MAX_POINT_VALUE`]
    /// bytes. Never in the JSON form.
    #[serde(skip)]
    pub value: String,
    /// Where the raw value is in this request, when that is cheap to say
    /// (path, query, form and non-file multipart values, XML text and
    /// attribute values). Never in the JSON form.
    #[serde(skip)]
    pub span: Option<ValueRange>,
}

const fn yes() -> bool {
    true
}

impl fmt::Debug for Point {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Point")
            .field("id", &self.id)
            .field("location", &self.location)
            .field("name", &self.name)
            .field("address", &self.address)
            .field("class", &self.class)
            .field("present", &self.present)
            .field("file", &self.file)
            .field("value", &format_args!("<{} bytes>", self.value.len()))
            .field("span", &self.span)
            .finish()
    }
}

impl Point {
    /// A present, non-file point; its id is made from `location` and
    /// `address`.
    #[must_use]
    pub fn new(
        location: Location,
        name: String,
        address: Address,
        class: PointClass,
        value: String,
    ) -> Self {
        let id = PointId::of(location, &address);
        Self {
            id,
            location,
            name,
            address,
            class,
            present: true,
            file: false,
            value,
            span: None,
        }
    }

    /// A point inside `outer`'s value, decoded by `encoding` (bn-1cea's
    /// seam): location [`Location::Nested`], `outer`'s class, and the id
    /// `outer`'s chain, `>encoding>`, then the inner step. `None` when
    /// `encoding` is not 1 to 32 lower-case ASCII letters, digits and `-`.
    #[must_use]
    pub fn nested(
        outer: &Self,
        encoding: &str,
        inner: Step,
        name: String,
        value: String,
    ) -> Option<Self> {
        let ok = (1..=32).contains(&encoding.len())
            && encoding
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
        if !ok {
            return None;
        }
        let address = Address::Nested {
            outer: Box::new(Step {
                location: outer.location,
                address: outer.address.clone(),
            }),
            encoding: encoding.to_owned(),
            inner: Box::new(inner),
        };
        Some(Self::new(
            Location::Nested,
            name,
            address,
            outer.class,
            value,
        ))
    }
}

/// Which headers are points and which cookies are the session's.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Options {
    /// Header names (any case) whose values are points: `[scan] headers`.
    /// Read up to [`MAX_HEADER_NAMES`]; a name given twice counts once.
    pub headers: Vec<String>,
    /// The cookie names of the flow's session (exact case): their points
    /// are `ambient`.
    pub session_cookies: Vec<String>,
}

impl Default for Options {
    /// [`DEFAULT_HEADERS`] and no session.
    fn default() -> Self {
        Self {
            headers: DEFAULT_HEADERS.iter().map(|&h| h.to_owned()).collect(),
            session_cookies: Vec::new(),
        }
    }
}

/// What a limit or a malformed body left out. Each kind is listed once.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "kebab-case")]
#[non_exhaustive]
pub enum Note {
    /// [`MAX_POINTS`] was reached; later points are not listed.
    Cap,
    /// The parameter inventory's own cap ([`crate::shape::MAX_PARAMS`]) cut
    /// the query, cookie and body parameters.
    InventoryCap,
    /// The body is longer than [`crate::shape::MAX_BODY`]: a JSON or XML
    /// body gave no points, a form or multipart body its first part only.
    BodyTooLarge,
    /// The query is longer than [`crate::shape::MAX_QUERY`]; its first part
    /// was read.
    QueryTooLarge,
    /// The XML body is not well formed; the points before the error are
    /// listed.
    XmlMalformed,
    /// The XML body is deeper than [`MAX_XML_DEPTH`] or has more than
    /// [`MAX_XML_ELEMENTS`] elements; the points before that are listed.
    XmlLimit,
    /// At least one value was cut to [`MAX_POINT_VALUE`] bytes.
    ValueCut,
    /// The target is in absolute form and the request has not exactly one
    /// `Host` holding its authority: the next hop would get the authority as
    /// `Host`, so the writer writes no point of it
    /// ([`write::SkipReason::HostFromTarget`], bn-2j4o).
    HostFromTarget,
    /// A value is a JWT whose header or claims the shared token reader
    /// refuses for a key twice (`codec_text::jwt::Refusal`), so no nested
    /// point is read inside it (bn-1yzh). Which of two keys a server reads
    /// is unknown, so no point is offered for either. The name is the
    /// reader's word (`Refusal::reason`, bn-1u5ys): [`Note::jwt_refused`].
    JwtRefusedDuplicateKey,
    /// As [`Note::JwtRefusedDuplicateKey`], for nesting past the reader's
    /// depth bound.
    JwtRefusedTooDeep,
    /// As [`Note::JwtRefusedDuplicateKey`], for a part the reader does not
    /// read as JSON.
    JwtRefusedNotJson,
}

impl Note {
    /// The name: JSON and text form.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Cap => "cap",
            Self::InventoryCap => "inventory-cap",
            Self::BodyTooLarge => "body-too-large",
            Self::QueryTooLarge => "query-too-large",
            Self::XmlMalformed => "xml-malformed",
            Self::XmlLimit => "xml-limit",
            Self::ValueCut => "value-cut",
            Self::HostFromTarget => "host-from-target",
            Self::JwtRefusedDuplicateKey => "jwt-refused-duplicate-key",
            Self::JwtRefusedTooDeep => "jwt-refused-too-deep",
            Self::JwtRefusedNotJson => "jwt-refused-not-json",
        }
    }
}

impl Note {
    /// The note of a JWT the shared token reader refused: its name is the
    /// reader's word ([`crate::codec_text::jwt::Refusal::reason`]).
    #[must_use]
    pub const fn jwt_refused(refusal: crate::codec_text::jwt::Refusal) -> Self {
        use crate::token::sign::json::JsonError;
        match refusal.error {
            JsonError::Duplicate => Self::JwtRefusedDuplicateKey,
            JsonError::TooDeep => Self::JwtRefusedTooDeep,
            JsonError::NotJson => Self::JwtRefusedNotJson,
        }
    }
}

impl fmt::Display for Note {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The points of one request and what was left out.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Extraction {
    /// The points, in the module doc's order, at most [`MAX_POINTS`].
    pub points: Vec<Point>,
    /// What limits or malformed input left out, and whether the request can
    /// be written at all ([`Note::HostFromTarget`]), sorted, each once.
    pub notes: Vec<Note>,
    /// With a `jwt-refused-*` note ([`Note::jwt_refused`]): why the shared
    /// token reader refused the
    /// JWT (a duplicate key outranks a depth bound), so a consumer that
    /// shows the note says why with the reader's own word
    /// ([`crate::codec_text::jwt::Refusal::reason`], bn-1u5ys).
    pub jwt_refused: Option<crate::codec_text::jwt::Refusal>,
}

/// One request as [`extract`] reads it. Borrowed.
#[derive(Debug, Clone, Copy)]
pub struct Parts<'a> {
    /// The method as sent.
    pub method: &'a [u8],
    /// The request target as sent (origin or absolute form).
    pub target: &'a [u8],
    /// The header fields.
    pub headers: &'a Headers,
    /// The body after content decoding (the caller decodes).
    pub body: &'a [u8],
}

impl<'a> Parts<'a> {
    /// A captured request and its content-decoded body. A request whose
    /// line did not parse has no method and target, so no path or query
    /// points.
    #[must_use]
    pub fn of(request: &'a Request, body: &'a [u8]) -> Self {
        let (method, target) = request.line.as_ref().map_or((&[][..], &[][..]), |line| {
            (line.method.0.as_slice(), line.target.0.as_slice())
        });
        Self {
            method,
            target,
            headers: &request.headers,
            body,
        }
    }
}

/// The insertion points of a captured request; `body` is its body after
/// content decoding. Never panics; bounded work (module doc, "Hostile
/// input").
#[must_use]
pub fn points(request: &Request, body: &[u8], options: &Options) -> Vec<Point> {
    extract(&Parts::of(request, body), options).points
}

/// The insertion points of one request and the notes on what limits left
/// out. Deterministic: the same parts and options give the same result.
#[must_use]
pub fn extract(parts: &Parts<'_>, options: &Options) -> Extraction {
    extract::run(parts, options)
}
