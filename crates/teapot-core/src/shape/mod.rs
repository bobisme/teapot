//! Endpoint shapes and parameter locations (plan 4, 9.1, 9.11), sans-io.
//!
//! [`analyze`] reads one request ([`Input`]: method, scheme, host, port,
//! path, query, content type, decoded body, headers) and gives its
//! [`Shape`] (the endpoint: method, scheme, canonical host, port, path
//! template, GraphQL operation and parameter names) with a stable
//! [`ShapeKey`], and its [`Param`]s (location, name, value). `/item/1` and
//! `/item/2` are one shape, `/item/{id}`. [`Shape::of`] and [`params`] are
//! the two halves alone.
//!
//! The key is a contract: the site map (`sitemap_nodes.shape_key`), the
//! crawl frontier, `authz compare` (`authz_results.shape_key`) and M5's
//! scans store it and compare it across runs. The same input gives the same
//! key in every run, on every machine and in every version whose key starts
//! with the same `s1-`. Each shape is decided from one request alone: the
//! site map follower folds flows one at a time, in any order across
//! restarts, so nothing here depends on other flows. Fuzz target:
//! `fuzz/fuzz_targets/shape.rs`.
//!
//! # The key
//!
//! `s1-` and 32 lower-case hex digits: the first 128 bits of the SHA-256 of
//! the shape's canonical text ([`Shape::canonical`]). `s1` is the format
//! version. Any change to the canonical text or to a rule below that can
//! change a key for some input (templating, normalisation, which names
//! count) bumps it to `s2-`: old rows then simply stop matching, and the
//! site map is rebuilt from its flows (its watermark set to 0). The golden
//! tests in `tests.rs` pin keys of fixed inputs, so a silent change fails.
//!
//! The canonical text, version 1, is one field per line, `\n` after each:
//!
//! ```text
//! teapot-shape 1
//! method GET
//! scheme https
//! host api.example.com
//! port 443
//! template /v1/orders/{id}
//! operation FeedQuery            (only for a GraphQL operation name)
//! name json $.items[].qty        (one per key name, sorted)
//! name query page
//! ```
//!
//! * `method` is upper-cased (the store compares it case-insensitively);
//!   `scheme` lower-cased. Each is at most 32 bytes.
//! * `host` is the canonical form of `core::names` (lower case, `xn--`,
//!   no trailing dot; an IP literal without brackets). A host that does not
//!   canonicalize is lower-cased as it is.
//! * `port` is the number, also when it is the scheme's default.
//! * Every field is escaped: a byte outside `!`..`~`, and `%` itself, is
//!   written `%XX`. So no field holds a space or a line break and the text
//!   reads back one way.
//! * Key names are those of the query, form, JSON and multipart locations,
//!   as [`Param::shape_name`] writes them, deduplicated and sorted by
//!   location then name (byte order). Values never enter the key. Cookie
//!   and header names do not either: a tracking cookie or a client header
//!   would otherwise split one endpoint into many. Path parameters are in
//!   the template.
//!
//! # What counts as the same path
//!
//! The path is split on `/` once. Then: empty segments go (`/a//b` is
//! `/a/b`, `/a/` is `/a`, the empty path is `/`); `.` goes and `..` drops
//! the segment before it (only when written literally; `%2e` is a name); a
//! `;jsessionid=...` path parameter goes; each segment is percent-decoded
//! and written again in one spelling: unreserved characters, sub-delimiters,
//! `:` and `@` as they are, every other byte as upper-case `%XX` (so
//! `/caf%c3%a9`, `/café` and `/caf%C3%A9` are one path, `%2F` stays inside
//! its segment, and a literal `{` can never look like a placeholder).
//! Letter case is kept. At most 32 segments are kept (more end in
//! `/{rest}`) and 8 KiB of path read. `OPTIONS *` is the template `*`.
//!
//! # Which segments are parameters
//!
//! A segment is templated from what it looks like, decided on the decoded
//! segment alone. A file extension of 1 to 5 letters and digits is set aside
//! first and kept (`/users/42.json` is `/users/{id}.json`). Then the stem
//! is:
//!
//! * `{id}`: all digits (`/page/2`, `/2024`, `/u/0`);
//! * `{uuid}`: a UUID, `8-4-4-4-12` hex digits;
//! * `{date}`: `YYYY-MM-DD` (years 1000 to 2999);
//! * `{hex}`: 8 or more hex digits with at least one digit and one letter
//!   (commit hashes, object ids);
//! * `{id}`: longer than 96 bytes (a long opaque token);
//! * `{id}`: 16 or more base64url characters with upper case, lower case and
//!   digits switching between letters and digits at least three times
//!   (`Xk9_aB-3cDeFgH12`);
//! * `{id}`: any run of ASCII letters and digits in it that looks generated:
//!   five or more digits in a row (`order-12345`, `IMG_20240512_1234`),
//!   8+ hex digits (`main.3f9a2b1c`), 8+ characters switching between
//!   letters and digits three or more times (`dQw4w9WgXcQ`, `a1b2c3d4`), or
//!   12+ letters of random-looking case (`NffrFeUfNVHib`: the case flips at
//!   least every other letter and both `AB` and `ab` pairs occur).
//!
//! Not templated: words and slugs (`hello-world`, `release-notes-v10`),
//! names with short numbers (`v1`, `2fa`, `iphone-15`, `windows10`, `top-10`),
//! camelCase (`getUserProfileById`, `XMLHttpRequest`), file names
//! (`logo.png`), anything with non-ASCII letters, and slugs that are ids
//! only by meaning (`/users/alice`, `/tag/rust`).
//!
//! The same rules (no extension split) decide that a query, form or
//! multipart name or a JSON object key is itself variable: such a name is
//! `{id}` in the key (a map keyed by user id is one shape).
//!
//! **What one flow cannot show.** `/users/alice` and `/users/bob` are two
//! shapes here, and so are two values of a letters-only token below the
//! thresholds. Seeing many siblings under one parent would prove the
//! position variable, but a key that depended on other flows would change
//! with fold order and break the stored keys. That rule, if wanted, belongs
//! above the key (the store grouping sibling nodes for display), not in it.
//!
//! # Parameters
//!
//! [`params`] lists, in this order and at most [`MAX_PARAMS`] per request:
//!
//! * `path`: each templated segment, named by its placeholder and 1-based
//!   segment number (`{id}@3`), the decoded segment as value;
//! * `query` and `form` (`application/x-www-form-urlencoded`): `+` is a
//!   space, `%XX` a byte, UTF-8 read lossily; a pair with no `=` has an
//!   empty value;
//! * `cookie`: each pair of every `Cookie` field;
//! * `header`: the fields in [`INTERESTING_HEADERS`], named in lower case;
//! * `json`: one parameter per leaf (scalar, `{}` or `[]`), named by its
//!   path in the edit language's form from the root (`$.items[0].qty`,
//!   [`JsonPath::rooted`]); the value is a string's text or the JSON text of
//!   any other scalar. [`Param::json_path`] is that path, ready for
//!   `--set json:...`;
//! * `multipart` (`multipart/form-data`): each part's `name`; a file part's
//!   value is its file name, not its content.
//!   Delimiters follow RFC 2046: `--boundary` at the body start or after a
//!   CRLF, then CRLF or `--` (the one reader, `crate::multipart`). A body it
//!   cannot prove a server reads the same way sets [`Analysis::truncated`]:
//!   no usable boundary or a cut `Content-Type`, no delimiter (a bare-LF body
//!   has none), no close delimiter, or a part header with a folded line, a
//!   bare LF, or a repeated `Content-Disposition`, `name` or `filename`.
//!   A JSON body with an object that names one key twice, at any depth,
//!   sets it too: only the last member is read (bn-3pn5).
//!
//! Each parameter also says where it is in this request, so a value can be
//! written back to the exact place it came from (M5 insertion points,
//! bn-3vev): the concrete JSON path, the path segment number, the
//! occurrence of a repeated name, and the byte range of the raw value
//! ([`ValueRange`]) for path, query, form and multipart values. That
//! location is not stored; the site map keeps [`Param::shape_name`].
//!
//! A declared form, multipart or JSON `Content-Type` is believed (so what
//! the values look like never changes how a body is read, nor the key);
//! without one, `core::sniff` decides from the content, so a JSON body sent
//! as `text/plain` is still read as JSON.
//!
//! # Hostile input
//!
//! Nothing here panics, on any bytes. Work and output are bounded: at most
//! [`MAX_PARAMS`] parameters, [`MAX_KEY_NAMES`] key names (the smallest in
//! sort order, so the set does not depend on the order they arrived in),
//! names cut to [`MAX_NAME`] and values to [`MAX_VALUE`] bytes, JSON and
//! form bodies read up to [`MAX_BODY`], the query up to [`MAX_QUERY`],
//! JSON followed [`MAX_JSON_DEPTH`] levels (a deeper subtree is one
//! parameter holding its JSON text). [`Analysis::truncated`] says when a
//! limit cut something.
//!
//! Owner: bn-2s3i (M4, notes/m4-layout.md).

mod params;
mod path;
#[cfg(test)]
mod tests;

use std::cmp::Ordering;
use std::fmt::{self, Write as _};
use std::str::FromStr;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::edit::json_path::JsonPath;
use crate::flow::{Destination, Headers, Request};
use crate::names::canonical::{WireHost, canonicalize_authority};
use crate::sniff::{Kind, Readable, readable_body, sniff};

/// Most parameters [`params`] lists for one request.
pub const MAX_PARAMS: usize = 256;
/// Most parameter names in one key.
pub const MAX_KEY_NAMES: usize = 128;
/// Longest parameter name kept, in bytes.
pub const MAX_NAME: usize = 256;
/// Longest parameter value kept, in bytes.
pub const MAX_VALUE: usize = 1024;
/// Most body bytes read for parameters; a longer JSON body gives none.
pub const MAX_BODY: usize = 1024 * 1024;
/// Most query bytes read.
pub const MAX_QUERY: usize = 64 * 1024;
/// Deepest JSON nesting followed.
pub const MAX_JSON_DEPTH: usize = 32;
/// Longest method or scheme kept in the key, in bytes.
const MAX_WORD: usize = 32;
/// Longest host kept in the key when it does not canonicalize, in bytes.
const MAX_HOST: usize = 255;

/// The request headers listed as `header` parameters (lower case): the ones
/// that carry credentials, tokens, client identity claims or routing
/// overrides.
pub const INTERESTING_HEADERS: &[&str] = &[
    "authorization",
    "x-api-key",
    "api-key",
    "x-auth-token",
    "x-access-token",
    "x-csrf-token",
    "x-xsrf-token",
    "csrf-token",
    "x-requested-with",
    "x-forwarded-for",
    "x-forwarded-host",
    "x-real-ip",
    "x-original-url",
    "x-rewrite-url",
    "x-http-method-override",
    "x-user-id",
    "x-tenant-id",
];

/// The version of the key format; the key starts `s<version>-`.
pub const KEY_VERSION: u32 = 1;

/// One request, as [`analyze`] reads it. Borrowed; build it with
/// [`Input::new`], [`Input::from_request`] or [`Input::from_url`].
#[derive(Debug, Clone, Copy)]
pub struct Input<'a> {
    /// Method as sent (`GET`).
    pub method: &'a [u8],
    /// `http` or `https`.
    pub scheme: &'a str,
    /// Host (any spelling; canonicalized here).
    pub host: &'a str,
    /// Port.
    pub port: u16,
    /// Path part of the target, no query (`/v1/orders/7`).
    pub path: &'a [u8],
    /// Query, without the `?`.
    pub query: Option<&'a [u8]>,
    /// The `Content-Type` value.
    pub content_type: Option<&'a [u8]>,
    /// The body, content-decoded.
    pub body: &'a [u8],
    /// The request headers (cookies and [`INTERESTING_HEADERS`]).
    pub headers: Option<&'a Headers>,
}

impl<'a> Input<'a> {
    /// A request with no headers and no body. `target` is the request
    /// target: origin form (`/a?b=1`) or absolute form
    /// (`https://h/a?b=1`, whose scheme and authority are ignored here); a
    /// `#fragment` is dropped.
    #[must_use]
    pub fn new(
        method: &'a [u8],
        scheme: &'a str,
        host: &'a str,
        port: u16,
        target: &'a [u8],
    ) -> Self {
        let (path, query) = split_target(target);
        Self {
            method,
            scheme,
            host,
            port,
            path,
            query,
            content_type: None,
            body: &[],
            headers: None,
        }
    }

    /// Every `Content-Type` field of the request, for the body gate: the
    /// headers' fields, or the one set by hand when it is not theirs.
    pub(crate) fn content_types(&self) -> Vec<&'a [u8]> {
        match self.headers {
            Some(h) if h.get(b"content-type") == self.content_type => {
                h.get_all(b"content-type").collect()
            }
            _ => self.content_type.into_iter().collect(),
        }
    }

    /// With these headers; the content type is taken from them unless one
    /// is set already.
    #[must_use]
    pub fn with_headers(mut self, headers: &'a Headers) -> Self {
        if self.content_type.is_none() {
            self.content_type = headers.get(b"content-type");
        }
        self.headers = Some(headers);
        self
    }

    /// With this (content-decoded) body.
    #[must_use]
    pub const fn with_body(mut self, body: &'a [u8]) -> Self {
        self.body = body;
        self
    }

    /// A captured request: the destination's scheme, host and port, the
    /// request line's method and target, its headers, and `body` (the
    /// request body after content decoding, which the caller does). `None`
    /// when the request line did not parse.
    #[must_use]
    pub fn from_request(
        destination: &'a Destination,
        request: &'a Request,
        body: &'a [u8],
    ) -> Option<Self> {
        let line = request.line.as_ref()?;
        Some(
            Self::new(
                &line.method.0,
                destination.scheme.as_str(),
                &destination.host,
                destination.port,
                &line.target.0,
            )
            .with_headers(&request.headers)
            .with_body(body),
        )
    }

    /// A URL (a crawl link), with no headers or body. `None` when it has no
    /// host or no known port.
    #[must_use]
    pub fn from_url(method: &'a [u8], url: &'a url::Url) -> Option<Self> {
        let mut input = Self::new(
            method,
            url.scheme(),
            url.host_str()?,
            url.port_or_known_default()?,
            url.path().as_bytes(),
        );
        input.query = url.query().map(str::as_bytes);
        Some(input)
    }
}

/// `(path, query)` of a request target.
fn split_target(target: &[u8]) -> (&[u8], Option<&[u8]>) {
    let mut rest = target;
    for scheme in [&b"http://"[..], b"https://"] {
        if rest.len() >= scheme.len() && rest[..scheme.len()].eq_ignore_ascii_case(scheme) {
            let after = &rest[scheme.len()..];
            let end = after
                .iter()
                .position(|&b| matches!(b, b'/' | b'?' | b'#'))
                .unwrap_or(after.len());
            rest = &after[end..];
            break;
        }
    }
    if let Some(hash) = rest.iter().position(|&b| b == b'#') {
        rest = &rest[..hash];
    }
    rest.iter()
        .position(|&b| b == b'?')
        .map_or((rest, None), |q| (&rest[..q], Some(&rest[q + 1..])))
}

/// Where a parameter is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
#[non_exhaustive]
pub enum Location {
    /// The query string.
    Query,
    /// An `application/x-www-form-urlencoded` body.
    Form,
    /// A leaf of a JSON body.
    Json,
    /// A part of a `multipart/form-data` body.
    Multipart,
    /// A `Cookie` pair.
    Cookie,
    /// One of [`INTERESTING_HEADERS`].
    Header,
    /// A templated path segment.
    Path,
}

impl Location {
    /// Every location.
    pub const ALL: &'static [Self] = &[
        Self::Query,
        Self::Form,
        Self::Json,
        Self::Multipart,
        Self::Cookie,
        Self::Header,
        Self::Path,
    ];

    /// The name: the JSON, text and store form (`params.location`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Query => "query",
            Self::Form => "form",
            Self::Json => "json",
            Self::Multipart => "multipart",
            Self::Cookie => "cookie",
            Self::Header => "header",
            Self::Path => "path",
        }
    }

    /// Whether names in this location are part of the shape key.
    #[must_use]
    pub const fn in_key(self) -> bool {
        matches!(
            self,
            Self::Query | Self::Form | Self::Json | Self::Multipart
        )
    }
}

/// Sorted by name, so the key's order is the order of the text.
impl Ord for Location {
    fn cmp(&self, other: &Self) -> Ordering {
        self.as_str().cmp(other.as_str())
    }
}

impl PartialOrd for Location {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl fmt::Display for Location {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A location name that is not one.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error(
    "unknown parameter location {0:?} (one of query, form, json, multipart, cookie, header, path)"
)]
pub struct UnknownLocation(pub String);

impl FromStr for Location {
    type Err = UnknownLocation;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        Self::ALL
            .iter()
            .copied()
            .find(|l| l.as_str() == text)
            .ok_or_else(|| UnknownLocation(text.to_owned()))
    }
}

/// One parameter of one request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Param {
    /// Where it is.
    pub location: Location,
    /// Its name as sent (decoded); for `json` the path from the root
    /// (`$.items[0].qty`); for `path` the placeholder and segment number
    /// (`{id}@3`); for `header` the lower-case field name.
    pub name: String,
    /// The name the shape key uses and the inventory groups by: indexes
    /// collapsed (`$.items[].qty`, `ids[]`), a name that is itself variable
    /// written `{id}`. Equal to `name` for cookies, headers and paths.
    pub shape_name: String,
    /// The value, decoded, at most [`MAX_VALUE`] bytes.
    pub value: String,
    /// For `json`, the concrete path in the edit language
    /// (`--set json:<path>=...`); [`crate::edit::json_path::locate`] gives
    /// the value's byte span in the body.
    pub json_path: Option<JsonPath>,
    /// For `path`, the 1-based segment number in the normalised path.
    pub segment: Option<usize>,
    /// Which occurrence of this location and name in this request it is,
    /// from 0 (`?a=1&a=2` gives occurrences 0 and 1 of `a`).
    pub occurrence: usize,
    /// Where the raw (still encoded) value is in the message, when that is
    /// cheap to say: `path`, `query`, `form` and non-file `multipart`
    /// values. `None` for cookies, headers, JSON (use [`Param::json_path`])
    /// and file parts. Not stored: it locates the value in this request
    /// only (M5 insertion points, bn-3vev).
    pub value_range: Option<ValueRange>,
}

/// Which part of a request [`ValueRange`] counts bytes in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
#[non_exhaustive]
pub enum Part {
    /// [`Input::path`].
    Path,
    /// [`Input::query`], without the `?`.
    Query,
    /// [`Input::body`].
    Body,
}

/// A byte range `start..end` of a raw value in one part of the request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ValueRange {
    /// The part the offsets count in.
    pub part: Part,
    /// First byte.
    pub start: usize,
    /// One past the last byte.
    pub end: usize,
}

/// A parameter name in a key.
#[derive(
    Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
pub struct KeyName {
    /// Where it is.
    pub location: Location,
    /// [`Param::shape_name`].
    pub name: String,
}

/// An endpoint: what [`ShapeKey`] identifies.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
pub struct Shape {
    method: String,
    scheme: String,
    host: String,
    port: u16,
    template: String,
    operation: Option<String>,
    names: Vec<KeyName>,
    key: ShapeKey,
}

impl Shape {
    /// The shape of one request. Same as `analyze(input).shape`.
    #[must_use]
    pub fn of(input: &Input<'_>) -> Self {
        analyze(input).shape
    }

    /// The stable key (module doc, "The key").
    #[must_use]
    pub const fn key(&self) -> &ShapeKey {
        &self.key
    }

    /// Upper-case method.
    #[must_use]
    pub fn method(&self) -> &str {
        &self.method
    }

    /// Lower-case scheme.
    #[must_use]
    pub fn scheme(&self) -> &str {
        &self.scheme
    }

    /// Canonical host.
    #[must_use]
    pub fn host(&self) -> &str {
        &self.host
    }

    /// Port.
    #[must_use]
    pub const fn port(&self) -> u16 {
        self.port
    }

    /// The path template (`/v1/orders/{id}`), ASCII.
    #[must_use]
    pub fn template(&self) -> &str {
        &self.template
    }

    /// The GraphQL operation name, when the request names one (in a JSON
    /// or GraphQL body, or an `operationName` query parameter).
    #[must_use]
    pub fn operation(&self) -> Option<&str> {
        self.operation.as_deref()
    }

    /// The parameter names in the key, sorted.
    #[must_use]
    pub fn names(&self) -> &[KeyName] {
        &self.names
    }

    /// The canonical text the key hashes (module doc, "The key").
    #[must_use]
    pub fn canonical(&self) -> String {
        canonical_text(
            &self.method,
            &self.scheme,
            &self.host,
            self.port,
            &self.template,
            self.operation.as_deref(),
            &self.names,
        )
    }
}

fn canonical_text(
    method: &str,
    scheme: &str,
    host: &str,
    port: u16,
    template: &str,
    operation: Option<&str>,
    names: &[KeyName],
) -> String {
    let mut out = format!("teapot-shape {KEY_VERSION}\n");
    for (field, value) in [("method", method), ("scheme", scheme), ("host", host)] {
        let _ = writeln!(out, "{field} {}", escape(value));
    }
    let _ = writeln!(out, "port {port}");
    let _ = writeln!(out, "template {}", escape(template));
    if let Some(operation) = operation {
        let _ = writeln!(out, "operation {}", escape(operation));
    }
    for name in names {
        let _ = writeln!(out, "name {} {}", name.location, escape(&name.name));
    }
    out
}

/// Bytes outside `!`..`~`, and `%`, as `%XX`.
fn escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for &byte in text.as_bytes() {
        if byte.is_ascii_graphic() && byte != b'%' {
            out.push(char::from(byte));
        } else {
            let _ = write!(out, "%{byte:02X}");
        }
    }
    out
}

/// A shape key: `s1-` and 32 lower-case hex digits (module doc, "The
/// key"). JSON form: the text.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct ShapeKey(String);

/// Text that is not a shape key.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("not a shape key: {0:?} (expected `s1-` and 32 lower-case hex digits)")]
pub struct BadShapeKey(pub String);

impl ShapeKey {
    /// The key of a canonical text.
    fn of_canonical(text: &str) -> Self {
        let digest = Sha256::digest(text.as_bytes());
        let mut key = format!("s{KEY_VERSION}-");
        for byte in digest.iter().take(16) {
            let _ = write!(key, "{byte:02x}");
        }
        Self(key)
    }

    /// The text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl FromStr for ShapeKey {
    type Err = BadShapeKey;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let prefix = format!("s{KEY_VERSION}-");
        let ok = text.strip_prefix(&prefix).is_some_and(|hex| {
            hex.len() == 32 && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        });
        if ok {
            Ok(Self(text.to_owned()))
        } else {
            Err(BadShapeKey(crate::redact::cut_for_message(text, 80)))
        }
    }
}

impl TryFrom<String> for ShapeKey {
    type Error = BadShapeKey;

    fn try_from(text: String) -> Result<Self, Self::Error> {
        text.parse()
    }
}

impl From<ShapeKey> for String {
    fn from(key: ShapeKey) -> Self {
        key.0
    }
}

impl fmt::Display for ShapeKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl JsonSchema for ShapeKey {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        std::borrow::Cow::Borrowed("ShapeKey")
    }

    fn json_schema(_generator: &mut schemars::SchemaGenerator) -> schemars::Schema {
        schemars::json_schema!({
            "type": "string",
            "pattern": "^s1-[0-9a-f]{32}$",
            "description": "An endpoint shape key: `s1-` and 32 hex digits (teapot-core shape)."
        })
    }
}

/// A request's shape and parameters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Analysis {
    /// The endpoint.
    pub shape: Shape,
    /// Its parameters (module doc, "Parameters").
    pub params: Vec<Param>,
    /// A limit cut the path, the parameters, the key names or the body.
    pub truncated: bool,
    /// The root fields a GraphQL request selects, as `type name` (`query
    /// user`): not part of the key, which holds the operation name only.
    /// Empty for any other request, or when the text names none.
    pub graphql_fields: Vec<String>,
}

/// What [`body_analysis`] found.
pub(crate) struct BodyReading {
    /// The analysis of the body alone.
    pub analysis: Analysis,
    /// The body is not read as any format because nothing about it is
    /// proven (a `Content-Type` that does not parse, a malformed parameter,
    /// a charset or encoding the reader cannot read).
    pub doubtful: bool,
    /// The body is read as multipart.
    pub multipart: bool,
}

/// The analysis of a body alone, read through the request's `Content-Type`
/// header or headers and nothing else (bn-26rd, review th-2wyel3): a cap in
/// the path, query, cookies or other headers does not count. Points are
/// neither listed nor written for a multipart or XML body the reader cannot
/// prove whole, nor for a doubtful one.
pub(crate) fn body_analysis(headers: &crate::flow::Headers, body: &[u8]) -> BodyReading {
    let mut only = crate::flow::Headers::new();
    for value in headers.get_all(b"content-type") {
        only.push(b"Content-Type", value.to_vec());
    }
    let contents: Vec<&[u8]> = only.get_all(b"content-type").collect();
    let kind = body_kind(&contents, body);
    let analysis = analyze(
        &Input::new(b"POST", "http", "", 0, b"/")
            .with_headers(&only)
            .with_body(body),
    );
    BodyReading {
        analysis,
        doubtful: matches!(kind, BodyKind::Doubtful),
        multipart: matches!(kind, BodyKind::Multipart { .. }),
    }
}

/// Whether `query` is read cut or ambiguous (a cap, a raw `;` separator).
/// It is analysed alone, under the fixed short path `/` (bn-26rd, review
/// th-3mg7nc): a long path, or one with many segments, neither hides nor
/// causes a cut of the query.
pub(crate) fn query_cut(query: &[u8]) -> bool {
    let mut target = Vec::with_capacity(query.len() + 2);
    target.extend_from_slice(b"/?");
    target.extend_from_slice(query);
    analyze(&Input::new(b"GET", "http", "", 0, &target)).truncated
}

/// Whether `input` may be cut by a doubt rather than a limit.
///
/// A doubt is a body type teapot cannot prove (see [`BodyKind::Doubtful`]), a
/// multipart body, a JSON body with an object that names one key twice
/// (bn-3pn5), or a raw `;` in the query or a form body. The session capture
/// names these by its own checks (bn-1yqm) before it says "a limit".
#[must_use]
pub fn cut_by_doubt(input: &Input<'_>) -> bool {
    if json_body_with_duplicate_key(input) {
        return true;
    }
    let contents = input.content_types();
    let semicolon = |text: &[u8]| text.contains(&b';');
    match body_kind(&contents, input.body) {
        BodyKind::Doubtful | BodyKind::Multipart { .. } => true,
        BodyKind::Form => semicolon(input.body) || semicolon(input.query.unwrap_or_default()),
        _ => semicolon(input.query.unwrap_or_default()),
    }
}

/// Whether `input`'s body is read as JSON and an object in it names one
/// key twice, at any depth (bn-3pn5, review cr-21i0w9).
///
/// The body is judged by the one body gate [`analyze`] uses: the declared
/// type, else what `core::sniff` finds. Only
/// the last member of such a key is a parameter, so a caller that writes
/// the request bytes to a file refuses it. A body read as anything else
/// (a form, multipart, a type the gate doubts) is never judged here.
#[must_use]
pub fn json_body_with_duplicate_key(input: &Input<'_>) -> bool {
    matches!(
        body_kind(&input.content_types(), input.body),
        BodyKind::Json { .. }
    ) && crate::edit::json_path::has_duplicate_key(input.body)
}

/// The parameters of one request. Same as `analyze(input).params`.
#[must_use]
pub fn params(input: &Input<'_>) -> Vec<Param> {
    analyze(input).params
}

/// The shape and parameters of one request; never panics, bounded work.
#[must_use]
pub fn analyze(input: &Input<'_>) -> Analysis {
    let template = path::template(input.path);
    let mut out = params::Collector::new();
    out.truncated |= template.truncated;
    params::path(&mut out, &template.vars);
    let query = input.query.unwrap_or_default();
    params::query(&mut out, query);
    if let Some(headers) = input.headers {
        params::cookies(&mut out, headers);
        params::headers(&mut out, headers);
    }
    let mut operation = None;
    let mut graphql_fields = Vec::new();
    // bn-26rd (reviews th-370rrl, th-cvsov5): the one gate decides what the
    // body is; a type it doubts is cut, not guessed at.
    let contents = input.content_types();
    match body_kind(&contents, input.body) {
        BodyKind::Form => params::pairs(&mut out, Location::Form, Part::Body, input.body, MAX_BODY),
        BodyKind::Json { graphql } => {
            operation = params::json(&mut out, input.body).or(graphql);
            // A JSON body with no `query` key is no GraphQL request.
            if input.body.windows(7).any(|w| w == b"\"query\"") {
                graphql_fields = crate::sniff::graphql_root_fields(input.body);
            }
        }
        BodyKind::GraphQl(name) => {
            operation = name;
            graphql_fields = crate::sniff::graphql_root_fields(input.body);
        }
        BodyKind::Multipart { boundary, cut } => {
            params::multipart(&mut out, input.body, boundary.as_deref(), cut);
        }
        BodyKind::Other => {}
        BodyKind::Doubtful => out.truncated = true,
    }
    if operation.is_none() {
        operation = out
            .params
            .iter()
            .find(|p| p.location == Location::Query && p.name == "operationName")
            .and_then(|p| params::graphql_name(&p.value));
    }
    let mut seen: std::collections::HashMap<(Location, String), usize> =
        std::collections::HashMap::new();
    for param in &mut out.params {
        let count = seen
            .entry((param.location, param.name.clone()))
            .or_default();
        param.occurrence = *count;
        *count += 1;
    }
    let method = word(input.method).to_ascii_uppercase();
    let scheme = word(input.scheme.as_bytes()).to_ascii_lowercase();
    let host = canonical_host(input.host);
    let names: Vec<KeyName> = std::mem::take(&mut out.names)
        .into_iter()
        .map(|(location, name)| KeyName { location, name })
        .collect();
    let text = canonical_text(
        &method,
        &scheme,
        &host,
        input.port,
        &template.text,
        operation.as_deref(),
        &names,
    );
    let shape = Shape {
        key: ShapeKey::of_canonical(&text),
        method,
        scheme,
        host,
        port: input.port,
        template: template.text,
        operation,
        names,
    };
    Analysis {
        shape,
        params: out.params,
        truncated: out.truncated,
        graphql_fields,
    }
}

/// How a body is read for parameters.
enum BodyKind {
    Form,
    /// JSON, with the operation name `core::sniff` found if it is GraphQL.
    Json {
        graphql: Option<String>,
    },
    /// A bare GraphQL document and its operation name.
    GraphQl(Option<String>),
    /// A multipart body: its boundary (`None` when the `Content-Type` has
    /// no usable one) and whether the `Content-Type` was cut before its
    /// parameters ended. The analysis says so (`truncated`) when it cannot
    /// read the body, rather than reading none of it.
    Multipart {
        boundary: Option<String>,
        cut: bool,
    },
    /// Not read, and cut: the `Content-Type` does not parse, was cut, has a
    /// malformed parameter list, or the body may be in an encoding the
    /// readers cannot read (`core::sniff::encoding_doubtful`).
    Doubtful,
    Other,
}

/// A declared form, multipart or JSON type is believed, so that what the
/// values look like never changes how the body is read (and so the key);
/// with no such declaration the content decides (`core::sniff`).
fn body_kind(content_types: &[&[u8]], body: &[u8]) -> BodyKind {
    if body.is_empty() {
        return BodyKind::Other;
    }
    let content_type = content_types.first().copied();
    // bn-26rd (reviews th-r57qxj, th-1w24fk, th-kqe2hv, th-cvsov5): a type
    // the gate doubts is not read as any format, and not sniffed.
    match readable_body(content_types, body) {
        Err(_) => return BodyKind::Doubtful,
        Ok(Readable::Form) => return BodyKind::Form,
        Ok(Readable::Multipart(boundary)) => {
            return BodyKind::Multipart {
                boundary: Some(boundary),
                cut: false,
            };
        }
        Ok(Readable::Json) => {
            return BodyKind::Json {
                graphql: graphql_operation(content_type, body),
            };
        }
        Ok(Readable::Absent | Readable::Html | Readable::Xml | Readable::Other(_)) => {}
    }
    match sniff(content_type, body).kind {
        Kind::Form => BodyKind::Form,
        Kind::Json => BodyKind::Json { graphql: None },
        Kind::GraphQl { operation_name, .. } => {
            if serde_json::from_slice::<serde::de::IgnoredAny>(body.get(..MAX_BODY).unwrap_or(body))
                .is_ok()
            {
                BodyKind::Json {
                    graphql: operation_name,
                }
            } else {
                BodyKind::GraphQl(operation_name)
            }
        }
        Kind::Multipart {
            boundary: Some(boundary),
        } => BodyKind::Multipart {
            boundary: Some(boundary),
            cut: false,
        },
        _ => BodyKind::Other,
    }
}

/// The boundary the inventory reads a multipart body with.
///
/// It is the declared `boundary` parameter, or, when the `Content-Type` cannot be parsed (not
/// UTF-8, say), the one `core::sniff` takes from the body's first line.
/// `None` when the body is not read as multipart. The points writer checks
/// a payload against this one, so that what it refuses is what would end a
/// part for the reader (bn-21ea); the session capture reads a kept step's
/// multipart body with it (bn-1yqm). `content_types` are every `Content-Type`
/// field (bn-26rd, the one body gate).
#[must_use]
pub fn multipart_boundary(content_types: &[&[u8]], body: &[u8]) -> Option<String> {
    match body_kind(content_types, body) {
        BodyKind::Multipart { boundary, .. } => boundary,
        _ => None,
    }
}

/// The GraphQL operation name `core::sniff` reads from a JSON body.
fn graphql_operation(content_type: Option<&[u8]>, body: &[u8]) -> Option<String> {
    match sniff(content_type, body).kind {
        Kind::GraphQl { operation_name, .. } => operation_name,
        _ => None,
    }
}

/// At most [`MAX_WORD`] bytes, lossy UTF-8.
fn word(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes.get(..MAX_WORD).unwrap_or(bytes)).into_owned()
}

/// The canonical host (`core::names`), or the text lower-cased when it does
/// not canonicalize.
///
/// This is the host a [`Shape`] (and so a `shape:` key) carries for a
/// destination host. The store narrows `shape:` by it (bn-iq7y).
#[must_use]
pub fn canonical_host(host: &str) -> String {
    match canonicalize_authority(host.as_bytes()) {
        Ok(WireHost::Name(name)) => name.as_str().to_owned(),
        Ok(WireHost::Address(ip)) => ip.to_string(),
        _ => params::cap(host.to_owned(), MAX_HOST).to_lowercase(),
    }
}

/// bn-3hnr: the path template a site-map node has for `path`.
///
/// `path` is the path part of a request target, no query: `/v1/orders/42`
/// gives `/v1/orders/{id}`. `core::api_doc` matches an imported operation's
/// literal segments with it, so both sides are spelled by the one rule.
#[must_use]
pub fn path_template(path: &[u8]) -> String {
    path::template(path).text
}

/// bn-2u1k: whether a name (a query or form name, a JSON object key) is
/// itself variable.
///
/// It is the rule that writes such a name `{id}` in [`Param::shape_name`]
/// (module docs, "Which segments are parameters"). `core::api_infer` folds
/// the values under such keys into one `additionalProperties` schema, as the
/// shape key folds them into one name.
#[must_use]
pub fn is_variable_name(name: &str) -> bool {
    path::is_variable_name(name.as_bytes())
}

pub use params::PairName;

/// bn-3907: what a query, form or multipart name is to the shape key.
///
/// [`Param::shape_name`] spells it: [`PairName::Variable`] is written
/// `{id}`, a [`PairName::Literal`] as it is, so a literal name `{id}` and a
/// variable name share a spelling but not a kind. `name` is
/// [`Param::name`]: its cut to [`MAX_NAME`] keeps the kind, as every name
/// longer than the longest literal segment (96 bytes) is variable.
#[must_use]
pub fn pair_name(name: &str) -> PairName {
    params::pair_name(name)
}

// A name cut to `MAX_NAME` is still past the longest literal segment, so it
// is variable before and after the cut (`pair_name`).
const _: () = assert!(MAX_NAME > path::LONG_SEGMENT);

/// bn-2u1k: `%XX` decoded to its byte, as path segments are decoded (`+`
/// stays): `core::api_infer` judges a segment's decoded text too.
#[must_use]
pub fn percent_decode(raw: &[u8]) -> Vec<u8> {
    path::percent_decode(raw)
}
