//! Request and response: start line, headers, body reference, trailers,
//! timestamps (start, headers done, body done), raw bytes as received and as sent.
//!
//! A flow holds each message twice when it was forwarded: as received (from
//! the client, or from the upstream transport) and as sent (to the upstream,
//! or to the client), because forwarding rewrites a proxy-form request and
//! stages may edit (plan 6.2, 6.5). Connection facts qualify whether an
//! upstream form is physical wire evidence or a parsed/rebuilt logical
//! representation. Both are this same type.
//!
//! Owner: bn-2at.

use std::borrow::Cow;

use schemars::JsonSchema;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use time::OffsetDateTime;

use super::anomaly::Anomaly;
use super::body::Body;
use super::bytes::{WireBytes, deserialize_bytes, serialize_bytes};
use super::headers::Headers;

/// The HTTP version in a start line.
///
/// JSON: the version text as sent (`"HTTP/1.1"`), in the [`WireBytes`] form
/// so an odd version is kept exactly.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum HttpVersion {
    /// `HTTP/1.0`.
    Http10,
    /// `HTTP/1.1`.
    Http11,
    /// Anything else, exactly as sent.
    Other(WireBytes),
}

impl HttpVersion {
    /// The version from its wire text. Exact match only: `http/1.1` is
    /// `Other`.
    #[must_use]
    pub fn from_bytes(text: &[u8]) -> Self {
        match text {
            b"HTTP/1.0" => Self::Http10,
            b"HTTP/1.1" => Self::Http11,
            other => Self::Other(WireBytes::from(other)),
        }
    }

    /// The wire text.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        match self {
            Self::Http10 => b"HTTP/1.0",
            Self::Http11 => b"HTTP/1.1",
            Self::Other(bytes) => bytes.as_bytes(),
        }
    }
}

impl Serialize for HttpVersion {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serialize_bytes(self.as_bytes(), serializer)
    }
}

impl<'de> Deserialize<'de> for HttpVersion {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserialize_bytes(deserializer).map(|bytes| Self::from_bytes(&bytes))
    }
}

impl JsonSchema for HttpVersion {
    fn schema_name() -> Cow<'static, str> {
        Cow::Borrowed("HttpVersion")
    }

    fn json_schema(generator: &mut schemars::SchemaGenerator) -> schemars::Schema {
        generator.subschema_for::<WireBytes>()
    }
}

/// A request line: method, target and version, each as sent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct RequestLine {
    /// Method, case kept.
    pub method: WireBytes,
    /// Request target as sent: origin-form (`/a?b`), absolute-form
    /// (`http://h/a`), authority-form (`CONNECT h:443`) or `*`.
    pub target: WireBytes,
    /// Version.
    pub version: HttpVersion,
}

/// A status line: version, code and reason phrase, as sent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct StatusLine {
    /// Version.
    pub version: HttpVersion,
    /// Status code. Three digits on the wire; the codec records anything else
    /// as an `invalid_start_line` anomaly.
    pub status: u16,
    /// Reason phrase, possibly empty.
    pub reason: WireBytes,
}

/// When a message's parts started and finished, as UTC timestamps.
///
/// For a received message: first byte read, head parsed, body read. For a sent
/// message: first byte written, head written, body written. JSON: RFC 3339.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Timing {
    /// First byte.
    #[serde(with = "time::serde::rfc3339")]
    #[schemars(with = "String", extend("format" = "date-time"))]
    pub start: OffsetDateTime,
    /// Head complete. Null if it never completed.
    #[serde(with = "time::serde::rfc3339::option")]
    #[schemars(with = "Option<String>", extend("format" = "date-time"))]
    pub headers_done: Option<OffsetDateTime>,
    /// Body complete (or ended). Null if it never ended.
    #[serde(with = "time::serde::rfc3339::option")]
    #[schemars(with = "Option<String>", extend("format" = "date-time"))]
    pub body_done: Option<OffsetDateTime>,
}

impl Timing {
    /// Timing for a message whose first byte arrived (or left) at `start`.
    #[must_use]
    pub const fn starting(start: OffsetDateTime) -> Self {
        Self {
            start,
            headers_done: None,
            body_done: None,
        }
    }
}

/// An HTTP request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Request {
    /// The request line. Null only when it could not be parsed; the flow is
    /// then `malformed` and `raw_head` holds what arrived.
    pub line: Option<RequestLine>,
    /// Header fields in order.
    pub headers: Headers,
    /// Body. Null when the message has no body section; see `body` module
    /// docs for empty versus missing.
    pub body: Option<Body>,
    /// Trailer fields of a chunked body; null when there was no trailer section.
    pub trailers: Option<Headers>,
    /// The head exactly as received or as written: start line, header lines
    /// and the blank line, within the head limit.
    pub raw_head: WireBytes,
    /// Oddities found while parsing, in order.
    pub anomalies: Vec<Anomaly>,
    /// Timestamps.
    pub timing: Timing,
}

/// An HTTP response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Response {
    /// The status line. Null only when it could not be parsed.
    pub line: Option<StatusLine>,
    /// Header fields in order.
    pub headers: Headers,
    /// Body. Null when the message has no body section (`HEAD`, `1xx`, `204`,
    /// `304`).
    pub body: Option<Body>,
    /// Trailer fields of a chunked body; null when there was no trailer section.
    pub trailers: Option<Headers>,
    /// The head exactly as received or as written.
    pub raw_head: WireBytes,
    /// Oddities found while parsing, in order.
    pub anomalies: Vec<Anomaly>,
    /// Timestamps.
    pub timing: Timing,
}

impl Request {
    /// Whether the head says a body follows: a `Transfer-Encoding`, or a
    /// `Content-Length` that is not 0 in any of its fields or list members
    /// (an imported head may disagree with itself).
    #[must_use]
    pub fn announces_body(&self) -> bool {
        self.headers.contains(b"transfer-encoding")
            || (self.headers.get_all(b"content-length"))
                .flat_map(|field| field.split(|&b| b == b','))
                .any(|n| n.trim_ascii() != b"0")
    }

    /// The method bytes, when the request line parsed.
    #[must_use]
    pub fn method(&self) -> Option<&[u8]> {
        self.line.as_ref().map(|line| line.method.as_bytes())
    }
}

impl Response {
    /// The status code, when the status line parsed.
    #[must_use]
    pub fn status(&self) -> Option<u16> {
        self.line.as_ref().map(|line| line.status)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_text_round_trips_exactly() {
        for text in [
            &b"HTTP/1.1"[..],
            b"HTTP/1.0",
            b"http/1.1",
            b"HTTP/2",
            b"\xff",
        ] {
            let version = HttpVersion::from_bytes(text);
            assert_eq!(version.as_bytes(), text);
            let json = serde_json::to_string(&version).unwrap_or_default();
            assert_eq!(
                serde_json::from_str::<HttpVersion>(&json).ok(),
                Some(version)
            );
        }
        assert_eq!(HttpVersion::from_bytes(b"HTTP/1.1"), HttpVersion::Http11);
        assert!(matches!(
            HttpVersion::from_bytes(b"http/1.1"),
            HttpVersion::Other(_)
        ));
    }
}
