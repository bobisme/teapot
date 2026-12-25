//! HAR 1.2 import: a HAR file read as flows, with limits (bn-2p7).
//!
//! A HAR file is hostile input. This module never panics on it, reads it
//! through a byte cap, and holds one entry's JSON at a time (the document is
//! walked with a streaming visitor; only the converted flows are kept), so
//! memory is bounded by [`ImportLimits`], not by what the file claims.
//!
//! # What an entry becomes
//!
//! - One [`Flow`] per entry, origin `import`, provenance `originated` (an
//!   imported request was not relayed by teapot), no connection facts.
//! - The method, URL (scheme, host, port, target), `httpVersion`, headers in
//!   HAR order (duplicates and case kept) and timings. The recognized HTTP
//!   versions are `HTTP/1.0`, `HTTP/1.1` and `HTTP/2` (also `h2` and
//!   `HTTP/2.0`). Unknown values use an HTTP/1.1 start line, as before.
//!   HTTP/2 pseudo-headers (`:authority`) are dropped, and
//!   so is a header whose name is not an HTTP token. CR, LF and NUL in a header
//!   value are replaced by a space, so a hostile HAR cannot inject a header
//!   when a flow is replayed. Both are counted in [`ParsedHar`].
//! - `raw_head` stays empty: the bytes of a head were never captured, and an
//!   export or a raw replay says so rather than show text made up here.
//! - A body is `postData.text` or `content.text` (base64 when the HAR says so),
//!   or, for a request with only `postData.params`, the form re-encoded. The
//!   body is [`Completeness::Complete`] only when nothing says otherwise. It is
//!   **truncated** when the HAR declares more bytes than it carries (`content.size`
//!   or `bodySize` larger than the text, an empty text for a declared body), when
//!   a body is cut at the capture limit, or when the HAR's own comment says it
//!   was cut ("truncated", "not loaded", "omitted", as teapot's export writes
//!   them); **interrupted** when the comment says so. Never implied (plan 6.6).
//!   A re-encoded form is truncated unless its length matches the declared one.
//! - A response with status 0 (a failed request, as browsers and teapot's export
//!   write it) becomes a flow in state `error` with no response.
//! - An entry that cannot be a flow (no request, a URL that is not `http` or
//!   `https`, a host that does not canonicalize, control bytes in the URL or
//!   method, an oversized head) is skipped and listed in [`ParsedHar::skipped`]
//!   with the reason; the other entries are still imported.
//!
//! Bodies are kept as the HAR carries them, which is decoded. So that the
//! message does not lie about its bytes, `Content-Encoding` and
//! `Transfer-Encoding` are removed from a message whose body is stored, a
//! present `Content-Length` is set to the stored length, and the flow is tagged
//! `import-decoded` (see `decode_claims`).
//!
//! Owner: bn-2p7. The round-trip partner is `crate::export::har`.

use std::fmt;
use std::io::{self, BufRead as _, BufReader, Read};

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD};
use serde::de::{DeserializeSeed, Deserializer, IgnoredAny, MapAccess, SeqAccess, Visitor};
use serde_json::Value;
use teapot_core::flow::{
    Annotations, Body, BodyRef, Completeness, ConnectionFacts, Delivery, Destination, Flow,
    FlowHttpVersion, FlowId, FlowState, Headers, HttpVersion, Origin, Provenance, Request,
    RequestLine, Response, Scheme, StatusLine, Timing, WireBytes,
};
use teapot_core::names::canonical::{WireHost, canonicalize_authority};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use crate::blob::DEFAULT_CAPTURE_LIMIT;

#[cfg(test)]
mod tests;

/// The bounds on one import. Everything a HAR can make large has one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportLimits {
    /// Bytes read from the file. More is refused ([`HarError::TooLarge`]).
    pub max_file_bytes: u64,
    /// Entries read. More is refused ([`HarError::TooManyEntries`]).
    pub max_entries: usize,
    /// Bytes of one body kept; a longer body is cut and marked truncated.
    /// Defaults to the capture limit (20 MiB).
    pub max_body_bytes: u64,
    /// Headers in one message; an entry with more is skipped.
    pub max_headers: usize,
    /// Bytes of one message's header names and values; more skips the entry.
    pub max_head_bytes: usize,
    /// Bytes of a URL; a longer one skips the entry.
    pub max_url_bytes: usize,
    /// Skipped entries listed with their reason (the rest are only counted).
    pub max_skipped_listed: usize,
}

impl Default for ImportLimits {
    fn default() -> Self {
        Self {
            max_file_bytes: 512 * 1024 * 1024,
            max_entries: 100_000,
            max_body_bytes: DEFAULT_CAPTURE_LIMIT,
            max_headers: 1024,
            max_head_bytes: 1024 * 1024,
            max_url_bytes: 64 * 1024,
            max_skipped_listed: 100,
        }
    }
}

/// Why a HAR file could not be imported at all.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum HarError {
    /// The file is longer than [`ImportLimits::max_file_bytes`].
    #[error("the HAR is larger than the {limit} byte limit")]
    TooLarge {
        /// The limit.
        limit: u64,
    },
    /// The file has more entries than [`ImportLimits::max_entries`].
    #[error("the HAR has more than {limit} entries")]
    TooManyEntries {
        /// The limit.
        limit: usize,
    },
    /// The file could not be read.
    #[error("cannot read the HAR: {0}")]
    Read(#[source] io::Error),
    /// The file is not JSON, or nests deeper than the parser allows (128).
    #[error("the file is not valid JSON: {0}")]
    Json(String),
    /// The file is JSON but has no `log.entries` array.
    #[error("the file is not a HAR: it has no log.entries array")]
    NotAHar,
}

/// An entry that was not imported.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Skipped {
    /// The entry's position in `log.entries`, from 0.
    pub index: usize,
    /// Why.
    pub reason: String,
}

/// What a HAR holds, as flows ready to write.
#[derive(Debug, Default)]
pub struct ParsedHar {
    /// The flows, in file order. Ids are 0: the writer allocates them.
    pub flows: Vec<Flow>,
    /// Entries not imported, at most [`ImportLimits::max_skipped_listed`].
    pub skipped: Vec<Skipped>,
    /// Every entry not imported, listed or not.
    pub skipped_total: u64,
    /// Entries read.
    pub entries: u64,
    /// Flows with a body that is not complete (truncated or interrupted).
    pub incomplete: u64,
    /// Pseudo-headers and headers with an invalid name that were dropped.
    pub dropped_headers: u64,
    /// Header values in which CR, LF or NUL were replaced.
    pub sanitized_headers: u64,
    /// Messages from which `Content-Encoding` and `Transfer-Encoding` were
    /// removed, because the HAR carries the body decoded. Their flows are
    /// tagged `import-decoded`.
    pub encodings_removed: u64,
    /// The `log.creator.name` the HAR gives, shortened and cleaned.
    pub creator: Option<String>,
}

// ---- reading ----------------------------------------------------------------

/// Counts the bytes that pass through.
struct Counted<R> {
    inner: R,
    read: u64,
}

impl<R: Read> Read for Counted<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.read += n as u64;
        Ok(n)
    }
}

/// Reads a HAR from `reader`.
///
/// `fallback` is the time given to an entry whose `startedDateTime` is
/// missing or unreadable: the caller's clock, since this module reads none.
///
/// # Errors
///
/// [`HarError`] when the file is too large, has too many entries, cannot be
/// read, is not JSON (or nests more than 128 levels), or has no
/// `log.entries`. Bad single entries are skipped, not errors.
pub fn parse<R: Read>(
    reader: R,
    limits: &ImportLimits,
    fallback: OffsetDateTime,
) -> Result<ParsedHar, HarError> {
    let mut counted = Counted {
        inner: reader.take(limits.max_file_bytes.saturating_add(1)),
        read: 0,
    };
    let result = {
        let mut buffered = BufReader::new(&mut counted);
        skip_bom(&mut buffered).map_err(HarError::Read)?;
        walk(&mut buffered, limits, fallback)
    };
    if counted.read > limits.max_file_bytes {
        return Err(HarError::TooLarge {
            limit: limits.max_file_bytes,
        });
    }
    result
}

/// Reads a HAR held in memory. See [`parse`].
///
/// # Errors
///
/// As [`parse`].
pub fn parse_bytes(
    bytes: &[u8],
    limits: &ImportLimits,
    fallback: OffsetDateTime,
) -> Result<ParsedHar, HarError> {
    parse(bytes, limits, fallback)
}

fn skip_bom<R: Read>(reader: &mut BufReader<R>) -> io::Result<()> {
    if reader.fill_buf()?.starts_with(b"\xef\xbb\xbf") {
        reader.consume(3);
    }
    Ok(())
}

fn walk<R: Read>(
    reader: &mut R,
    limits: &ImportLimits,
    fallback: OffsetDateTime,
) -> Result<ParsedHar, HarError> {
    let mut collector = Collector {
        limits,
        fallback,
        out: ParsedHar::default(),
        failure: None,
        found: false,
    };
    let mut de = serde_json::Deserializer::from_reader(reader);
    let parsed = Root(&mut collector)
        .deserialize(&mut de)
        .and_then(|()| de.end());
    if let Some(failure) = collector.failure.take() {
        return Err(failure);
    }
    if let Err(e) = parsed {
        return Err(if e.is_io() {
            HarError::Read(e.into())
        } else {
            HarError::Json(teapot_core::redact::cut_for_message(&e.to_string(), 200))
        });
    }
    if collector.found {
        Ok(collector.out)
    } else {
        Err(HarError::NotAHar)
    }
}

/// The state of one walk over the document.
struct Collector<'l> {
    limits: &'l ImportLimits,
    fallback: OffsetDateTime,
    out: ParsedHar,
    /// A limit that stopped the walk; reported instead of the parse error it
    /// causes.
    failure: Option<HarError>,
    found: bool,
}

impl Collector<'_> {
    fn entry(&mut self, value: &Value) {
        let index = usize::try_from(self.out.entries).unwrap_or(usize::MAX);
        self.out.entries += 1;
        match convert(value, self.limits, self.fallback) {
            Ok(done) => {
                self.out.dropped_headers += done.dropped_headers;
                self.out.sanitized_headers += done.sanitized_headers;
                self.out.encodings_removed += done.encodings_removed;
                if done
                    .flow
                    .request
                    .body
                    .as_ref()
                    .is_some_and(|b| !b.is_complete())
                    || done
                        .flow
                        .response
                        .as_ref()
                        .and_then(|r| r.body.as_ref())
                        .is_some_and(|b| !b.is_complete())
                {
                    self.out.incomplete += 1;
                }
                self.out.flows.push(done.flow);
            }
            Err(reason) => {
                self.out.skipped_total += 1;
                if self.out.skipped.len() < self.limits.max_skipped_listed {
                    self.out.skipped.push(Skipped { index, reason });
                }
            }
        }
    }
}

struct Root<'a, 'l>(&'a mut Collector<'l>);

impl<'de> DeserializeSeed<'de> for Root<'_, '_> {
    type Value = ();

    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<(), D::Error> {
        d.deserialize_map(self)
    }
}

impl<'de> Visitor<'de> for Root<'_, '_> {
    type Value = ();

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a HAR object")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
        while let Some(key) = map.next_key::<String>()? {
            if key == "log" {
                map.next_value_seed(Log(&mut *self.0))?;
            } else {
                map.next_value::<IgnoredAny>()?;
            }
        }
        Ok(())
    }
}

struct Log<'a, 'l>(&'a mut Collector<'l>);

impl<'de> DeserializeSeed<'de> for Log<'_, '_> {
    type Value = ();

    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<(), D::Error> {
        d.deserialize_map(self)
    }
}

impl<'de> Visitor<'de> for Log<'_, '_> {
    type Value = ();

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a HAR log object")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
        while let Some(key) = map.next_key::<String>()? {
            match key.as_str() {
                "entries" => map.next_value_seed(Entries(&mut *self.0))?,
                "creator" => {
                    let creator = map.next_value::<Value>()?;
                    if let Some(name) = creator.get("name").and_then(Value::as_str) {
                        self.0.out.creator = Some(clean(name, 64));
                    }
                }
                _ => {
                    map.next_value::<IgnoredAny>()?;
                }
            }
        }
        Ok(())
    }
}

struct Entries<'a, 'l>(&'a mut Collector<'l>);

impl<'de> DeserializeSeed<'de> for Entries<'_, '_> {
    type Value = ();

    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<(), D::Error> {
        d.deserialize_seq(self)
    }
}

impl<'de> Visitor<'de> for Entries<'_, '_> {
    type Value = ();

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the HAR entries array")
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<(), A::Error> {
        self.0.found = true;
        while let Some(value) = seq.next_element::<Value>()? {
            if self.0.out.entries >= self.0.limits.max_entries as u64 {
                self.0.failure = Some(HarError::TooManyEntries {
                    limit: self.0.limits.max_entries,
                });
                return Err(serde::de::Error::custom("too many entries"));
            }
            self.0.entry(&value);
        }
        Ok(())
    }
}

// ---- one entry --------------------------------------------------------------

/// One converted entry.
struct Converted {
    flow: Flow,
    dropped_headers: u64,
    sanitized_headers: u64,
    encodings_removed: u64,
}

/// Longest status reason or error text kept, in characters.
const TEXT_MAX: usize = 512;

/// `text` with control characters replaced by a space, cut at `max` characters.
fn clean(text: &str, max: usize) -> String {
    text.chars()
        .take(max)
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect()
}

fn text_of<'v>(parent: &'v Value, key: &str) -> Option<&'v str> {
    parent.get(key).and_then(Value::as_str)
}

/// A non-negative integer field; -1 ("not known") and anything else is `None`.
fn size_of(parent: &Value, key: &str) -> Option<u64> {
    parent.get(key).and_then(Value::as_u64)
}

fn convert(
    entry: &Value,
    limits: &ImportLimits,
    fallback: OffsetDateTime,
) -> Result<Converted, String> {
    let request = entry
        .get("request")
        .filter(|r| r.is_object())
        .ok_or("no request")?;
    let method = method_of(request)?;
    let (destination, target) = location(request, limits)?;
    let mut counts = HeaderCounts::default();
    let req_headers = headers_of(request, limits, &mut counts)?;
    let req_version = version_of(request);
    let started = text_of(entry, "startedDateTime")
        .and_then(|t| OffsetDateTime::parse(t, &Rfc3339).ok())
        .unwrap_or(fallback);
    let phases = Phases::of(entry);
    let req_timing = Timing {
        start: started,
        headers_done: Some(started),
        body_done: Some(advance(started, phases.send)),
    };
    let resp_start = advance(started, phases.send + phases.wait);
    let resp_timing = Timing {
        start: resp_start,
        headers_done: Some(resp_start),
        body_done: Some(advance(resp_start, phases.receive)),
    };
    let req_body = request_body(request, &req_headers, limits);
    let mut flow = Flow {
        http_version: req_version,
        h2_stream: None,
        id: FlowId(0),
        state: FlowState::Complete,
        origin: Origin::Import,
        parent: None,
        provenance: Provenance::Originated,
        destination: Some(destination),
        connection: ConnectionFacts::default(),
        request: Request {
            line: Some(RequestLine {
                method: WireBytes(method.clone().into_bytes()),
                target: WireBytes(target.into_bytes()),
                version: start_line_version(req_version),
            }),
            headers: req_headers,
            body: req_body,
            trailers: None,
            raw_head: WireBytes::default(),
            anomalies: Vec::new(),
            timing: req_timing,
        },
        request_sent: None,
        response: None,
        response_sent: None,
        tunnel: None,
        websocket: None,
        error: None,
        annotations: Annotations::default(),
    };
    match entry.get("response").filter(|r| r.is_object()) {
        Some(response) => {
            flow.response = response_of(
                response,
                &method,
                resp_timing,
                limits,
                &mut counts,
                &mut flow.error,
            )?;
        }
        None => flow.error = Some("the HAR entry has no response".to_owned()),
    }
    if flow.response.is_none() {
        flow.state = FlowState::Error;
        if flow.error.is_none() {
            flow.error = Some("the HAR records no response (status 0)".to_owned());
        }
    }
    let encodings_removed = decode_claims(&mut flow);
    Ok(Converted {
        flow,
        dropped_headers: counts.dropped,
        sanitized_headers: counts.sanitized,
        encodings_removed,
    })
}

/// The tag on a flow whose headers were changed because the HAR carries
/// decoded bodies.
pub const DECODED_TAG: &str = "import-decoded";

/// A HAR's body text is the decoded body, so a message that still says
/// `Content-Encoding` or `Transfer-Encoding` would lie about its bytes. For a
/// message whose body is stored, removes both headers and sets a present
/// `Content-Length` to the stored length. A message with no stored body keeps
/// them. Returns how many messages changed; the flow is tagged
/// [`DECODED_TAG`] when any did.
fn decode_claims(flow: &mut Flow) -> u64 {
    let mut changed = 0;
    let messages = std::iter::once((&mut flow.request.headers, flow.request.body.as_ref())).chain(
        flow.response
            .as_mut()
            .map(|r| (&mut r.headers, r.body.as_ref())),
    );
    for (headers, body) in messages {
        let stored = body.filter(|b| b.is_complete() || b.captured_len > 0);
        let Some(body) = stored else { continue };
        let removed =
            headers.remove_all(b"content-encoding") + headers.remove_all(b"transfer-encoding");
        if removed == 0 {
            continue;
        }
        changed += 1;
        if headers.contains(b"content-length") {
            headers.set(b"content-length", body.captured_len.to_string());
        }
    }
    if changed > 0 {
        flow.annotations.tags.insert(DECODED_TAG.to_owned());
    }
    changed
}

fn method_of(request: &Value) -> Result<String, String> {
    let method = text_of(request, "method").ok_or("no request method")?;
    if method.is_empty() || method.len() > 64 || !method.bytes().all(is_token_byte) {
        return Err("the request method is not an HTTP token".to_owned());
    }
    Ok(method.to_owned())
}

/// A byte allowed in an HTTP token (RFC 9110, 5.6.2).
fn is_token_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b)
}

/// The destination and the request target of the entry's URL.
fn location(request: &Value, limits: &ImportLimits) -> Result<(Destination, String), String> {
    let url = text_of(request, "url").ok_or("no request URL")?;
    if url.len() > limits.max_url_bytes {
        return Err("the URL is too long".to_owned());
    }
    if url.bytes().any(|b| b <= b' ' || b == 0x7f) {
        return Err("the URL has a space or a control character".to_owned());
    }
    let (scheme, rest) = split_scheme(url).ok_or("the URL is not http or https")?;
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let (authority, after) = rest.split_at(authority_end);
    // User information is not part of the request, and is not kept.
    let authority = authority
        .rsplit_once('@')
        .map_or(authority, |(_, host)| host);
    let host = canonicalize_authority(authority.as_bytes())
        .map_err(|e| format!("the URL's host is not usable: {e}"))?;
    let port = port_of(authority)?.unwrap_or(match scheme {
        Scheme::Https => 443,
        _ => 80,
    });
    let host = match host {
        WireHost::Name(name) => name.as_str().to_owned(),
        WireHost::Address(ip) => ip.to_string(),
        _ => return Err("the URL's host is not usable".to_owned()),
    };
    // A fragment is never sent.
    let after = after.split('#').next().unwrap_or("");
    let target = if after.starts_with('/') {
        after.to_owned()
    } else {
        format!("/{after}")
    };
    Ok((Destination { scheme, host, port }, target))
}

fn split_scheme(url: &str) -> Option<(Scheme, &str)> {
    let (scheme, rest) = url.split_once("://")?;
    if scheme.eq_ignore_ascii_case("http") {
        Some((Scheme::Http, rest))
    } else if scheme.eq_ignore_ascii_case("https") {
        Some((Scheme::Https, rest))
    } else {
        None
    }
}

/// The port an authority names, if it names one.
fn port_of(authority: &str) -> Result<Option<u16>, String> {
    let tail = match authority.rfind(':') {
        Some(i) if !authority[i..].contains(']') => &authority[i + 1..],
        _ => return Ok(None),
    };
    if tail.is_empty() {
        return Ok(None);
    }
    tail.parse::<u16>()
        .map(Some)
        .map_err(|_| "the URL's port is not a number from 0 to 65535".to_owned())
}

fn version_of(message: &Value) -> Option<FlowHttpVersion> {
    let version = text_of(message, "httpVersion")?;
    if version.eq_ignore_ascii_case("h2") || version.eq_ignore_ascii_case("HTTP/2.0") {
        return Some(FlowHttpVersion::Http2);
    }
    FlowHttpVersion::ALL
        .iter()
        .copied()
        .find(|known| version.eq_ignore_ascii_case(known.as_str()))
}

fn start_line_version(version: Option<FlowHttpVersion>) -> HttpVersion {
    HttpVersion::from_bytes(
        version
            .unwrap_or(FlowHttpVersion::Http1_1)
            .as_str()
            .as_bytes(),
    )
}

#[derive(Default)]
struct HeaderCounts {
    dropped: u64,
    sanitized: u64,
}

fn headers_of(
    message: &Value,
    limits: &ImportLimits,
    counts: &mut HeaderCounts,
) -> Result<Headers, String> {
    let mut headers = Headers::new();
    let Some(list) = message.get("headers").and_then(Value::as_array) else {
        return Ok(headers);
    };
    if list.len() > limits.max_headers {
        return Err(format!("more than {} headers", limits.max_headers));
    }
    let mut bytes = 0usize;
    for item in list {
        let (Some(name), Some(value)) = (text_of(item, "name"), text_of(item, "value")) else {
            counts.dropped += 1;
            continue;
        };
        if name.is_empty() || name.starts_with(':') || !name.bytes().all(is_token_byte) {
            counts.dropped += 1;
            continue;
        }
        bytes = bytes.saturating_add(name.len()).saturating_add(value.len());
        if bytes > limits.max_head_bytes {
            return Err("the headers are too large".to_owned());
        }
        let value = if value.bytes().any(|b| matches!(b, b'\r' | b'\n' | 0)) {
            counts.sanitized += 1;
            value.replace(['\r', '\n', '\0'], " ")
        } else {
            value.to_owned()
        };
        headers.push(name, value);
    }
    Ok(headers)
}

/// The three phases of an entry, in milliseconds, each from 0 to one day.
struct Phases {
    send: f64,
    wait: f64,
    receive: f64,
}

impl Phases {
    fn of(entry: &Value) -> Self {
        let phase = |key: &str| {
            entry
                .get("timings")
                .and_then(|t| t.get(key))
                .and_then(Value::as_f64)
                .filter(|v| v.is_finite())
                .map_or(0.0, |v| v.clamp(0.0, 86_400_000.0))
        };
        Self {
            send: phase("send"),
            wait: phase("wait"),
            receive: phase("receive"),
        }
    }
}

/// `from` plus `millis` (already finite and bounded), or `from` when the
/// result is out of range.
fn advance(from: OffsetDateTime, millis: f64) -> OffsetDateTime {
    from.checked_add(time::Duration::seconds_f64(millis / 1000.0))
        .unwrap_or(from)
}

// ---- bodies -------------------------------------------------------------------

/// What an entry says about a body besides its bytes.
struct Claim {
    /// The bytes, when the HAR carries a `text` (possibly empty).
    bytes: Option<Vec<u8>>,
    /// Bytes the HAR says the body had, when it says.
    declared: Option<u64>,
    /// What a comment on the body says about it.
    said: Option<Completeness>,
    /// The text was longer than the limit and was cut here.
    cut: bool,
    /// The text could not be decoded.
    undecodable: bool,
}

/// Reads a comment as teapot's HAR export writes it
/// (`crate::export::har`: "the captured body is truncated (N bytes kept)",
/// "the body was not loaded", "body omitted", "the body was cut at the read
/// limit"; of a body still arriving, "the captured body is partial (N bytes
/// kept)", bn-2xer) or a browser might.
fn said_of(comment: Option<&str>) -> Option<Completeness> {
    let comment = comment?.to_ascii_lowercase();
    if comment.contains("interrupted") {
        Some(Completeness::Interrupted)
    } else if comment.contains("partial") {
        Some(Completeness::Partial)
    } else if ["truncated", "not loaded", "omitted", "was cut"]
        .iter()
        .any(|w| comment.contains(w))
    {
        Some(Completeness::Truncated)
    } else {
        None
    }
}

/// Decodes `text` as base64 (padded or not), at most `limit` bytes of it.
fn decode_base64(text: &str, limit: usize) -> Option<(Vec<u8>, bool)> {
    // Four characters make three bytes: read no more than the limit needs.
    let want = limit.div_ceil(3).saturating_mul(4);
    let (head, cut) = if text.len() > want {
        (text.get(..want)?, true)
    } else {
        (text, false)
    };
    let mut bytes = STANDARD
        .decode(head)
        .or_else(|_| STANDARD_NO_PAD.decode(head))
        .ok()?;
    let cut = cut || bytes.len() > limit;
    bytes.truncate(limit);
    Some((bytes, cut))
}

/// The bytes of a `text` field, cut at the limit.
fn text_bytes(text: &str, base64: bool, limit: usize) -> Claim {
    let mut claim = Claim {
        bytes: None,
        declared: None,
        said: None,
        cut: false,
        undecodable: false,
    };
    if base64 {
        match decode_base64(text, limit) {
            Some((bytes, cut)) => {
                claim.bytes = Some(bytes);
                claim.cut = cut;
            }
            None => claim.undecodable = true,
        }
    } else {
        let bytes = text.as_bytes();
        claim.cut = bytes.len() > limit;
        claim.bytes = Some(bytes[..bytes.len().min(limit)].to_vec());
    }
    claim
}

fn limit_of(limits: &ImportLimits) -> usize {
    usize::try_from(limits.max_body_bytes).unwrap_or(usize::MAX)
}

/// The request body of `request`: `postData`, if any.
fn request_body(request: &Value, headers: &Headers, limits: &ImportLimits) -> Option<Body> {
    let declared = size_of(request, "bodySize");
    let post = request.get("postData").filter(|p| p.is_object());
    let Some(post) = post else {
        // No body section, unless the HAR says bytes were sent.
        return declared
            .filter(|&n| n > 0)
            .map(|n| missing(n, Completeness::Truncated));
    };
    let mut claim = text_of(post, "text").map_or_else(
        || Claim {
            bytes: post
                .get("params")
                .and_then(Value::as_array)
                .map(|p| form_body(p)),
            declared: None,
            said: None,
            cut: false,
            undecodable: false,
        },
        |text| {
            text_bytes(
                text,
                text_of(post, "_encoding").is_some_and(|e| e.eq_ignore_ascii_case("base64")),
                limit_of(limits),
            )
        },
    );
    claim.said = said_of(text_of(post, "comment"));
    // A coded request body is carried decoded: its stored length is not a
    // measure of the text.
    claim.declared = if headers.contains(b"content-encoding") {
        None
    } else {
        // th-3spgm5: the most any of them says, so that no 0 hides a body
        // the entry does not carry.
        let lengths = (headers.get_all(b"content-length"))
            .flat_map(|field| field.split(|&b| b == b','))
            .filter_map(|n| std::str::from_utf8(n).ok()?.trim().parse().ok());
        lengths.chain(declared).max()
    };
    finish(claim)
}

/// The form `params` written as `application/x-www-form-urlencoded`.
fn form_body(params: &[Value]) -> Vec<u8> {
    let mut out = Vec::new();
    for param in params {
        let Some(name) = text_of(param, "name") else {
            continue;
        };
        if !out.is_empty() {
            out.push(b'&');
        }
        form_encode(name.as_bytes(), &mut out);
        if let Some(value) = text_of(param, "value") {
            out.push(b'=');
            form_encode(value.as_bytes(), &mut out);
        }
    }
    out
}

fn form_encode(bytes: &[u8], out: &mut Vec<u8>) {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    for &b in bytes {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => out.push(b),
            b' ' => out.push(b'+'),
            _ => {
                out.push(b'%');
                out.push(HEX[usize::from(b >> 4)]);
                out.push(HEX[usize::from(b & 15)]);
            }
        }
    }
}

/// A body the HAR names but does not carry.
fn missing(observed: u64, completeness: Completeness) -> Body {
    Body {
        content: BodyRef::Bytes(WireBytes::default()),
        captured_len: 0,
        observed_len: Some(observed),
        completeness,
        delivery: Delivery::Buffered,
    }
}

/// The body a claim describes. `None`: the message has no body section.
fn finish(claim: Claim) -> Option<Body> {
    let Some(bytes) = claim.bytes else {
        // No text. A body the HAR declares but cannot decode is still a body.
        return match (claim.undecodable, claim.declared) {
            (true, declared) => Some(missing(declared.unwrap_or(0), Completeness::Truncated)),
            (false, Some(n)) if n > 0 => Some(missing(n, Completeness::Truncated)),
            _ => None,
        };
    };
    let captured = bytes.len() as u64;
    let short = claim.declared.filter(|&n| n > captured);
    let completeness = if claim.cut || short.is_some() {
        Completeness::Truncated
    } else {
        // `partial` is a reader's view of a live body and is never stored:
        // a file that claims it gets the stored form, interrupted.
        match claim.said.unwrap_or(Completeness::Complete) {
            Completeness::Partial => Completeness::Interrupted,
            said => said,
        }
    };
    let observed_len = match completeness {
        Completeness::Complete | Completeness::Interrupted | Completeness::Partial => {
            Some(captured)
        }
        Completeness::Truncated => short,
    };
    let mut body = Body::complete_bytes(bytes);
    body.completeness = completeness;
    body.observed_len = observed_len;
    Some(body)
}

/// Whether a response to `method` with `status` has no body section.
const fn has_no_body(method: &str, status: u16) -> bool {
    method.eq_ignore_ascii_case("HEAD") || matches!(status, 100..=199 | 204 | 304)
}

fn response_of(
    response: &Value,
    method: &str,
    timing: Timing,
    limits: &ImportLimits,
    counts: &mut HeaderCounts,
    error: &mut Option<String>,
) -> Result<Option<Response>, String> {
    let status = response
        .get("status")
        .and_then(Value::as_u64)
        .ok_or("the response has no status")?;
    if status == 0 {
        // A request that got no response, as a browser writes it.
        let why = text_of(response, "_error")
            .or_else(|| text_of(response, "statusText"))
            .filter(|t| !t.is_empty())
            .map(|t| clean(t, TEXT_MAX));
        *error = why.map(|w| format!("the HAR records no response: {w}"));
        return Ok(None);
    }
    let status = u16::try_from(status)
        .ok()
        .filter(|s| (100..=999).contains(s))
        .ok_or("the response status is not three digits")?;
    let headers = headers_of(response, limits, counts)?;
    let body = if has_no_body(method, status) {
        None
    } else {
        response_body(response, limits).or_else(|| {
            // A chunked answer the file gives the size 0 ended empty.
            let size = response.get("content").and_then(|c| size_of(c, "size"));
            (size == Some(0) && headers.announce_body() && !headers.announce_length())
                .then(|| Body::complete_bytes(Vec::new()))
        })
    };
    Ok(Some(Response {
        line: Some(StatusLine {
            version: start_line_version(version_of(response)),
            status,
            reason: WireBytes(
                clean(text_of(response, "statusText").unwrap_or(""), 256).into_bytes(),
            ),
        }),
        headers,
        body,
        trailers: None,
        raw_head: WireBytes::default(),
        anomalies: Vec::new(),
        timing,
    }))
}

/// The response body: `content`, if it says anything.
fn response_body(response: &Value, limits: &ImportLimits) -> Option<Body> {
    let Some(content) = response.get("content").filter(|c| c.is_object()) else {
        return size_of(response, "bodySize")
            .filter(|&n| n > 0)
            .map(|n| missing(n, Completeness::Truncated));
    };
    let mut claim = text_of(content, "text").map_or(
        Claim {
            bytes: None,
            declared: None,
            said: None,
            cut: false,
            undecodable: false,
        },
        |text| {
            text_bytes(
                text,
                text_of(content, "encoding").is_some_and(|e| e.eq_ignore_ascii_case("base64")),
                limit_of(limits),
            )
        },
    );
    claim.said = said_of(text_of(content, "comment"));
    // `content.size` is the decoded length, which is what `text` holds.
    claim.declared = size_of(content, "size");
    finish(claim)
}
