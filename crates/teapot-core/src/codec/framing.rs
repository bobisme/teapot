//! The one place that decides framing.
//!
//! `Empty`, `FixedLength(n)`, `Chunked`, `UntilClose`, `Tunnel` or
//! `Ambiguous(reason)`, from headers, request method and status.
//!
//! # Why this exists (plan 6.2)
//!
//! Capture is tolerant; forwarding is not. A message is forwarded only when
//! it has exactly one framing that teapot and the next hop cannot read
//! differently. Where a message ends decides which flow, pass decision and
//! user the next byte belongs to, so every doubt is a refusal here:
//! [`Framing::Ambiguous`] carries the reason as an [`Anomaly`], the flow is
//! still captured (as malformed), and the connection is closed.
//!
//! # The rules (RFC 9112 section 6.3, in this order)
//!
//! Requests ([`decide_request`]):
//!
//! 1. Any head anomaly for which [`AnomalyKind::breaks_request_framing`] is
//!    true refuses: an unreadable start line, whitespace before a colon, a
//!    line with no colon, obsolete folding, a bare LF, an empty or invalid
//!    header name. So does a lone CR or a NUL in a header value, and SP,
//!    HTAB or a control byte in the target.
//! 2. `Transfer-Encoding` refuses in HTTP/1.0, refuses with
//!    `Content-Length`, and otherwise must be exactly the one coding
//!    `chunked` (empty list elements ignored, case-insensitive): any other
//!    coding is one teapot does not implement, and `chunked` twice or not
//!    last is refused. Then [`Framing::Chunked`].
//! 3. `Content-Length`: every value (comma lists included) must be
//!    `1*DIGIT` and fit a `u64`; values that differ refuse; identical
//!    repeats are accepted and recorded (`repeated_content_length`). Then
//!    [`Framing::FixedLength`].
//! 4. Otherwise [`Framing::Empty`]. A request never reads until close.
//! 5. A `CONNECT` request that declares content (chunked, or a non-zero
//!    length) refuses (`connect_with_content`).
//!
//! Responses ([`decide_response`], which needs the request method):
//!
//! 1. Anomalies for which [`AnomalyKind::breaks_framing`] is true refuse.
//!    Header-line oddities are tolerated (the scanner already trimmed the
//!    name before a colon, and folds are read as spaces here), except that
//!    an odd header whose name contains `content-length` or
//!    `transfer-encoding` refuses: it may be a disguised framing header. A
//!    status outside 100 to 599 refuses.
//! 2. `101`, and any `2xx` to `CONNECT`: [`Framing::Tunnel`], whatever the
//!    headers say.
//! 3. Responses to `HEAD`, other `1xx`, `204` and `304`: [`Framing::Empty`]
//!    whatever the headers say (their framing anomalies are still recorded).
//!
//! Anomalies the decision adds carry the byte offset of their header line
//! in the head, like the head parser's own.
//! 4. `Transfer-Encoding` and `Content-Length` as for requests.
//! 5. Otherwise [`Framing::UntilClose`]: the body ends when the server
//!    closes, and the connection is not reused.
//!
//! Owner: bn-3gj.

use super::head::{Head, StartLine};
use crate::flow::{Anomaly, AnomalyKind, HttpVersion};

/// How a message's body is delimited, or why it cannot be forwarded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Framing {
    /// No body section at all (the flow's body is null).
    Empty,
    /// `Content-Length: n`. `FixedLength(0)` is a body of zero bytes, not a
    /// missing one.
    FixedLength(u64),
    /// `Transfer-Encoding: chunked`, possibly with trailers.
    Chunked,
    /// A response with no length: the body ends when the server closes.
    UntilClose,
    /// The connection stops being HTTP right after this head: a `2xx` to
    /// `CONNECT` or a `101`. The bytes after the head belong to the tunnel
    /// (or the switched protocol); whether to relay them is the engine's
    /// decision.
    Tunnel,
    /// No single framing: must not be forwarded. The anomaly says why; the
    /// flow is captured as malformed and the connection closed.
    Ambiguous(Anomaly),
}

impl Framing {
    /// True unless the framing is ambiguous.
    #[must_use]
    pub const fn is_forwardable(&self) -> bool {
        !matches!(self, Self::Ambiguous(_))
    }

    /// The reason, when the framing is ambiguous.
    #[must_use]
    pub const fn ambiguity(&self) -> Option<&Anomaly> {
        match self {
            Self::Ambiguous(anomaly) => Some(anomaly),
            _ => None,
        }
    }

    /// True when another HTTP message can follow on the same connection:
    /// false for until-close, tunnel and ambiguous framing.
    #[must_use]
    pub const fn allows_next_message(&self) -> bool {
        matches!(self, Self::Empty | Self::FixedLength(_) | Self::Chunked)
    }
}

/// The framing of one message and the anomalies the decision found.
#[derive(Debug, Clone, PartialEq, Eq)]
#[must_use]
pub struct Decision {
    /// The framing.
    pub framing: Framing,
    /// Anomalies the head's own list does not have yet: the framing-header
    /// findings (`repeated_content_length`, and the refusal's anomaly when
    /// the head did not already carry it). Each names its header by index;
    /// none has a byte offset. Append them to the message's anomalies.
    pub anomalies: Vec<Anomaly>,
}

impl Decision {
    const fn framed(framing: Framing, anomalies: Vec<Anomaly>) -> Self {
        Self { framing, anomalies }
    }

    /// Refused for an anomaly the head already carries.
    const fn refused_known(anomaly: Anomaly, anomalies: Vec<Anomaly>) -> Self {
        Self {
            framing: Framing::Ambiguous(anomaly),
            anomalies,
        }
    }

    /// Refused for a new anomaly, which is also recorded.
    fn refused_new(anomaly: Anomaly, mut anomalies: Vec<Anomaly>) -> Self {
        anomalies.push(anomaly.clone());
        Self {
            framing: Framing::Ambiguous(anomaly),
            anomalies,
        }
    }
}

/// Decides a request's framing (module docs, "Requests").
pub fn decide_request(head: &Head) -> Decision {
    locate(head, request(head))
}

/// Decides a response's framing (module docs, "Responses"). `request_method`
/// is the method of the request it answers, exact case.
pub fn decide_response(head: &Head, request_method: &[u8]) -> Decision {
    locate(head, response(head, request_method))
}

/// Gives the decision's new anomalies the byte offset of their header line
/// (or of the start line), as the head's own anomalies have.
fn locate(head: &Head, mut decision: Decision) -> Decision {
    let place = |anomaly: &mut Anomaly| {
        if anomaly.offset.is_none() {
            let header = anomaly.header.and_then(|i| usize::try_from(i).ok());
            anomaly.offset = line_offset(&head.raw, header);
        }
    };
    decision.anomalies.iter_mut().for_each(place);
    if let Framing::Ambiguous(anomaly) = &mut decision.framing {
        place(anomaly);
    }
    decision
}

/// Offset in a head of its start line (`header` `None`) or of the line
/// that starts header `index`, read as the scanner reads lines: empty lines
/// before the start line skipped, a line starting with SP or HTAB after a
/// header continuing it.
fn line_offset(raw: &[u8], header: Option<usize>) -> Option<u64> {
    let mut pos = 0;
    let mut seen_start = false;
    let mut fields = 0usize;
    while pos < raw.len() {
        let end = memchr::memchr(b'\n', &raw[pos..]).map_or(raw.len(), |i| pos + i + 1);
        let line = &raw[pos..end];
        let blank = line == b"\n" || line == b"\r\n";
        if !seen_start {
            if !blank {
                if header.is_none() {
                    return u64::try_from(pos).ok();
                }
                seen_start = true;
            }
        } else if blank {
            return None;
        } else if !(fields > 0 && matches!(line.first(), Some(b' ' | b'\t'))) {
            if header == Some(fields) {
                return u64::try_from(pos).ok();
            }
            fields += 1;
        }
        pos = end;
    }
    None
}

fn request(head: &Head) -> Decision {
    let mut found = Vec::new();
    if let Some(anomaly) = head
        .anomalies
        .iter()
        .find(|a| a.kind.breaks_request_framing())
    {
        return Decision::refused_known(anomaly.clone(), found);
    }
    let StartLine::Request { line, .. } = &head.start else {
        return Decision::refused_new(Anomaly::new(AnomalyKind::InvalidStartLine), found);
    };
    if let Some(index) = head
        .headers
        .iter()
        .position(|h| h.value().iter().any(|&b| b == b'\r' || b == 0))
    {
        let known = head.anomalies.iter().find(|a| {
            a.kind == AnomalyKind::InvalidHeaderValueByte && a.header == u32::try_from(index).ok()
        });
        return match known {
            Some(anomaly) => Decision::refused_known(anomaly.clone(), found),
            None => Decision::refused_new(
                header_anomaly(AnomalyKind::InvalidHeaderValueByte, index),
                found,
            ),
        };
    }
    if line
        .target
        .as_bytes()
        .iter()
        .any(|&b| b <= 0x20 || b == 0x7f)
    {
        let known = head
            .anomalies
            .iter()
            .find(|a| a.kind == AnomalyKind::InvalidTargetByte);
        return match known {
            Some(anomaly) => Decision::refused_known(anomaly.clone(), found),
            None => Decision::refused_new(Anomaly::new(AnomalyKind::InvalidTargetByte), found),
        };
    }
    let framing = match header_framing(head, &line.version, false, &mut found) {
        Ok(Some(framing)) => framing,
        Ok(None) => Framing::Empty,
        Err(anomaly) => return Decision::refused_new(anomaly, found),
    };
    let declares_content =
        matches!(framing, Framing::Chunked) || matches!(framing, Framing::FixedLength(n) if n > 0);
    if line.method.as_bytes() == b"CONNECT" && declares_content {
        let index = head
            .headers
            .iter()
            .position(|h| h.is(b"transfer-encoding") || h.is(b"content-length"))
            .unwrap_or(0);
        return Decision::refused_new(
            header_anomaly(AnomalyKind::ConnectWithContent, index),
            found,
        );
    }
    Decision::framed(framing, found)
}

fn response(head: &Head, request_method: &[u8]) -> Decision {
    let mut found = Vec::new();
    if let Some(anomaly) = head.anomalies.iter().find(|a| a.kind.breaks_framing()) {
        return Decision::refused_known(anomaly.clone(), found);
    }
    if let Some(anomaly) = disguised_framing_header(head) {
        return Decision::refused_known(anomaly, found);
    }
    let StartLine::Response { line } = &head.start else {
        return Decision::refused_new(Anomaly::new(AnomalyKind::InvalidStartLine), found);
    };
    let status = line.status;
    if !(100..=599).contains(&status) {
        return Decision::refused_new(Anomaly::new(AnomalyKind::InvalidStartLine), found);
    }
    if status == 101 || (request_method == b"CONNECT" && (200..300).contains(&status)) {
        return Decision::framed(Framing::Tunnel, found);
    }
    let no_body =
        request_method == b"HEAD" || (100..200).contains(&status) || status == 204 || status == 304;
    let framing = header_framing(head, &line.version, true, &mut found);
    if no_body {
        // Recorded, not acted on: these responses have no body.
        if let Err(anomaly) = framing {
            found.push(anomaly);
        }
        return Decision::framed(Framing::Empty, found);
    }
    match framing {
        Ok(Some(framing)) => Decision::framed(framing, found),
        Ok(None) => Decision::framed(Framing::UntilClose, found),
        Err(anomaly) => Decision::refused_new(anomaly, found),
    }
}

/// An odd header (no colon, or a bad name byte) whose name mentions a
/// framing header: refused, because a next hop might read it as one.
fn disguised_framing_header(head: &Head) -> Option<Anomaly> {
    head.anomalies
        .iter()
        .filter(|a| {
            matches!(
                a.kind,
                AnomalyKind::MissingColon
                    | AnomalyKind::InvalidHeaderNameByte
                    | AnomalyKind::EmptyHeaderName
            )
        })
        .find(|a| {
            a.header
                .and_then(|i| head.headers.as_slice().get(usize::try_from(i).ok()?))
                .is_some_and(|h| {
                    let name = h.name().to_ascii_lowercase();
                    contains(&name, b"content-length") || contains(&name, b"transfer-encoding")
                })
        })
        .cloned()
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

fn header_anomaly(kind: AnomalyKind, index: usize) -> Anomaly {
    Anomaly::new(kind).on_header(u32::try_from(index).unwrap_or(u32::MAX))
}

/// The framing the `Transfer-Encoding` and `Content-Length` headers give,
/// `None` when there are neither. `lenient` (responses) reads CR and LF in a
/// value as spaces (RFC 9112 2.2 and 5.2's tolerant options); a request with
/// either never gets here.
fn header_framing(
    head: &Head,
    version: &HttpVersion,
    lenient: bool,
    found: &mut Vec<Anomaly>,
) -> Result<Option<Framing>, Anomaly> {
    let first_te = head.headers.position(b"transfer-encoding");
    let first_cl = head.headers.position(b"content-length");
    if let Some(te) = first_te {
        if *version == HttpVersion::Http10 {
            return Err(header_anomaly(AnomalyKind::TransferEncodingInHttp10, te));
        }
        if let Some(cl) = first_cl {
            return Err(header_anomaly(
                AnomalyKind::ContentLengthWithTransferEncoding,
                cl.max(te),
            ));
        }
        return transfer_coding(head, lenient).map(Some);
    }
    if first_cl.is_some() {
        return content_length(head, lenient, found).map(|n| Some(Framing::FixedLength(n)));
    }
    Ok(None)
}

/// OWS for list parsing; with `lenient`, CR and LF (from a fold or a lone
/// CR) count as spaces too.
const fn is_ows(b: u8, lenient: bool) -> bool {
    matches!(b, b' ' | b'\t') || (lenient && matches!(b, b'\r' | b'\n'))
}

const fn trim(mut value: &[u8], lenient: bool) -> &[u8] {
    while let [first, rest @ ..] = value
        && is_ows(*first, lenient)
    {
        value = rest;
    }
    while let [rest @ .., last] = value
        && is_ows(*last, lenient)
    {
        value = rest;
    }
    value
}

/// `Transfer-Encoding` across every header line: exactly one coding, and
/// it is `chunked`.
fn transfer_coding(head: &Head, lenient: bool) -> Result<Framing, Anomaly> {
    let mut chunked = 0usize;
    let mut first_index = None;
    for (index, header) in head.headers.iter().enumerate() {
        if !header.is(b"transfer-encoding") {
            continue;
        }
        first_index.get_or_insert(index);
        for element in header.value().split(|&b| b == b',') {
            let coding = trim(element, lenient);
            if coding.is_empty() {
                continue;
            }
            if !coding.eq_ignore_ascii_case(b"chunked") {
                return Err(header_anomaly(
                    AnomalyKind::UnsupportedTransferEncoding,
                    index,
                ));
            }
            chunked += 1;
            if chunked > 1 {
                return Err(header_anomaly(
                    AnomalyKind::UnsupportedTransferEncoding,
                    index,
                ));
            }
        }
    }
    if chunked == 1 {
        Ok(Framing::Chunked)
    } else {
        Err(header_anomaly(
            AnomalyKind::UnsupportedTransferEncoding,
            first_index.unwrap_or(0),
        ))
    }
}

/// `Content-Length` across every header line and list element.
fn content_length(head: &Head, lenient: bool, found: &mut Vec<Anomaly>) -> Result<u64, Anomaly> {
    let mut value: Option<(u64, usize)> = None;
    let mut count = 0usize;
    for (index, header) in head.headers.iter().enumerate() {
        if !header.is(b"content-length") {
            continue;
        }
        for element in header.value().split(|&b| b == b',') {
            let n = parse_decimal(trim(element, lenient))
                .ok_or_else(|| header_anomaly(AnomalyKind::InvalidContentLength, index))?;
            count += 1;
            match value {
                None => value = Some((n, index)),
                Some((first, _)) if first != n => {
                    return Err(header_anomaly(AnomalyKind::ConflictingContentLength, index));
                }
                Some(_) => {}
            }
        }
    }
    let (n, first_index) =
        value.ok_or_else(|| header_anomaly(AnomalyKind::InvalidContentLength, 0))?;
    if count > 1 {
        found.push(header_anomaly(
            AnomalyKind::RepeatedContentLength,
            first_index,
        ));
    }
    Ok(n)
}

/// `1*DIGIT` that fits a `u64`: no sign, no spaces, no other bytes.
fn parse_decimal(text: &[u8]) -> Option<u64> {
    if text.is_empty() {
        return None;
    }
    text.iter().try_fold(0u64, |acc, &b| {
        if b.is_ascii_digit() {
            acc.checked_mul(10)?.checked_add(u64::from(b - b'0'))
        } else {
            None
        }
    })
}

#[cfg(test)]
mod tests;
