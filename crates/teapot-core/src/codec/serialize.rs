//! Next-hop serializer: writes a message teapot forwards so that the next hop
//! can read it only one way (plan 6.2).
//!
//! This is not the raw writer (`raw.rs`). Raw send writes the bytes it is
//! given and never fixes them; this path never writes anything ambiguous, and
//! refuses (typed, [`ForwardError`]) what it cannot write safely.
//!
//! # What is written
//!
//! - **Start line.** `method SP target SP version` or `version SP status SP
//!   reason`, one SP each, CRLF. The method must be a token; the target and
//!   version must be non-empty with no control byte or space; the status must
//!   have three digits; the reason may hold no control byte other than HTAB.
//! - **Request target** ([`NextHop`]). An absolute-form (proxy-form) target is
//!   rewritten to origin-form for a direct origin connection (an empty path
//!   becomes `/`, or `*` for `OPTIONS`, RFC 9112 3.2.4) and kept absolute for
//!   an upstream proxy. Either way `Host` is replaced by the target's
//!   authority (userinfo removed), in the position and casing of the first
//!   `Host`, later ones removed (RFC 9112 3.2.2): the host teapot checked is
//!   the host the next hop routes by. `CONNECT` targets and `*` are kept.
//! - **Headers** kept for the next hop retain order, casing and duplicates.
//!   A response value's obsolete folds (`OWS CRLF RWS`) become one SP
//!   (RFC 9112 5.2). The writer removes leading and trailing SP/HTAB from
//!   values, including edits, and writes `name: value` CRLF with one space
//!   after the colon even when the value is empty.
//! - **Hop-by-hop headers** (RFC 9110 7.6.1) are removed: `Connection`,
//!   `Proxy-Connection`, `Keep-Alive`, `TE`, `Upgrade` (kept when an upgrade
//!   is relayed), `Proxy-Authorization`, `Proxy-Authenticate`,
//!   `Proxy-Authentication-Info`, and every header named in `Connection`
//!   except `Host`. teapot's own [`Persistence`] is written back as one
//!   `Connection` header where the client's first one was (else at the end).
//! - **Framing** from the decided [`OutFraming`] only: exactly one of
//!   `Content-Length` or `Transfer-Encoding: chunked`, never both, where the
//!   first framing header was (else at the end). A buffered body gets its
//!   `Content-Length` from its actual length ([`write_buffered`]): an edited
//!   body is corrected in place. Keeping a wrong length is raw send's job.
//!
//! # What is refused
//!
//! A tolerant capture can hold a value with CR LF (folding), a lone CR, a
//! NUL, a name with invalid bytes, an empty name, or a line with no colon.
//! None of that is ever written raw. Any CR, LF or NUL in a name or value
//! other than a response fold, an empty or non-token name, a header the
//! capture flagged `missing_colon`, and control bytes or spaces in the start
//! line are a [`ForwardError`] naming the header index. Nothing is dropped
//! or rewritten to get past a refusal. The framing decision (bn-3gj) refuses
//! such requests before this point; the serializer holds on its own anyway.
//! Every header is checked, including those it would drop.
//!
//! # Sans-io
//!
//! Everything is appended to a caller's `Vec<u8>`: the head in one piece
//! ([`write_head`]), then the body piece by piece ([`BodyWriter`]). Each call
//! reports the bytes it wrote; on an error it writes nothing. The bytes
//! appended are the record of what was sent (plan 6.1: "the bytes as sent").
//!
//! Owner: bn-2u3.

use std::borrow::Cow;
use std::fmt;

use super::head::{Head, MessageKind, StartLine, TargetForm};
use super::scan::is_tchar;
use crate::flow::{
    Anomaly, AnomalyKind, Headers, HttpVersion, Request, RequestLine, Response, StatusLine,
};

/// Where a forwarded request goes next. Ignored for responses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NextHop {
    /// A direct connection to the origin (also the inside of a tunnel teapot
    /// opened through an upstream proxy): origin-form targets.
    Origin,
    /// An upstream HTTP proxy, not tunnelled: absolute-form targets.
    Proxy,
}

/// teapot's own connection management for the hop it writes to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Persistence {
    /// Keep the connection open. Writes `Connection: keep-alive` when the
    /// message had a `Connection` header or is HTTP/1.0, nothing otherwise.
    KeepAlive,
    /// Keep the connection open and always say so with `Connection:
    /// keep-alive`: for a message to an HTTP/1.0 peer, which takes a
    /// connection as closing unless the message says otherwise (RFC 9112
    /// 9.3, 9.3.1), whatever the version of the message itself.
    AnnouncedKeepAlive,
    /// Close after this message: `Connection: close`.
    Close,
    /// Relay a protocol switch: `Connection: Upgrade`, and the `Upgrade`
    /// headers are kept. The message must have one.
    Upgrade,
}

/// The framing to write. bn-3gj: this is the shape of the framing teapot
/// decided (`codec/framing.rs`); map its decision onto this, or replace this
/// type with it once it lands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum OutFraming {
    /// The message has no body section. For a request, no framing header is
    /// written. For a response whose status or request method rules out a
    /// body (`HEAD`, `1xx`, `204`, `304`), `advertised_length` is the
    /// `Content-Length` to keep (the length a `GET` would have had), or
    /// `None` for none; it is refused on a request.
    NoBody {
        /// `Content-Length` to write on a bodiless response.
        advertised_length: Option<u64>,
    },
    /// `Content-Length: n` and exactly `n` body bytes.
    Length(u64),
    /// `Transfer-Encoding: chunked`; the body is re-encoded in chunks.
    Chunked,
    /// A response that ends when the connection closes: no framing header,
    /// and [`Persistence::Close`] is required. Refused on a request.
    UntilClose,
}

/// What to write for the next hop.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Forwarding {
    /// Where a request goes next.
    pub next_hop: NextHop,
    /// teapot's connection management.
    pub persistence: Persistence,
    /// The framing decided for this message.
    pub framing: OutFraming,
}

/// The start line of a message to forward.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Start<'a> {
    /// A request line.
    Request(&'a RequestLine),
    /// A status line.
    Response(&'a StatusLine),
}

/// A message head to forward: borrowed from a [`Request`], a [`Response`] or
/// a codec [`Head`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Message<'a> {
    /// The start line.
    pub start: Start<'a>,
    /// The headers, in order.
    pub headers: &'a Headers,
    /// The capture's anomalies for these headers. A header index flagged
    /// `missing_colon` is refused (the header list alone cannot show it: a
    /// line with no colon is kept as a name with an empty value). If the
    /// headers were edited, pass the anomalies that still apply; a stale
    /// index can only cause a refusal, never an unsafe write.
    pub anomalies: &'a [Anomaly],
}

impl<'a> Message<'a> {
    /// A request.
    ///
    /// # Errors
    ///
    /// [`ForwardError::NoStartLine`] when the request line did not parse.
    pub fn of_request(request: &'a Request) -> Result<Self, ForwardError> {
        let line = request.line.as_ref().ok_or(ForwardError::NoStartLine)?;
        Ok(Self {
            start: Start::Request(line),
            headers: &request.headers,
            anomalies: &request.anomalies,
        })
    }

    /// A response.
    ///
    /// # Errors
    ///
    /// [`ForwardError::NoStartLine`] when the status line did not parse.
    pub fn of_response(response: &'a Response) -> Result<Self, ForwardError> {
        let line = response.line.as_ref().ok_or(ForwardError::NoStartLine)?;
        Ok(Self {
            start: Start::Response(line),
            headers: &response.headers,
            anomalies: &response.anomalies,
        })
    }

    /// A head straight from the codec.
    ///
    /// # Errors
    ///
    /// [`ForwardError::NoStartLine`] when the start line did not parse.
    pub fn of_head(head: &'a Head) -> Result<Self, ForwardError> {
        let start = match &head.start {
            StartLine::Request { line, .. } => Start::Request(line),
            StartLine::Response { line } => Start::Response(line),
            StartLine::Unparsed => return Err(ForwardError::NoStartLine),
        };
        Ok(Self {
            start,
            headers: &head.headers,
            anomalies: &head.anomalies,
        })
    }

    const fn kind(&self) -> MessageKind {
        match self.start {
            Start::Request(_) => MessageKind::Request,
            Start::Response(_) => MessageKind::Response,
        }
    }

    const fn version(&self) -> &HttpVersion {
        match self.start {
            Start::Request(line) => &line.version,
            Start::Response(line) => &line.version,
        }
    }
}

/// Which list a refused field is in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Section {
    /// The header list.
    Header,
    /// The trailer list of a chunked body.
    Trailer,
}

/// A field by its list and index.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FieldAt {
    /// Headers or trailers.
    pub section: Section,
    /// Index into that list.
    pub index: usize,
}

impl fmt::Display for FieldAt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let section = match self.section {
            Section::Header => "header",
            Section::Trailer => "trailer",
        };
        write!(f, "{section} {}", self.index)
    }
}

/// Which part of the start line was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum StartPart {
    /// The request method.
    Method,
    /// The request target, as it would be written.
    Target,
    /// The version.
    Version,
    /// The reason phrase.
    Reason,
}

impl fmt::Display for StartPart {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Method => "method",
            Self::Target => "target",
            Self::Version => "version",
            Self::Reason => "reason phrase",
        })
    }
}

/// Why a message cannot be forwarded. Nothing was written.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum ForwardError {
    /// The start line did not parse.
    #[error("cannot forward: the start line did not parse")]
    NoStartLine,
    /// A part of the start line is empty.
    #[error("cannot forward: the {part} is empty")]
    EmptyStartPart {
        /// Which part.
        part: StartPart,
    },
    /// A byte not allowed in that part of the start line.
    #[error("cannot forward: the {part} has byte 0x{byte:02x} at offset {offset}")]
    StartLineByte {
        /// Which part.
        part: StartPart,
        /// The byte.
        byte: u8,
        /// Its offset in the part.
        offset: usize,
    },
    /// A status code that is not three digits.
    #[error("cannot forward: status {0} is not three digits")]
    Status(u16),
    /// A header or trailer with an empty name.
    #[error("cannot forward: {0} has an empty name")]
    EmptyName(FieldAt),
    /// A name byte that is not a token character.
    #[error("cannot forward: {field} name has byte 0x{byte:02x} at offset {offset}")]
    NameByte {
        /// The field.
        field: FieldAt,
        /// The byte.
        byte: u8,
        /// Its offset in the name.
        offset: usize,
    },
    /// The capture read this header from a line with no colon.
    #[error("cannot forward: {0} came from a line with no colon")]
    MissingColon(FieldAt),
    /// A CR, LF or NUL in a value that is not a response's obsolete fold.
    #[error("cannot forward: {field} value has byte 0x{byte:02x} at offset {offset}")]
    ValueByte {
        /// The field.
        field: FieldAt,
        /// The byte.
        byte: u8,
        /// Its offset in the value.
        offset: usize,
    },
    /// An obsolete fold in a request header or a trailer. Only a response
    /// header's fold is replaced (RFC 9112 5.2).
    #[error("cannot forward: {0} value is folded across lines")]
    Folded(FieldAt),
    /// An absolute-form target with no host.
    #[error("cannot forward: the absolute-form target has no host")]
    TargetWithoutHost,
    /// An absolute-form target without `//authority` (`urn:x`) cannot be
    /// rewritten to origin-form.
    #[error("cannot forward: the target cannot be rewritten to origin-form")]
    TargetNotRewritable,
    /// An origin-form request cannot go to an upstream proxy, which needs an
    /// absolute-form target. bn-2g9: build the absolute target first.
    #[error("cannot forward: an origin-form target cannot go to an upstream proxy")]
    OriginFormToProxy,
    /// `UntilClose` framing, or a bodiless length, on a request.
    #[error("cannot forward: this framing is not valid for a request")]
    FramingNotForRequests,
    /// `UntilClose` framing needs `Persistence::Close`.
    #[error("cannot forward: a body that ends at close needs the connection closed")]
    UntilCloseNeedsClose,
    /// Chunked framing on an HTTP/1.0 message.
    #[error("cannot forward: chunked framing on an HTTP/1.0 message")]
    ChunkedOnHttp10,
    /// `Persistence::Upgrade` on a message with no `Upgrade` header.
    #[error("cannot forward: an upgrade with no Upgrade header")]
    UpgradeWithoutHeader,
}

/// Why body bytes cannot be written. Nothing was written.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum BodyError {
    /// More bytes than the declared `Content-Length`.
    #[error("body longer than its Content-Length {declared}: {attempted} bytes")]
    TooLong {
        /// The declared length.
        declared: u64,
        /// Bytes written plus the bytes offered.
        attempted: u64,
    },
    /// Fewer bytes than the declared `Content-Length` at the end.
    #[error("body shorter than its Content-Length {declared}: {written} bytes")]
    TooShort {
        /// The declared length.
        declared: u64,
        /// Bytes written.
        written: u64,
    },
    /// Body bytes for a message with no body section.
    #[error("body bytes for a message with no body")]
    NoBodyAllowed,
    /// Trailers for a body that is not chunked (only chunked framing has a
    /// trailer section).
    #[error("trailers for a body that is not chunked")]
    TrailersNeedChunked,
    /// A trailer that cannot be written.
    #[error(transparent)]
    Trailer(ForwardError),
    /// Written after `finish`.
    #[error("body already finished")]
    Finished,
}

/// What [`write_head`] wrote.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WrittenHead {
    /// Bytes appended.
    pub bytes: usize,
    /// The request target as written (`None` for a response).
    pub target: Option<Vec<u8>>,
    /// The headers as written, in order: what the flow records as sent.
    pub headers: Headers,
}

const CONTENT_LENGTH: &[u8] = b"Content-Length";
const TRANSFER_ENCODING: &[u8] = b"Transfer-Encoding";

/// Request headers that say where a request goes or how it is read.
///
/// Lower case: the target (`host`), the framing of the body and what may
/// follow it (`content-length`, `transfer-encoding`, `trailer`, `expect`,
/// `upgrade`, `http2-settings`), how the body is decoded (`content-type`,
/// `content-encoding`) and the cookie header, which has its own edit. A
/// caller that adds headers of its own (bn-2bvs, `params discover`) never
/// adds one of these; with [`HOP_BY_HOP`] they are every name it refuses.
pub const FRAMING_HEADERS: &[&[u8]] = &[
    b"host",
    b"content-length",
    b"transfer-encoding",
    b"trailer",
    b"upgrade",
    b"expect",
    b"content-type",
    b"content-encoding",
    b"cookie",
    b"http2-settings",
];

/// Hop-by-hop headers always removed, whatever `Connection` says. Public
/// for bn-2bvs: `params discover` never adds one of these as a candidate
/// header (with [`FRAMING_HEADERS`]).
pub const HOP_BY_HOP: &[&[u8]] = &[
    b"connection",
    b"proxy-connection",
    b"keep-alive",
    b"te",
    b"proxy-authorization",
    b"proxy-authenticate",
    b"proxy-authentication-info",
];

/// Writes a message head for the next hop, appending it to `out`.
///
/// # Errors
///
/// [`ForwardError`] when the message cannot be written safely; `out` is
/// unchanged.
pub fn write_head(
    message: &Message<'_>,
    forwarding: &Forwarding,
    out: &mut Vec<u8>,
) -> Result<WrittenHead, ForwardError> {
    let kind = message.kind();
    check_framing(message, forwarding)?;
    check_fields(message.headers, message.anomalies, kind, Section::Header)?;

    let mut host_override = None;
    let target = match message.start {
        Start::Request(line) => {
            let (target, host) = next_hop_target(line, forwarding.next_hop)?;
            host_override = host;
            Some(target)
        }
        Start::Response(_) => None,
    };
    let lines = next_hop_headers(message, forwarding, host_override)?;

    let mark = out.len();
    match message.start {
        Start::Request(line) => {
            let target = target.as_deref().unwrap_or_default();
            write_request_line(line, target, out).inspect_err(|_| out.truncate(mark))?;
        }
        Start::Response(line) => {
            write_status_line(line, out).inspect_err(|_| out.truncate(mark))?;
        }
    }
    let mut headers = Headers::with_capacity(lines.len());
    for (name, value) in lines {
        let trimmed = trim_ows(&value);
        out.extend_from_slice(name);
        out.extend_from_slice(b": ");
        out.extend_from_slice(trimmed);
        out.extend_from_slice(b"\r\n");
        let stored = if trimmed.len() == value.len() {
            value.into_owned()
        } else {
            trimmed.to_vec()
        };
        headers.push(name, stored);
    }
    out.extend_from_slice(b"\r\n");
    Ok(WrittenHead {
        bytes: out.len() - mark,
        target: target.map(Cow::into_owned),
        headers,
    })
}

/// Writes a message with a buffered body, with `Content-Length` corrected.
///
/// The head gets `Content-Length` set to the body's actual length
/// (corrected in place when the body was edited), then the body. `None` is
/// a message with no body section: no framing header for a request, and for
/// a response the `Content-Length` removed (use [`write_head`] with [`OutFraming::NoBody`] to keep one on a
/// `HEAD` or `304` response).
///
/// Trailers are not written: `Content-Length` framing has no trailer
/// section. To keep them, write [`OutFraming::Chunked`] with a
/// [`BodyWriter`].
///
/// # Errors
///
/// [`ForwardError`] as for [`write_head`]; `out` is unchanged.
pub fn write_buffered(
    message: &Message<'_>,
    body: Option<&[u8]>,
    next_hop: NextHop,
    persistence: Persistence,
    out: &mut Vec<u8>,
) -> Result<WrittenHead, ForwardError> {
    let framing = body.map_or(
        OutFraming::NoBody {
            advertised_length: None,
        },
        |body| OutFraming::Length(body.len() as u64),
    );
    let forwarding = Forwarding {
        next_hop,
        persistence,
        framing,
    };
    let mut written = write_head(message, &forwarding, out)?;
    if let Some(body) = body {
        out.extend_from_slice(body);
        written.bytes += body.len();
    }
    Ok(written)
}

fn check_framing(message: &Message<'_>, forwarding: &Forwarding) -> Result<(), ForwardError> {
    let request = message.kind() == MessageKind::Request;
    match forwarding.framing {
        OutFraming::NoBody {
            advertised_length: Some(_),
        }
        | OutFraming::UntilClose
            if request =>
        {
            Err(ForwardError::FramingNotForRequests)
        }
        OutFraming::UntilClose if forwarding.persistence != Persistence::Close => {
            Err(ForwardError::UntilCloseNeedsClose)
        }
        OutFraming::Chunked if *message.version() == HttpVersion::Http10 => {
            Err(ForwardError::ChunkedOnHttp10)
        }
        _ => Ok(()),
    }
}

/// Checks every field of a list: names, values, and `missing_colon` flags.
fn check_fields(
    fields: &Headers,
    anomalies: &[Anomaly],
    kind: MessageKind,
    section: Section,
) -> Result<(), ForwardError> {
    let folds_allowed = kind == MessageKind::Response && section == Section::Header;
    for (index, field) in fields.iter().enumerate() {
        let at = FieldAt { section, index };
        if section == Section::Header && flagged_missing_colon(anomalies, index) {
            return Err(ForwardError::MissingColon(at));
        }
        check_name(field.name(), at)?;
        check_value(field.value(), at, folds_allowed)?;
    }
    Ok(())
}

fn flagged_missing_colon(anomalies: &[Anomaly], index: usize) -> bool {
    anomalies.iter().any(|a| {
        a.kind == AnomalyKind::MissingColon
            && a.header.and_then(|h| usize::try_from(h).ok()) == Some(index)
    })
}

fn check_name(name: &[u8], field: FieldAt) -> Result<(), ForwardError> {
    if name.is_empty() {
        return Err(ForwardError::EmptyName(field));
    }
    name.iter()
        .position(|&b| !is_tchar(b))
        .map_or(Ok(()), |offset| {
            Err(ForwardError::NameByte {
                field,
                byte: name[offset],
                offset,
            })
        })
}

/// Finds the obsolete fold starting at `pos` (a CR or LF): the line ending
/// and the SP/HTAB run after it. Returns the offset after the run.
fn fold_end(value: &[u8], pos: usize) -> Option<usize> {
    let after_ending = match value.get(pos) {
        Some(b'\r') if value.get(pos + 1) == Some(&b'\n') => pos + 2,
        Some(b'\n') => pos + 1,
        _ => return None,
    };
    let ws = value[after_ending..]
        .iter()
        .take_while(|&&b| b == b' ' || b == b'\t')
        .count();
    (ws > 0).then_some(after_ending + ws)
}

fn check_value(value: &[u8], field: FieldAt, folds_allowed: bool) -> Result<(), ForwardError> {
    let mut pos = 0;
    while let Some(found) = value[pos..]
        .iter()
        .position(|&b| matches!(b, b'\r' | b'\n' | 0))
    {
        let at = pos + found;
        match fold_end(value, at) {
            Some(end) if folds_allowed => pos = end,
            Some(_) => return Err(ForwardError::Folded(field)),
            None => {
                return Err(ForwardError::ValueByte {
                    field,
                    byte: value[at],
                    offset: at,
                });
            }
        }
    }
    Ok(())
}

/// A value with each obsolete fold (and the SP/HTAB before it) replaced by
/// one SP. Borrowed when there is none. Call after [`check_value`].
fn unfold(value: &[u8]) -> Cow<'_, [u8]> {
    if !value.iter().any(|&b| b == b'\r' || b == b'\n') {
        return Cow::Borrowed(value);
    }
    let mut out = Vec::with_capacity(value.len());
    let mut pos = 0;
    while pos < value.len() {
        if let Some(end) = fold_end(value, pos) {
            while out.last().is_some_and(|&b| b == b' ' || b == b'\t') {
                out.pop();
            }
            out.push(b' ');
            pos = end;
        } else {
            out.push(value[pos]);
            pos += 1;
        }
    }
    Cow::Owned(out)
}

/// The target to write and, for an absolute-form target, the host it names
/// (which replaces `Host`).
type Target<'a> = (Cow<'a, [u8]>, Option<&'a [u8]>);

/// Computes the [`Target`] for the next hop.
fn next_hop_target(line: &RequestLine, hop: NextHop) -> Result<Target<'_>, ForwardError> {
    let target = line.target.as_bytes();
    // The whole target as received, not only the part written: the
    // authority of an absolute-form target becomes the `Host` value.
    check_visible(StartPart::Target, target)?;
    let method = line.method.as_bytes();
    if method == b"CONNECT" {
        return Ok((Cow::Borrowed(target), None));
    }
    match TargetForm::of(target) {
        TargetForm::Absolute => {
            let Some(split) = split_absolute(target) else {
                return match hop {
                    NextHop::Origin => Err(ForwardError::TargetNotRewritable),
                    NextHop::Proxy => Ok((Cow::Borrowed(target), None)),
                };
            };
            if split.host.is_empty() {
                return Err(ForwardError::TargetWithoutHost);
            }
            let written = match hop {
                NextHop::Proxy => Cow::Borrowed(target),
                NextHop::Origin if split.rest.is_empty() && method == b"OPTIONS" => {
                    Cow::Borrowed(&b"*"[..])
                }
                NextHop::Origin if split.rest.first() == Some(&b'/') => Cow::Borrowed(split.rest),
                NextHop::Origin => {
                    let mut origin = Vec::with_capacity(split.rest.len() + 1);
                    origin.push(b'/');
                    origin.extend_from_slice(split.rest);
                    Cow::Owned(origin)
                }
            };
            Ok((written, Some(split.host)))
        }
        TargetForm::Origin if hop == NextHop::Proxy => Err(ForwardError::OriginFormToProxy),
        TargetForm::Origin
        | TargetForm::Authority
        | TargetForm::Asterisk
        | TargetForm::Unrecognised => Ok((Cow::Borrowed(target), None)),
    }
}

/// The `Host` the next hop gets instead of the request's own, if any.
///
/// It is the authority (userinfo removed) of an
/// absolute-form target whose request has not exactly one `Host` header
/// holding those bytes. The same for either [`NextHop`]: the serializer
/// replaces the first `Host` with it, adds it when there is none and drops
/// the later ones (module docs). `None` when the next hop gets the `Host`
/// headers as they are: origin-form, `CONNECT`, `*`, an absolute-form target
/// that agrees, or one the serializer refuses anyway (no `//authority` for
/// an origin, an empty host).
///
/// For a caller that must not send a `Host` it did not mean to (bn-2j4o: the
/// point writer, whose writes change only the point asked for).
#[must_use]
pub fn host_rewrite<'a>(method: &[u8], target: &'a [u8], headers: &Headers) -> Option<&'a [u8]> {
    if method == b"CONNECT" || TargetForm::of(target) != TargetForm::Absolute {
        return None;
    }
    let host = split_absolute(target)?.host;
    if host.is_empty() {
        return None;
    }
    let mut hosts = headers.get_all(b"host");
    let agrees = hosts.next() == Some(host) && hosts.next().is_none();
    (!agrees).then_some(host)
}

struct Absolute<'a> {
    /// `host[:port]`, userinfo removed.
    host: &'a [u8],
    /// Path, query and anything after the authority.
    rest: &'a [u8],
}

/// Splits `scheme://authority rest`. `None` when there is no `://`.
fn split_absolute(target: &[u8]) -> Option<Absolute<'_>> {
    let colon = target.iter().position(|&b| b == b':')?;
    let after = target.get(colon..)?.strip_prefix(b"://")?;
    let end = after
        .iter()
        .position(|&b| matches!(b, b'/' | b'?' | b'#'))
        .unwrap_or(after.len());
    let (authority, rest) = after.split_at(end);
    let host = authority
        .iter()
        .rposition(|&b| b == b'@')
        .map_or(authority, |at| &authority[at + 1..]);
    Some(Absolute { host, rest })
}

type Line<'a> = (&'a [u8], Cow<'a, [u8]>);

/// A header line to write, or the place where teapot's own `Connection` or
/// framing header goes (the first such header of the original, by name).
enum Entry<'a> {
    Line(Line<'a>),
    Connection(&'a [u8]),
    Framing(&'a [u8]),
}

/// The header list for the next hop.
fn next_hop_headers<'a>(
    message: &Message<'a>,
    forwarding: &Forwarding,
    host_override: Option<&'a [u8]>,
) -> Result<Vec<Line<'a>>, ForwardError> {
    let headers = message.headers;
    let response = message.kind() == MessageKind::Response;
    let upgrading = forwarding.persistence == Persistence::Upgrade;
    if upgrading && !headers.contains(b"upgrade") {
        return Err(ForwardError::UpgradeWithoutHeader);
    }
    let named: Vec<&[u8]> = headers
        .get_all(b"connection")
        .flat_map(|value| value.split(|&b| b == b','))
        .map(trim_ows)
        .filter(|token| !token.is_empty())
        .collect();
    let in_connection = |name: &[u8]| named.iter().any(|t| t.eq_ignore_ascii_case(name));
    // Every value written as received goes through here: a response's folds
    // become one SP (request folds were refused by `check_fields`).
    let kept = |value: &'a [u8]| {
        if response {
            unfold(value)
        } else {
            Cow::Borrowed(value)
        }
    };

    let mut entries: Vec<Entry<'a>> = Vec::with_capacity(headers.len() + 3);
    let (mut connection_seen, mut framing_seen, mut host_seen) = (false, false, false);
    if let Some(host) = host_override
        && !headers.contains(b"host")
    {
        entries.push(Entry::Line((b"Host", Cow::Borrowed(host))));
    }
    for header in headers {
        let name = header.name();
        let value = header.value();
        if header.is(b"connection") {
            if !std::mem::replace(&mut connection_seen, true) {
                entries.push(Entry::Connection(name));
            }
        } else if header.is(b"content-length") || header.is(b"transfer-encoding") {
            if !std::mem::replace(&mut framing_seen, true) {
                entries.push(Entry::Framing(name));
            }
        } else if header.is(b"host") {
            // Never removed by `Connection`: a request without Host is invalid.
            match host_override {
                Some(host) if !std::mem::replace(&mut host_seen, true) => {
                    entries.push(Entry::Line((name, Cow::Borrowed(host))));
                }
                Some(_) => {}
                None => entries.push(Entry::Line((name, kept(value)))),
            }
        } else if header.is(b"upgrade") {
            if upgrading {
                entries.push(Entry::Line((name, kept(value))));
            }
        } else if !HOP_BY_HOP.iter().any(|h| header.is(h)) && !in_connection(name) {
            entries.push(Entry::Line((name, kept(value))));
        }
    }
    if !connection_seen {
        entries.push(Entry::Connection(b"Connection"));
    }
    if !framing_seen {
        entries.push(Entry::Framing(b""));
    }

    let connection = connection_value(message, forwarding, connection_seen);
    let framing = framing_value(forwarding.framing);
    Ok(entries
        .into_iter()
        .filter_map(|entry| match entry {
            Entry::Line(line) => Some(line),
            Entry::Connection(name) => connection.map(|value| (name, Cow::Borrowed(value))),
            Entry::Framing(original) => framing.clone().map(|(name, value)| {
                let name = if original.eq_ignore_ascii_case(name) {
                    original
                } else {
                    name
                };
                (name, value)
            }),
        })
        .collect())
}

/// The `Connection` value teapot writes, if any.
fn connection_value(
    message: &Message<'_>,
    forwarding: &Forwarding,
    had_connection: bool,
) -> Option<&'static [u8]> {
    match forwarding.persistence {
        Persistence::Close => Some(b"close"),
        Persistence::Upgrade => Some(b"Upgrade"),
        Persistence::AnnouncedKeepAlive => Some(b"keep-alive"),
        Persistence::KeepAlive if had_connection || *message.version() == HttpVersion::Http10 => {
            Some(b"keep-alive")
        }
        Persistence::KeepAlive => None,
    }
}

/// The one framing header to write, if any.
fn framing_value(framing: OutFraming) -> Option<(&'static [u8], Cow<'static, [u8]>)> {
    match framing {
        OutFraming::Length(n)
        | OutFraming::NoBody {
            advertised_length: Some(n),
        } => Some((CONTENT_LENGTH, Cow::Owned(n.to_string().into_bytes()))),
        OutFraming::Chunked => Some((TRANSFER_ENCODING, Cow::Borrowed(&b"chunked"[..]))),
        OutFraming::NoBody {
            advertised_length: None,
        }
        | OutFraming::UntilClose => None,
    }
}

fn trim_ows(bytes: &[u8]) -> &[u8] {
    let start = bytes
        .iter()
        .position(|&b| b != b' ' && b != b'\t')
        .unwrap_or(bytes.len());
    let end = bytes
        .iter()
        .rposition(|&b| b != b' ' && b != b'\t')
        .map_or(start, |i| i + 1);
    &bytes[start..end]
}

/// Refuses an empty part, or a control byte or space in it.
fn check_visible(part: StartPart, bytes: &[u8]) -> Result<(), ForwardError> {
    if bytes.is_empty() {
        return Err(ForwardError::EmptyStartPart { part });
    }
    bytes
        .iter()
        .position(|&b| b <= b' ' || b == 0x7f)
        .map_or(Ok(()), |offset| {
            Err(ForwardError::StartLineByte {
                part,
                byte: bytes[offset],
                offset,
            })
        })
}

fn write_request_line(
    line: &RequestLine,
    target: &[u8],
    out: &mut Vec<u8>,
) -> Result<(), ForwardError> {
    let method = line.method.as_bytes();
    if method.is_empty() {
        return Err(ForwardError::EmptyStartPart {
            part: StartPart::Method,
        });
    }
    if let Some(offset) = method.iter().position(|&b| !is_tchar(b)) {
        return Err(ForwardError::StartLineByte {
            part: StartPart::Method,
            byte: method[offset],
            offset,
        });
    }
    check_visible(StartPart::Target, target)?;
    let version = line.version.as_bytes();
    check_visible(StartPart::Version, version)?;
    for (index, part) in [method, target, version].into_iter().enumerate() {
        if index > 0 {
            out.push(b' ');
        }
        out.extend_from_slice(part);
    }
    out.extend_from_slice(b"\r\n");
    Ok(())
}

fn write_status_line(line: &StatusLine, out: &mut Vec<u8>) -> Result<(), ForwardError> {
    let version = line.version.as_bytes();
    check_visible(StartPart::Version, version)?;
    if !(100..=999).contains(&line.status) {
        return Err(ForwardError::Status(line.status));
    }
    let reason = line.reason.as_bytes();
    if let Some(offset) = reason
        .iter()
        .position(|&b| (b < b' ' && b != b'\t') || b == 0x7f)
    {
        return Err(ForwardError::StartLineByte {
            part: StartPart::Reason,
            byte: reason[offset],
            offset,
        });
    }
    out.extend_from_slice(version);
    out.push(b' ');
    out.extend_from_slice(line.status.to_string().as_bytes());
    out.push(b' ');
    out.extend_from_slice(reason);
    out.extend_from_slice(b"\r\n");
    Ok(())
}

/// Writes a body after [`write_head`], in the framing the head declared,
/// piece by piece as it arrives.
///
/// - `Length(n)`: bytes pass through; going past `n`, or finishing short of
///   it, is a [`BodyError`].
/// - `Chunked`: each non-empty piece becomes one chunk; [`BodyWriter::finish`]
///   writes the last chunk and the trailers.
/// - `UntilClose`: bytes pass through; the caller closes after `finish`.
/// - `NoBody`: any byte is an error.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BodyWriter {
    mode: Mode,
    written: u64,
    finished: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mode {
    None,
    Length(u64),
    Chunked,
    UntilClose,
}

impl BodyWriter {
    /// A writer for the body of a message whose head was written with
    /// `framing`.
    #[must_use]
    pub const fn new(framing: OutFraming) -> Self {
        let mode = match framing {
            OutFraming::NoBody { .. } => Mode::None,
            OutFraming::Length(n) => Mode::Length(n),
            OutFraming::Chunked => Mode::Chunked,
            OutFraming::UntilClose => Mode::UntilClose,
        };
        Self {
            mode,
            written: 0,
            finished: false,
        }
    }

    /// Body bytes taken so far (not counting chunk framing).
    #[must_use]
    pub const fn body_bytes(&self) -> u64 {
        self.written
    }

    /// Writes the next piece of the body; returns the bytes appended to
    /// `out` (chunk framing included).
    ///
    /// # Errors
    ///
    /// [`BodyError`]; `out` is unchanged.
    pub fn write(&mut self, data: &[u8], out: &mut Vec<u8>) -> Result<usize, BodyError> {
        if self.finished {
            return Err(BodyError::Finished);
        }
        if data.is_empty() {
            return Ok(0);
        }
        let len = data.len() as u64;
        match self.mode {
            Mode::None => Err(BodyError::NoBodyAllowed),
            Mode::Length(declared) => {
                let attempted = self.written.saturating_add(len);
                if attempted > declared {
                    return Err(BodyError::TooLong {
                        declared,
                        attempted,
                    });
                }
                out.extend_from_slice(data);
                self.written = attempted;
                Ok(data.len())
            }
            Mode::UntilClose => {
                out.extend_from_slice(data);
                self.written = self.written.saturating_add(len);
                Ok(data.len())
            }
            Mode::Chunked => {
                let mark = out.len();
                out.extend_from_slice(format!("{:x}\r\n", data.len()).as_bytes());
                out.extend_from_slice(data);
                out.extend_from_slice(b"\r\n");
                self.written = self.written.saturating_add(len);
                Ok(out.len() - mark)
            }
        }
    }

    /// Ends the body: checks a `Content-Length` was met, or writes the last
    /// chunk, the trailers and the final CRLF. Returns the bytes appended.
    /// Trailers are checked like headers (no folds allowed) and must be
    /// `None` or empty unless the body is chunked.
    ///
    /// # Errors
    ///
    /// [`BodyError`]; `out` is unchanged.
    pub fn finish(
        &mut self,
        trailers: Option<&Headers>,
        out: &mut Vec<u8>,
    ) -> Result<usize, BodyError> {
        if self.finished {
            return Err(BodyError::Finished);
        }
        let trailers = trailers.filter(|t| !t.is_empty());
        if trailers.is_some() && self.mode != Mode::Chunked {
            return Err(BodyError::TrailersNeedChunked);
        }
        let mark = out.len();
        match self.mode {
            Mode::Length(declared) if self.written < declared => {
                return Err(BodyError::TooShort {
                    declared,
                    written: self.written,
                });
            }
            Mode::Chunked => {
                if let Some(trailers) = trailers {
                    // Trailers never fold, so the response rule does not apply.
                    check_fields(trailers, &[], MessageKind::Request, Section::Trailer)
                        .map_err(BodyError::Trailer)?;
                }
                out.extend_from_slice(b"0\r\n");
                for field in trailers.into_iter().flatten() {
                    out.extend_from_slice(field.name());
                    out.extend_from_slice(b": ");
                    out.extend_from_slice(field.value());
                    out.extend_from_slice(b"\r\n");
                }
                out.extend_from_slice(b"\r\n");
            }
            Mode::None | Mode::Length(_) | Mode::UntilClose => {}
        }
        self.finished = true;
        Ok(out.len() - mark)
    }
}

#[cfg(test)]
mod tests;
