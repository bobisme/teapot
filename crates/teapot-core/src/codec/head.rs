//! Request and response head parser: a state machine over httparse with its
//! lenient options, keeping the original bytes and recording every anomaly.
//!
//! The parse result carries the bytes read past the head (the leftover buffer)
//! explicitly, so a CONNECT's early `ClientHello` cannot be dropped.
//!
//! # The job (plan 6.2)
//!
//! This is the capture side of the codec, and it is tolerant: it accepts odd
//! heads, keeps their bytes exactly ([`Head::raw`]) and records each oddity
//! as an [`Anomaly`] with its byte offset into `raw`. It never repairs
//! anything silently. Deciding whether a message can be forwarded (one
//! unambiguous framing) is bn-3gj's job on top of this output; writing
//! exact bytes is bn-2u3's.
//!
//! # How a head is read
//!
//! [`HeadParser::feed`] takes bytes in any split. It buffers them, up to the
//! [`Limits`], until the empty line that ends the head, and stops there:
//! the bytes after the head are handed back in [`Done::leftover`]. Then:
//!
//! 1. The scanner (`scan.rs`) reads the head line by line. It never refuses,
//!    and it finds the anomalies and their offsets.
//! 2. httparse, with its lenient options, parses the same bytes. If it
//!    accepts them and its reading equals the scanner's, the head is
//!    [`ParsedBy::Httparse`] and its fields come from httparse. Otherwise the
//!    fields come from the scanner and the head is [`ParsedBy::Scanner`],
//!    with the reason httparse gave.
//!
//! So which parser produced a head is always stated, and a head httparse
//! refuses is still captured whole. The one field httparse cannot supply is
//! a reason phrase with bytes above 0x7F (it returns an empty string for
//! those); the reason phrase is always the scanner's.
//!
//! Owner: bn-136. Test corpus of well-formed and odd heads: `crates/teapot-core/tests/corpus/`.

use std::borrow::Cow;

use memchr::memchr;

use super::event::Event;
use super::limits::{LimitExceeded, Limits};
use super::scan::{Scan, scan_head};
use crate::flow::{
    Anomaly, Headers, HttpVersion, Request, RequestLine, Response, StatusLine, Timing, WireBytes,
};

/// Which kind of head to expect: the parser is told, not left to guess.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MessageKind {
    /// A request head (from a client).
    Request,
    /// A response head (from a server).
    Response,
}

/// The form of a request target (RFC 9112 section 3.2). The next-hop
/// serializer (bn-2u3) and wire-name extraction (bn-2mk) need it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TargetForm {
    /// `/path?query`: starts with `/`.
    Origin,
    /// `http://host/path`: a scheme and a colon (proxy-form).
    Absolute,
    /// `host:port`, as `CONNECT` uses.
    Authority,
    /// `*`, as server-wide `OPTIONS` uses.
    Asterisk,
    /// None of the above (empty, or no recognisable shape).
    Unrecognised,
}

impl TargetForm {
    /// Classifies a target by its shape alone.
    ///
    /// In order: `*` is asterisk-form; a leading `/` is origin-form; a scheme
    /// followed by `://` is absolute-form; `host:port` (digits after the last
    /// colon, no other colon outside `[...]`, no `/`, `?`, `#` or `@`) is
    /// authority-form; any other scheme and
    /// colon is absolute-form (`urn:x`); anything else is unrecognised.
    #[must_use]
    pub fn of(target: &[u8]) -> Self {
        if target == b"*" {
            return Self::Asterisk;
        }
        if target.first() == Some(&b'/') {
            return Self::Origin;
        }
        let scheme_len = scheme_len(target);
        if let Some(len) = scheme_len
            && target[len..].starts_with(b"://")
        {
            return Self::Absolute;
        }
        if is_authority(target) {
            return Self::Authority;
        }
        if scheme_len.is_some() {
            return Self::Absolute;
        }
        Self::Unrecognised
    }

    /// The scheme and the authority bytes of an absolute-form target, as
    /// written, or `None` when the target is not one (bn-wgw2).
    ///
    /// The form is decided first ([`TargetForm::of`]), so text that looks
    /// like a URL inside an origin-form or asterisk-form target (`/fetch?
    /// url=https://other.test/x`, `/a://b`) never names an authority, and
    /// an absolute-form target that has no `://` (`urn:x`) names none.
    /// Every reader of a request target's authority goes through here
    /// ([`crate::flow::Destination::of_absolute_target`], the scan's wire
    /// authority); none searches a target for `://` itself.
    #[must_use]
    pub fn absolute_parts(target: &[u8]) -> Option<(&[u8], &[u8])> {
        if Self::of(target) != Self::Absolute {
            return None;
        }
        let scheme = scheme_len(target)?;
        let rest = target[scheme..].strip_prefix(b"://")?;
        let end = rest
            .iter()
            .position(|b| matches!(b, b'/' | b'?' | b'#'))
            .unwrap_or(rest.len());
        Some((&target[..scheme], &rest[..end]))
    }

    /// What follows the authority of an absolute-form target (its path,
    /// query and fragment, maybe empty), or `None` when
    /// [`absolute_parts`](Self::absolute_parts) names no authority: a URL
    /// inside the path or query of another form is not one (bn-32x2b).
    #[must_use]
    pub fn after_authority(target: &[u8]) -> Option<&[u8]> {
        let (scheme, authority) = Self::absolute_parts(target)?;
        Some(&target[scheme.len() + "://".len() + authority.len()..])
    }

    /// The target an origin is sent for an absolute-form target, given what
    /// follows its authority: `*` for an OPTIONS with nothing there (RFC
    /// 9112 3.2.4, a server-wide request), else the origin form, with the
    /// leading `/` added when it is missing.
    ///
    /// The one definition of that rule. The serializer writes this target
    /// and the scope judges its path, so a request cannot be judged by one
    /// path and sent with another.
    #[must_use]
    pub fn for_origin<'a>(method: &[u8], after_authority: &'a [u8]) -> Cow<'a, [u8]> {
        match after_authority.first() {
            None if method == b"OPTIONS" => Cow::Borrowed(b"*"),
            Some(b'/') => Cow::Borrowed(after_authority),
            _ => Cow::Owned([b"/", after_authority].concat()),
        }
    }

    /// The path without the query, and the query, of the target an origin is
    /// sent for `target`: of the origin form (`/a?b`), of the absolute form
    /// (`http://h/a?b`, by [`TargetForm::for_origin`], so never empty) and
    /// `*`. `None` for any other form.
    ///
    /// What the filter language, and the `path` and `query` of a recorded
    /// flow, mean by a path (bn-sqkk7).
    #[must_use]
    pub fn path_and_query<'a>(
        method: &[u8],
        target: &'a str,
    ) -> (Option<&'a str>, Option<&'a str>) {
        let rest = if let Some((scheme, rest)) = target.split_once("://")
            && !scheme.is_empty()
            && scheme
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
        {
            &rest[rest.find(['/', '?', '#']).unwrap_or(rest.len())..]
        } else if target.starts_with('/') {
            target
        } else if target == "*" {
            return (Some(target), None);
        } else {
            return (None, None);
        };
        let written = rest.split('#').next().unwrap_or("");
        let (path, query) = written
            .split_once('?')
            .map_or((written, None), |(path, query)| (path, Some(query)));
        if !path.is_empty() {
            return (Some(path), query);
        }
        let sent = Self::for_origin(method, rest.as_bytes());
        (Some(if *sent == *b"*" { "*" } else { "/" }), query)
    }

    /// True when this form is the expected one for `method` (exact case):
    /// authority-form for `CONNECT` and only for it, asterisk-form only for
    /// `OPTIONS`, origin or absolute form for everything else.
    #[must_use]
    pub fn suits(self, method: &[u8]) -> bool {
        let connect = method == b"CONNECT";
        match self {
            Self::Authority => connect,
            Self::Asterisk => method == b"OPTIONS",
            Self::Origin | Self::Absolute => !connect,
            Self::Unrecognised => false,
        }
    }
}

/// Length of a URI scheme (`ALPHA *( ALPHA / DIGIT / "+" / "-" / "." )`)
/// followed by a colon, not counting the colon.
fn scheme_len(target: &[u8]) -> Option<usize> {
    let colon = memchr(b':', target)?;
    let scheme = &target[..colon];
    let (&first, rest) = scheme.split_first()?;
    (first.is_ascii_alphabetic()
        && rest
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.')))
    .then_some(colon)
}

/// `host:port` with a non-empty host (a colon only inside `[...]`) and a
/// non-empty all-digit port.
fn is_authority(target: &[u8]) -> bool {
    if target
        .iter()
        .any(|b| matches!(b, b'/' | b'?' | b'#' | b'@'))
    {
        return false;
    }
    let Some(colon) = target.iter().rposition(|&b| b == b':') else {
        return false;
    };
    let (host, port) = (&target[..colon], &target[colon + 1..]);
    // A colon in the host is only allowed inside an IPv6 literal.
    let host_ok = if host.first() == Some(&b'[') {
        host.len() > 2 && host.last() == Some(&b']')
    } else {
        !host.is_empty() && !host.contains(&b':')
    };
    host_ok && !port.is_empty() && port.iter().all(u8::is_ascii_digit)
}

/// The first line of a head.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StartLine {
    /// A request line, with the form of its target.
    Request {
        /// Method, target and version, as sent.
        line: RequestLine,
        /// The target's form.
        form: TargetForm,
    },
    /// A status line.
    Response {
        /// Version, code and reason phrase, as sent.
        line: StatusLine,
    },
    /// The start line could not be read as one (too few parts, no numeric
    /// status code, or cut off by a limit). The bytes are in the head's
    /// `raw`, and an `invalid_start_line` (or limit) anomaly says where.
    Unparsed,
}

impl StartLine {
    /// The request line, when this is one.
    #[must_use]
    pub const fn request_line(&self) -> Option<&RequestLine> {
        match self {
            Self::Request { line, .. } => Some(line),
            Self::Response { .. } | Self::Unparsed => None,
        }
    }

    /// The status line, when this is one.
    #[must_use]
    pub const fn status_line(&self) -> Option<&StatusLine> {
        match self {
            Self::Response { line } => Some(line),
            Self::Request { .. } | Self::Unparsed => None,
        }
    }

    /// The request target's form, when this is a request line.
    #[must_use]
    pub const fn target_form(&self) -> Option<TargetForm> {
        match self {
            Self::Request { form, .. } => Some(*form),
            Self::Response { .. } | Self::Unparsed => None,
        }
    }
}

/// Which path produced a head's start line and headers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ParsedBy {
    /// httparse (lenient options: multiple spaces in the start line, and in
    /// responses spaces before the colon and obsolete folding) accepted the
    /// head, and its reading equals the scanner's.
    Httparse,
    /// The scanner, because httparse refused the head for this reason.
    Scanner(Refusal),
}

/// Why httparse did not produce a head. Mirrors `httparse::Error`, plus the
/// two cases where it accepted but could not be used.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Refusal {
    /// Invalid byte in a header name.
    HeaderName,
    /// Invalid byte in a header value.
    HeaderValue,
    /// Invalid byte where a line ending was expected.
    NewLine,
    /// Invalid status code or status line.
    Status,
    /// Invalid byte in the method or target.
    Token,
    /// Not `HTTP/1.0` or `HTTP/1.1`.
    Version,
    /// More headers than lines (cannot happen; kept for completeness).
    TooManyHeaders,
    /// httparse wanted more bytes, or ended elsewhere than the scanner.
    Incomplete,
    /// httparse accepted the head but read it differently from the scanner.
    /// This is a bug in one of them; the scanner's reading is used.
    Disagreed,
}

impl From<httparse::Error> for Refusal {
    fn from(error: httparse::Error) -> Self {
        match error {
            httparse::Error::HeaderName => Self::HeaderName,
            httparse::Error::HeaderValue => Self::HeaderValue,
            httparse::Error::NewLine => Self::NewLine,
            httparse::Error::Status => Self::Status,
            httparse::Error::Token => Self::Token,
            httparse::Error::TooManyHeaders => Self::TooManyHeaders,
            httparse::Error::Version => Self::Version,
        }
    }
}

/// A complete head.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Head {
    /// Request or response.
    pub kind: MessageKind,
    /// The start line.
    pub start: StartLine,
    /// Header fields in order, casing and duplicates kept.
    pub headers: Headers,
    /// The head exactly as received: any empty lines before the start line,
    /// the start line, the header lines and the empty line that ends it.
    pub raw: Vec<u8>,
    /// Every oddity, ordered by byte offset into `raw`.
    pub anomalies: Vec<Anomaly>,
    /// Which path produced `start` and `headers`.
    pub parsed_by: ParsedBy,
}

impl Head {
    /// True when an anomaly leaves the message without one unambiguous
    /// framing as far as the head shows (`AnomalyKind::breaks_framing`).
    /// bn-3gj adds the header-based framing checks.
    #[must_use]
    pub fn breaks_framing(&self) -> bool {
        self.anomalies.iter().any(|a| a.kind.breaks_framing())
    }

    /// The flow model's request, with no body yet. The request line is null
    /// when this is not a parsed request line.
    #[must_use]
    pub fn into_request(self, timing: Timing) -> Request {
        Request {
            line: self.start.request_line().cloned(),
            headers: self.headers,
            body: None,
            trailers: None,
            raw_head: WireBytes(self.raw),
            anomalies: self.anomalies,
            timing,
        }
    }

    /// The flow model's response, with no body yet. The status line is null
    /// when this is not a parsed status line.
    #[must_use]
    pub fn into_response(self, timing: Timing) -> Response {
        Response {
            line: self.start.status_line().cloned(),
            headers: self.headers,
            body: None,
            trailers: None,
            raw_head: WireBytes(self.raw),
            anomalies: self.anomalies,
            timing,
        }
    }
}

/// A head that went over a limit: what was captured up to it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeadOverLimit {
    /// Request or response.
    pub kind: MessageKind,
    /// The limit.
    pub limit: LimitExceeded,
    /// The bytes captured, exactly as received; never longer than the
    /// head-size limit.
    pub raw: Vec<u8>,
    /// The start line, when it was complete and readable.
    pub start: StartLine,
    /// The header lines that were complete, as the scanner read them.
    pub headers: Headers,
    /// Oddities in the complete lines, then the limit's own anomaly
    /// (`head_too_large`, `too_many_headers` or `start_line_too_long`) at the
    /// offset where it was hit.
    pub anomalies: Vec<Anomaly>,
}

/// Result of [`HeadParser::feed`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[must_use = "a finished head carries the bytes read past it, which must not be dropped"]
pub enum Feed {
    /// Every byte given was taken; the head has not ended yet.
    NeedMore,
    /// The head ended or went over a limit.
    Done(Done),
}

/// A finished head and where it ended in the input.
#[derive(Debug, Clone, PartialEq, Eq)]
#[must_use = "`leftover` holds the bytes after the head (a body, the next request, a TLS ClientHello)"]
pub struct Done {
    /// [`Event::Head`] or [`Event::HeadOverLimit`].
    pub event: Event,
    /// How many bytes of the last input belonged to the head.
    pub consumed: usize,
    /// The rest of the last input, after the head: `input[consumed..]`.
    /// After a `CONNECT` head these are the first bytes of the client's TLS
    /// handshake and must be replayed into it (bn-3cn). After a limit error
    /// they cannot be assigned to any message.
    pub leftover: Vec<u8>,
}

/// Sans-io head parser. Feed it bytes; it reports a [`Done`] once the head
/// ends, then starts over for the next head.
///
/// It holds at most [`Limits::max_head_bytes`] bytes, and its buffer never
/// has more capacity than that.
#[derive(Debug, Clone)]
pub struct HeadParser {
    kind: MessageKind,
    limits: Limits,
    buf: Vec<u8>,
    /// Offset in `buf` where the current (incomplete) line starts.
    line_start: usize,
    /// A non-empty first line has been completed.
    seen_start_line: bool,
    /// Complete header lines after the start line.
    header_lines: usize,
}

impl HeadParser {
    /// A parser for one kind of head. A byte limit of 0 is taken as 1, so
    /// a fresh parser always takes at least one byte of non-empty input and
    /// a caller that feeds `leftover` back in a loop always makes progress.
    #[must_use]
    pub const fn new(kind: MessageKind, mut limits: Limits) -> Self {
        if limits.max_head_bytes == 0 {
            limits.max_head_bytes = 1;
        }
        if limits.max_start_line_bytes == 0 {
            limits.max_start_line_bytes = 1;
        }
        Self {
            kind,
            limits,
            buf: Vec::new(),
            line_start: 0,
            seen_start_line: false,
            header_lines: 0,
        }
    }

    /// The kind of head this parser reads.
    #[must_use]
    pub const fn kind(&self) -> MessageKind {
        self.kind
    }

    /// The limits in force.
    #[must_use]
    pub const fn limits(&self) -> Limits {
        self.limits
    }

    /// True when no byte of a head has been taken since the last one ended:
    /// a connection closing now closed between messages.
    #[must_use]
    pub const fn is_idle(&self) -> bool {
        self.buf.is_empty()
    }

    /// The bytes of the head taken so far.
    #[must_use]
    pub fn buffered(&self) -> &[u8] {
        &self.buf
    }

    /// Takes the bytes of an unfinished head (the peer closed mid-head) and
    /// starts over. bn-3gj reports them as `Interrupted`.
    pub fn take_buffered(&mut self) -> Vec<u8> {
        let raw = std::mem::take(&mut self.buf);
        self.reset();
        raw
    }

    /// Feeds the next bytes. Returns [`Feed::NeedMore`] after taking all of
    /// them, or [`Feed::Done`] when the head ended or went over a limit,
    /// with the bytes after that point in [`Done::leftover`]. After `Done`
    /// the parser is ready for the next head.
    ///
    /// Never panics. Splitting the same bytes differently gives the same
    /// result.
    pub fn feed(&mut self, input: &[u8]) -> Feed {
        let mut pos = 0;
        while pos < input.len() {
            let rest = &input[pos..];
            let (part, line_complete) =
                memchr(b'\n', rest).map_or((rest, false), |lf| (&rest[..=lf], true));
            let room = self.limits.max_head_bytes.saturating_sub(self.buf.len());
            let mut take = part.len();
            let mut over = None;
            if !self.seen_start_line {
                let line_len = self.buf.len() - self.line_start;
                let line_room = self.limits.max_start_line_bytes.saturating_sub(line_len);
                if take > line_room && line_room <= room {
                    take = line_room;
                    over = Some(LimitExceeded::StartLineBytes {
                        limit: self.limits.max_start_line_bytes,
                    });
                }
            }
            if over.is_none() && take > room {
                take = room;
                over = Some(LimitExceeded::HeadBytes {
                    limit: self.limits.max_head_bytes,
                });
            }
            self.append(&part[..take]);
            pos += take;
            if let Some(limit) = over {
                return Feed::Done(self.over_limit(limit, input, pos));
            }
            if !line_complete {
                continue;
            }
            let line = &self.buf[self.line_start..];
            let blank = line == b"\n" || line == b"\r\n";
            self.line_start = self.buf.len();
            if blank {
                if self.seen_start_line {
                    return Feed::Done(self.complete(input, pos));
                }
            } else if self.seen_start_line {
                self.header_lines += 1;
                if self.header_lines > self.limits.max_header_lines {
                    let limit = LimitExceeded::HeaderLines {
                        limit: self.limits.max_header_lines,
                    };
                    return Feed::Done(self.over_limit(limit, input, pos));
                }
            } else {
                self.seen_start_line = true;
            }
        }
        Feed::NeedMore
    }

    /// Appends, growing the buffer at most to the head-size limit.
    fn append(&mut self, bytes: &[u8]) {
        let needed = self.buf.len() + bytes.len();
        if needed > self.buf.capacity() {
            let target = needed
                .max(self.buf.capacity().saturating_mul(2))
                .max(256)
                .min(self.limits.max_head_bytes)
                .max(needed);
            self.buf.reserve_exact(target - self.buf.len());
        }
        self.buf.extend_from_slice(bytes);
    }

    const fn reset(&mut self) {
        self.line_start = 0;
        self.seen_start_line = false;
        self.header_lines = 0;
    }

    fn complete(&mut self, input: &[u8], consumed: usize) -> Done {
        let raw = std::mem::take(&mut self.buf);
        let header_lines = self.header_lines;
        self.reset();
        Done {
            event: Event::Head(Box::new(parse_head(self.kind, raw, header_lines))),
            consumed,
            leftover: input[consumed..].to_vec(),
        }
    }

    fn over_limit(&mut self, limit: LimitExceeded, input: &[u8], consumed: usize) -> Done {
        let raw = std::mem::take(&mut self.buf);
        self.reset();
        let Scan {
            start,
            headers,
            mut anomalies,
        } = scan_head(self.kind, &raw);
        anomalies.push(
            Anomaly::new(limit.anomaly_kind()).at(u64::try_from(raw.len()).unwrap_or(u64::MAX)),
        );
        Done {
            event: Event::HeadOverLimit(Box::new(HeadOverLimit {
                kind: self.kind,
                limit,
                raw,
                start,
                headers,
                anomalies,
            })),
            consumed,
            leftover: input[consumed..].to_vec(),
        }
    }
}

/// Reads a complete head: the scanner always (anomalies, and the fallback
/// reading), httparse first for the fields.
fn parse_head(kind: MessageKind, raw: Vec<u8>, header_lines: usize) -> Head {
    let scan = scan_head(kind, &raw);
    let (start, headers, parsed_by) = match httparse_reading(kind, &raw, header_lines, &scan) {
        Ok((start, headers)) if start == scan.start && headers == scan.headers => {
            (start, headers, ParsedBy::Httparse)
        }
        Ok(_) => (
            scan.start,
            scan.headers,
            ParsedBy::Scanner(Refusal::Disagreed),
        ),
        Err(refusal) => (scan.start, scan.headers, ParsedBy::Scanner(refusal)),
    };
    Head {
        kind,
        start,
        headers,
        raw,
        anomalies: scan.anomalies,
        parsed_by,
    }
}

fn httparse_config() -> httparse::ParserConfig {
    let mut config = httparse::ParserConfig::default();
    config
        .allow_multiple_spaces_in_request_line_delimiters(true)
        .allow_multiple_spaces_in_response_status_delimiters(true)
        .allow_spaces_after_header_name_in_responses(true)
        .allow_obsolete_multiline_headers_in_responses(true);
    config
}

/// httparse's reading of a complete head. `header_lines` bounds the header
/// slots (one per physical line is always enough).
fn httparse_reading(
    kind: MessageKind,
    raw: &[u8],
    header_lines: usize,
    scan: &Scan,
) -> Result<(StartLine, Headers), Refusal> {
    let mut slots = vec![httparse::EMPTY_HEADER; header_lines];
    let config = httparse_config();
    let to_headers = |parsed: &[httparse::Header<'_>]| -> Headers {
        parsed
            .iter()
            .map(|h| (h.name.as_bytes().to_vec(), h.value.to_vec()))
            .collect()
    };
    let check_len = |status: httparse::Status<usize>| match status {
        httparse::Status::Complete(len) if len == raw.len() => Ok(()),
        httparse::Status::Complete(_) | httparse::Status::Partial => Err(Refusal::Incomplete),
    };
    match kind {
        MessageKind::Request => {
            let mut request = httparse::Request::new(&mut slots);
            check_len(config.parse_request(&mut request, raw)?)?;
            let (Some(method), Some(target), Some(minor)) =
                (request.method, request.path, request.version)
            else {
                return Err(Refusal::Incomplete);
            };
            let start = StartLine::Request {
                line: RequestLine {
                    method: method.into(),
                    target: target.into(),
                    version: version(minor),
                },
                form: TargetForm::of(target.as_bytes()),
            };
            Ok((start, to_headers(request.headers)))
        }
        MessageKind::Response => {
            let mut response = httparse::Response::new(&mut slots);
            check_len(config.parse_response(&mut response, raw)?)?;
            let (Some(minor), Some(code), Some(reason)) =
                (response.version, response.code, response.reason)
            else {
                return Err(Refusal::Incomplete);
            };
            // httparse gives "" for a reason phrase with bytes above 0x7F;
            // the reason phrase is always the scanner's (module docs).
            let ours = scan.start.status_line().map(|l| l.reason.clone());
            let reason = match ours {
                Some(ours) if ours.as_bytes() == reason.as_bytes() => ours,
                Some(ours) if reason.is_empty() && ours.as_bytes().iter().any(|&b| b >= 0x80) => {
                    ours
                }
                _ => return Err(Refusal::Disagreed),
            };
            let start = StartLine::Response {
                line: StatusLine {
                    version: version(minor),
                    status: code,
                    reason,
                },
            };
            Ok((start, to_headers(response.headers)))
        }
    }
}

const fn version(minor: u8) -> HttpVersion {
    if minor == 0 {
        HttpVersion::Http10
    } else {
        HttpVersion::Http11
    }
}

#[cfg(test)]
mod tests;
