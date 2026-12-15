//! Headers phase: where the request goes, the header stages, and the
//! buffer-or-stream decision (plan 6.5).
//!
//! The headers phase runs as soon as a head is parsed and its framing
//! decided. For a request it works out the [`Destination`]
//! ([`destination_of`]), runs the stages' `request_headers` hooks, and decides
//! how the body travels ([`request_plan`]); for a response, the
//! `response_headers` hooks and [`response_plan`].
//!
//! # Buffer or stream
//!
//! A body is buffered only when something needs it whole: a registered stage
//! that asks for it ([`super::stage::Stage::wants_request_body`]). Otherwise it
//! is streamed: forwarded as it arrives and captured up to the capture cap. Even
//! when a stage wants it, a body is streamed when (plan 6.5):
//!
//! - the response is `text/event-stream`;
//! - its declared length is above the buffer limit;
//! - a headers hook asks for it ([`super::stage::RequestEdit::stream_body`]);
//! - the request carries `Expect: 100-continue` (HTTP/1.1 only): the client
//!   sends the body only after the server's `100`, so holding the head back
//!   for the body would wait forever (plan 6.2: `100-continue` "relayed
//!   before the body is read"). The expectation is forwarded with the head and
//!   the server's `100` relayed to the client (`driver`); an HTTP/1.0
//!   request's expectation is ignored, as RFC 9110 10.1.1 says.
//!
//! A buffered body that passes the buffer limit part-way switches to
//! streaming at that point and the flow says the body stages were skipped
//! (`driver`; the limit's configuration key and the streaming path's own
//! behaviour, client watch included, are bn-25s's).
//!
//! Owner: bn-3ad. bn-25s supplies the streaming conditions it adds.

use teapot_core::codec::framing::Framing;
use teapot_core::flow::{
    ConnectionFacts, Destination, Headers, HttpVersion, Request, Response, Scheme,
};
use teapot_core::names::canonical::{NameError, WireHost, canonicalize_authority};

use super::stage::{RequestEdit, ResponseEdit, SentBody, StageOutcome, Stages};

/// Default buffer limit: a body declared or grown past this is streamed.
pub const DEFAULT_BUFFER_LIMIT: u64 = 8 * 1024 * 1024;

/// Default capture cap: bytes of one body kept in the store (plan 6.6, 20 MB).
pub const DEFAULT_CAPTURE_CAP: u64 = 20 * 1024 * 1024;

/// The body limits of one flow.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BodyLimits {
    /// The most body bytes held in memory for the body stages.
    pub buffer_limit: u64,
    /// The most body bytes of one message captured; the rest is relayed and
    /// the body recorded as truncated.
    pub capture_cap: u64,
}

impl Default for BodyLimits {
    fn default() -> Self {
        Self {
            buffer_limit: DEFAULT_BUFFER_LIMIT,
            capture_cap: DEFAULT_CAPTURE_CAP,
        }
    }
}

/// How a message's body travels.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BodyPlan {
    /// The message has no body section.
    NoBody,
    /// Held whole (within the buffer limit); body stages run.
    Buffer,
    /// Forwarded as it arrives; body stages do not run.
    Stream(StreamReason),
}

/// Why a body is streamed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum StreamReason {
    /// No stage needs the body.
    NoConsumer,
    /// A `text/event-stream` response, which may never end.
    EventStream,
    /// The declared length is above the buffer limit.
    DeclaredOverLimit,
    /// A headers hook asked for it.
    StageAsked,
    /// `Expect: 100-continue`.
    ExpectContinue,
    /// A buffered body passed the buffer limit part-way.
    PassedLimit,
}

/// Decides how a request body travels (module docs).
#[must_use]
pub fn request_plan(
    framing: &Framing,
    request: &Request,
    wants_body: bool,
    stage_asked: bool,
    limits: &BodyLimits,
) -> BodyPlan {
    if !has_body(framing) {
        return BodyPlan::NoBody;
    }
    if declared_over(framing, limits) {
        BodyPlan::Stream(StreamReason::DeclaredOverLimit)
    } else if expects_continue(request) {
        BodyPlan::Stream(StreamReason::ExpectContinue)
    } else if stage_asked {
        BodyPlan::Stream(StreamReason::StageAsked)
    } else if !wants_body {
        BodyPlan::Stream(StreamReason::NoConsumer)
    } else {
        BodyPlan::Buffer
    }
}

/// Decides how a response body travels (module docs).
#[must_use]
pub fn response_plan(
    framing: &Framing,
    response: &Response,
    wants_body: bool,
    stage_asked: bool,
    limits: &BodyLimits,
) -> BodyPlan {
    if !has_body(framing) {
        return BodyPlan::NoBody;
    }
    let event_stream = response.headers.get(b"content-type").is_some_and(|v| {
        let media = v.split(|&b| b == b';').next().unwrap_or_default();
        media
            .trim_ascii()
            .eq_ignore_ascii_case(b"text/event-stream")
    });
    if event_stream {
        BodyPlan::Stream(StreamReason::EventStream)
    } else if declared_over(framing, limits) {
        BodyPlan::Stream(StreamReason::DeclaredOverLimit)
    } else if stage_asked {
        BodyPlan::Stream(StreamReason::StageAsked)
    } else if !wants_body {
        BodyPlan::Stream(StreamReason::NoConsumer)
    } else {
        BodyPlan::Buffer
    }
}

/// True for an HTTP/1.1 request that carries `Expect: 100-continue`. An
/// HTTP/1.0 request's expectation is ignored (RFC 9110 10.1.1: HTTP/1.0 has
/// no `100`, and a server must not send one to an HTTP/1.0 client), so its
/// body is planned like any other.
fn expects_continue(request: &Request) -> bool {
    request
        .line
        .as_ref()
        .is_none_or(|line| line.version != HttpVersion::Http10)
        && value_is(&request.headers, b"expect", b"100-continue")
}

const fn has_body(framing: &Framing) -> bool {
    matches!(
        framing,
        Framing::FixedLength(_) | Framing::Chunked | Framing::UntilClose
    )
}

const fn declared_over(framing: &Framing, limits: &BodyLimits) -> bool {
    matches!(framing, Framing::FixedLength(n) if *n > limits.buffer_limit)
}

/// True when some `name` header lists `token` (comma list, any case).
pub(crate) fn value_is(headers: &Headers, name: &[u8], token: &[u8]) -> bool {
    headers.get_all(name).any(|value| {
        value
            .split(|&b| b == b',')
            .any(|t| t.trim_ascii().eq_ignore_ascii_case(token))
    })
}

/// True when the sender of a message with these headers and this version
/// asked for the connection to close after it (RFC 9112 9.3).
pub(crate) fn asks_close(headers: &Headers, version: Option<&HttpVersion>) -> bool {
    if value_is(headers, b"connection", b"close") {
        return true;
    }
    match version {
        Some(HttpVersion::Http11) => false,
        Some(HttpVersion::Http10) => !value_is(headers, b"connection", b"keep-alive"),
        _ => true,
    }
}

/// Why no destination could be worked out for a request.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum NoDestination {
    /// The request line did not parse.
    #[error("the request line did not parse")]
    NoRequestLine,
    /// An origin-form request with no `Host` header and no tunnel authority.
    #[error("the request names no host")]
    NoHost,
    /// The host is not a plain host.
    #[error("the host cannot be read: {0}")]
    BadHost(#[from] NameError),
    /// The port is not a number from 1 to 65535.
    #[error("the port is not a number from 1 to 65535")]
    BadPort,
    /// An absolute-form target with a scheme other than http or https.
    #[error("only http and https targets can be relayed")]
    UnsupportedScheme,
    /// `CONNECT` is handled by the tunnel path, not the pipeline.
    #[error("CONNECT is not handled here")]
    Connect,
}

/// Where `request` goes: the scheme, host and port the upstream connection is
/// for.
///
/// An absolute-form target names it. Otherwise the scheme is `https` when the
/// client connection is intercepted TLS and `http` if not, and the host is the
/// tunnel's `CONNECT` authority when there is one, else the first `Host`
/// header. Every other name the request carries is checked against this one
/// by the gate (`teapot_core::names::extract_names`), not here.
///
/// # Errors
///
/// [`NoDestination`].
pub fn destination_of(
    request: &Request,
    facts: &ConnectionFacts,
) -> Result<Destination, NoDestination> {
    let line = request.line.as_ref().ok_or(NoDestination::NoRequestLine)?;
    if line.method.as_bytes().eq_ignore_ascii_case(b"CONNECT") {
        return Err(NoDestination::Connect);
    }
    let target = line.target.as_bytes();
    if !target.starts_with(b"/")
        && let Some(at) = find(target, b"://")
    {
        let scheme = match &target[..at] {
            s if s.eq_ignore_ascii_case(b"http") => Scheme::Http,
            s if s.eq_ignore_ascii_case(b"https") => Scheme::Https,
            _ => return Err(NoDestination::UnsupportedScheme),
        };
        let rest = &target[at + 3..];
        let end = rest
            .iter()
            .position(|b| matches!(b, b'/' | b'?' | b'#'))
            .unwrap_or(rest.len());
        return authority(&rest[..end], scheme);
    }
    let scheme = if facts.client_tls.is_some() {
        Scheme::Https
    } else {
        Scheme::Http
    };
    if let Some(connect) = &facts.connect_authority {
        return authority(connect.as_bytes(), scheme);
    }
    let host = request.headers.get(b"host").ok_or(NoDestination::NoHost)?;
    authority(host.trim_ascii(), scheme)
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

/// `host`, `host:port`, `[v6]` or `[v6]:port`, with the scheme's default port.
pub(crate) fn authority(raw: &[u8], scheme: Scheme) -> Result<Destination, NoDestination> {
    if raw.is_empty() {
        return Err(NoDestination::NoHost);
    }
    let host = match canonicalize_authority(raw)? {
        WireHost::Name(name) => name.as_str().to_owned(),
        WireHost::Address(ip) => ip.to_canonical().to_string(),
        _ => return Err(NoDestination::NoHost),
    };
    // The port, if any, follows the last colon outside brackets.
    let after_host = raw
        .iter()
        .rposition(|&b| b == b']')
        .map_or(raw, |close| &raw[close + 1..]);
    let port = match after_host.iter().rposition(|&b| b == b':') {
        Some(colon) => parse_port(&after_host[colon + 1..])?,
        None => match scheme {
            Scheme::Https => 443,
            _ => 80,
        },
    };
    Ok(Destination { scheme, host, port })
}

fn parse_port(digits: &[u8]) -> Result<u16, NoDestination> {
    if digits.is_empty() || digits.len() > 5 || !digits.iter().all(u8::is_ascii_digit) {
        return Err(NoDestination::BadPort);
    }
    let mut port: u32 = 0;
    for &d in digits {
        port = port * 10 + u32::from(d - b'0');
    }
    u16::try_from(port)
        .ok()
        .filter(|&p| p != 0)
        .ok_or(NoDestination::BadPort)
}

/// Runs the request headers hooks in order on the working request, from the
/// stage at `from` (0 for all; after a hook call, the one after the Lua
/// stage, bn-s57n). Returns the first outcome that is not `Continue` and the
/// position of the stage that gave it, or `Continue`; `stream` is set when a
/// hook asked for streaming.
pub(crate) fn run_request_headers(
    stages: &Stages,
    from: usize,
    request: &mut Request,
    (destination, original): (&mut Destination, &Destination),
    tags: &mut Vec<String>,
    (stream, clearance): (
        &mut bool,
        &mut Option<crate::clearance::EmissionAuthorization>,
    ),
    facts: &ConnectionFacts,
) -> (StageOutcome, usize) {
    for (at, stage) in stages.request_order().enumerate().skip(from) {
        let mut edit = RequestEdit {
            request,
            body: None,
            destination,
            original,
            tags,
            stream: Some(stream),
            facts,
            clearance: Some(&mut *clearance),
        };
        let outcome = stage.request_headers(&mut edit);
        if outcome != StageOutcome::Continue {
            return (outcome, at);
        }
    }
    (StageOutcome::Continue, 0)
}

/// Runs every stage's final request hook after all ordinary stage edits and
/// immediately before the final gate. Finalizers are short, synchronous and
/// may edit headers, but must not move the destination.
pub(crate) fn run_request_finalizers(
    stages: &Stages,
    request: &mut Request,
    (destination, original): (&mut Destination, &Destination),
    tags: &mut Vec<String>,
    clearance: &mut Option<crate::clearance::EmissionAuthorization>,
    facts: &ConnectionFacts,
) -> StageOutcome {
    for stage in stages.finalizer_order() {
        let before = destination.clone();
        let mut edit = RequestEdit {
            request,
            body: None,
            destination,
            original,
            tags,
            stream: None,
            facts,
            clearance: Some(&mut *clearance),
        };
        let outcome = stage.finalize_request(&mut edit);
        if *destination != before {
            return StageOutcome::Abort(format!(
                "the {} final request hook moved the destination",
                stage.name()
            ));
        }
        if outcome != StageOutcome::Continue {
            return outcome;
        }
    }
    StageOutcome::Continue
}

/// Runs the response headers hooks in order. As [`run_request_headers`];
/// `request_body` is the request body as it was sent (a response headers
/// hook reads it, bn-s57n); `prefix` is the body prefix held for the
/// stages, when one was (bn-175c); `challenge` gets the classify stage's
/// verdict (bn-2iph).
#[allow(
    clippy::too_many_arguments,
    reason = "the working response and its parts are borrowed separately"
)]
pub(crate) fn run_response_headers(
    stages: &Stages,
    from: usize,
    request: &Request,
    response: &mut Response,
    tags: &mut Vec<String>,
    stream: &mut bool,
    (facts, destination, request_body, provenance): (
        &ConnectionFacts,
        Option<&Destination>,
        SentBody<'_>,
        teapot_core::flow::Provenance,
    ),
    (prefix, challenge): (
        Option<&[u8]>,
        &mut Option<teapot_core::challenge::Challenge>,
    ),
) -> (StageOutcome, usize) {
    for (at, stage) in stages.response_order().enumerate().skip(from) {
        let mut edit = ResponseEdit {
            request,
            request_body,
            response,
            body: None,
            tags,
            stream: Some(stream),
            facts,
            destination,
            prefix,
            challenge: Some(&mut *challenge),
            provenance,
        };
        let outcome = stage.response_headers(&mut edit);
        if outcome != StageOutcome::Continue {
            return (outcome, at);
        }
    }
    (StageOutcome::Continue, 0)
}

#[cfg(test)]
mod tests {
    use teapot_core::flow::{RequestLine, Timing, WireBytes};
    use time::macros::datetime;

    use super::*;

    fn request(target: &str, host: Option<&str>) -> Request {
        let mut headers = Headers::default();
        if let Some(host) = host {
            headers.push("Host", host);
        }
        Request {
            line: Some(RequestLine {
                method: WireBytes::from("GET"),
                target: WireBytes::from(target),
                version: HttpVersion::Http11,
            }),
            headers,
            body: None,
            trailers: None,
            raw_head: WireBytes::default(),
            anomalies: Vec::new(),
            timing: Timing::starting(datetime!(2026-11-19 12:00 UTC)),
        }
    }

    fn dest(scheme: Scheme, host: &str, port: u16) -> Destination {
        Destination {
            scheme,
            host: host.to_owned(),
            port,
        }
    }

    #[test]
    fn destinations() {
        let facts = ConnectionFacts::default();
        let cases = [
            (
                "http://Example.COM/x",
                None,
                dest(Scheme::Http, "example.com", 80),
            ),
            (
                "https://a.test:8443?q",
                None,
                dest(Scheme::Https, "a.test", 8443),
            ),
            ("http://[::1]:81/", None, dest(Scheme::Http, "::1", 81)),
            (
                "http://[::ffff:192.0.2.1]/",
                None,
                dest(Scheme::Http, "192.0.2.1", 80),
            ),
            (
                "/x",
                Some("h.test:8080"),
                dest(Scheme::Http, "h.test", 8080),
            ),
            (
                "/x",
                Some(" 192.0.2.7 "),
                dest(Scheme::Http, "192.0.2.7", 80),
            ),
        ];
        for (target, host, want) in cases {
            assert_eq!(
                destination_of(&request(target, host), &facts),
                Ok(want),
                "{target}"
            );
        }
        for (target, host, want) in [
            ("/x", None, NoDestination::NoHost),
            ("ftp://a/", None, NoDestination::UnsupportedScheme),
            ("http://a:0/", None, NoDestination::BadPort),
            ("/x", Some("a:"), NoDestination::BadPort),
        ] {
            assert_eq!(
                destination_of(&request(target, host), &facts),
                Err(want),
                "{target}"
            );
        }
        // The name checks refuse these before the port is read.
        for (target, host) in [("/", Some("a b")), ("http://a:70000/", None)] {
            assert!(matches!(
                destination_of(&request(target, host), &facts),
                Err(NoDestination::BadHost(_))
            ));
        }
    }

    #[test]
    fn a_tunnel_names_the_destination() {
        let facts = ConnectionFacts {
            connect_authority: Some(WireBytes::from("app.test:8443")),
            client_tls: Some(teapot_core::flow::TlsFacts {
                version: "TLSv1_3".to_owned(),
                cipher: "x".to_owned(),
                sni: None,
                alpn: None,
            }),
            ..ConnectionFacts::default()
        };
        assert_eq!(
            destination_of(&request("/", Some("app.test")), &facts),
            Ok(dest(Scheme::Https, "app.test", 8443))
        );
    }

    #[test]
    fn plans() {
        let limits = BodyLimits {
            buffer_limit: 10,
            capture_cap: 100,
        };
        let req = request("/", Some("a"));
        assert_eq!(
            request_plan(&Framing::Empty, &req, true, false, &limits),
            BodyPlan::NoBody
        );
        assert_eq!(
            request_plan(&Framing::FixedLength(5), &req, true, false, &limits),
            BodyPlan::Buffer
        );
        assert_eq!(
            request_plan(&Framing::FixedLength(5), &req, false, false, &limits),
            BodyPlan::Stream(StreamReason::NoConsumer)
        );
        assert_eq!(
            request_plan(&Framing::FixedLength(11), &req, true, false, &limits),
            BodyPlan::Stream(StreamReason::DeclaredOverLimit)
        );
        assert_eq!(
            request_plan(&Framing::Chunked, &req, true, true, &limits),
            BodyPlan::Stream(StreamReason::StageAsked)
        );
        let mut expect = req.clone();
        expect.headers.push("Expect", "100-Continue");
        assert_eq!(
            request_plan(&Framing::Chunked, &expect, true, false, &limits),
            BodyPlan::Stream(StreamReason::ExpectContinue)
        );
        if let Some(line) = expect.line.as_mut() {
            line.version = HttpVersion::Http10;
        }
        assert_eq!(
            request_plan(&Framing::FixedLength(5), &expect, true, false, &limits),
            BodyPlan::Buffer,
            "an HTTP/1.0 expectation is ignored"
        );
        let response = Response {
            line: None,
            headers: Headers::from_iter([teapot_core::flow::Header::new(
                "Content-Type",
                "Text/Event-Stream; charset=utf-8",
            )]),
            body: None,
            trailers: None,
            raw_head: WireBytes::default(),
            anomalies: Vec::new(),
            timing: req.timing,
        };
        assert_eq!(
            response_plan(&Framing::UntilClose, &response, true, false, &limits),
            BodyPlan::Stream(StreamReason::EventStream)
        );
    }

    #[test]
    fn close_rules() {
        let mut h = Headers::default();
        assert!(!asks_close(&h, Some(&HttpVersion::Http11)));
        assert!(asks_close(&h, Some(&HttpVersion::Http10)));
        h.push("Connection", "Keep-Alive");
        assert!(!asks_close(&h, Some(&HttpVersion::Http10)));
        h.push("connection", "foo, close");
        assert!(asks_close(&h, Some(&HttpVersion::Http11)));
    }
}
