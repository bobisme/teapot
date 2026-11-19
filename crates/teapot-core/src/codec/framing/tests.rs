//! The framing table: every RFC 9112 6.3 rule and every refusal, for
//! requests and for responses with their request method.

use super::*;
use crate::codec::event::Event;
use crate::codec::head::{Feed, HeadParser, MessageKind};
use crate::codec::limits::Limits;
use crate::flow::AnomalyKind as K;

/// What a row expects.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Want {
    Empty,
    Fixed(u64),
    Chunked,
    Close,
    Tunnel,
    Refuse(K),
}

fn parse_head(kind: MessageKind, bytes: &[u8]) -> Head {
    let mut parser = HeadParser::new(kind, Limits::default());
    match parser.feed(bytes) {
        Feed::Done(done) => match done.event {
            Event::Head(head) => *head,
            other => panic!("not a head: {other:?}"),
        },
        Feed::NeedMore => panic!("head did not end: {}", bytes.escape_ascii()),
    }
}

fn want(framing: &Framing) -> Want {
    match framing {
        Framing::Empty => Want::Empty,
        Framing::FixedLength(n) => Want::Fixed(*n),
        Framing::Chunked => Want::Chunked,
        Framing::UntilClose => Want::Close,
        Framing::Tunnel => Want::Tunnel,
        Framing::Ambiguous(a) => Want::Refuse(a.kind),
    }
}

/// (name, head, expected framing, kinds the decision adds to the head)
type Row = (&'static str, &'static [u8], Want, &'static [K]);

const REQUESTS: &[Row] = &[
    // No body.
    (
        "get, no framing headers",
        b"GET / HTTP/1.1\r\nHost: h\r\n\r\n",
        Want::Empty,
        &[],
    ),
    ("http/1.0 get", b"GET / HTTP/1.0\r\n\r\n", Want::Empty, &[]),
    // Content-Length.
    (
        "content-length",
        b"POST / HTTP/1.1\r\nContent-Length: 5\r\n\r\n",
        Want::Fixed(5),
        &[],
    ),
    (
        "content-length 0",
        b"POST / HTTP/1.1\r\nContent-Length: 0\r\n\r\n",
        Want::Fixed(0),
        &[],
    ),
    (
        "content-length leading zeros",
        b"POST / HTTP/1.1\r\nContent-Length: 007\r\n\r\n",
        Want::Fixed(7),
        &[],
    ),
    (
        "content-length u64 max",
        b"POST / HTTP/1.1\r\nContent-Length: 18446744073709551615\r\n\r\n",
        Want::Fixed(u64::MAX),
        &[],
    ),
    (
        "content-length trailing tab",
        b"POST / HTTP/1.1\r\nContent-Length: 5\t\r\n\r\n",
        Want::Fixed(5),
        &[],
    ),
    (
        "http/1.0 content-length",
        b"POST / HTTP/1.0\r\nContent-Length: 3\r\n\r\n",
        Want::Fixed(3),
        &[],
    ),
    (
        "identical repeat, two lines",
        b"POST / HTTP/1.1\r\nContent-Length: 5\r\nContent-Length: 5\r\n\r\n",
        Want::Fixed(5),
        &[K::RepeatedContentLength],
    ),
    (
        "identical repeat, list",
        b"POST / HTTP/1.1\r\nContent-Length: 5, 5\r\n\r\n",
        Want::Fixed(5),
        &[K::RepeatedContentLength],
    ),
    (
        "differing, two lines",
        b"POST / HTTP/1.1\r\nContent-Length: 5\r\nContent-Length: 6\r\n\r\n",
        Want::Refuse(K::ConflictingContentLength),
        &[K::ConflictingContentLength],
    ),
    (
        "differing, list",
        b"POST / HTTP/1.1\r\nContent-Length: 5, 6\r\n\r\n",
        Want::Refuse(K::ConflictingContentLength),
        &[K::ConflictingContentLength],
    ),
    (
        "non-numeric",
        b"POST / HTTP/1.1\r\nContent-Length: abc\r\n\r\n",
        Want::Refuse(K::InvalidContentLength),
        &[K::InvalidContentLength],
    ),
    (
        "plus sign",
        b"POST / HTTP/1.1\r\nContent-Length: +5\r\n\r\n",
        Want::Refuse(K::InvalidContentLength),
        &[K::InvalidContentLength],
    ),
    (
        "minus sign",
        b"POST / HTTP/1.1\r\nContent-Length: -1\r\n\r\n",
        Want::Refuse(K::InvalidContentLength),
        &[K::InvalidContentLength],
    ),
    (
        "overflow",
        b"POST / HTTP/1.1\r\nContent-Length: 18446744073709551616\r\n\r\n",
        Want::Refuse(K::InvalidContentLength),
        &[K::InvalidContentLength],
    ),
    (
        "hex",
        b"POST / HTTP/1.1\r\nContent-Length: 0x5\r\n\r\n",
        Want::Refuse(K::InvalidContentLength),
        &[K::InvalidContentLength],
    ),
    (
        "empty value",
        b"POST / HTTP/1.1\r\nContent-Length:\r\n\r\n",
        Want::Refuse(K::InvalidContentLength),
        &[K::InvalidContentLength],
    ),
    (
        "two numbers, space",
        b"POST / HTTP/1.1\r\nContent-Length: 5 5\r\n\r\n",
        Want::Refuse(K::InvalidContentLength),
        &[K::InvalidContentLength],
    ),
    (
        "empty list element",
        b"POST / HTTP/1.1\r\nContent-Length: 5,\r\n\r\n",
        Want::Refuse(K::InvalidContentLength),
        &[K::InvalidContentLength],
    ),
    (
        "decimal point",
        b"POST / HTTP/1.1\r\nContent-Length: 5.0\r\n\r\n",
        Want::Refuse(K::InvalidContentLength),
        &[K::InvalidContentLength],
    ),
    // Transfer-Encoding.
    (
        "chunked",
        b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n",
        Want::Chunked,
        &[],
    ),
    (
        "chunked, any case",
        b"POST / HTTP/1.1\r\ntransfer-encoding: ChUnKeD\r\n\r\n",
        Want::Chunked,
        &[],
    ),
    (
        "chunked, empty list elements",
        b"POST / HTTP/1.1\r\nTransfer-Encoding: , chunked,\r\n\r\n",
        Want::Chunked,
        &[],
    ),
    (
        "chunked on a get",
        b"GET / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n",
        Want::Chunked,
        &[],
    ),
    (
        "te then cl",
        b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\nContent-Length: 4\r\n\r\n",
        Want::Refuse(K::ContentLengthWithTransferEncoding),
        &[K::ContentLengthWithTransferEncoding],
    ),
    (
        "cl then te",
        b"POST / HTTP/1.1\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n",
        Want::Refuse(K::ContentLengthWithTransferEncoding),
        &[K::ContentLengthWithTransferEncoding],
    ),
    (
        "chunked not last",
        b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked, gzip\r\n\r\n",
        Want::Refuse(K::UnsupportedTransferEncoding),
        &[K::UnsupportedTransferEncoding],
    ),
    (
        "gzip then chunked (not implemented)",
        b"POST / HTTP/1.1\r\nTransfer-Encoding: gzip, chunked\r\n\r\n",
        Want::Refuse(K::UnsupportedTransferEncoding),
        &[K::UnsupportedTransferEncoding],
    ),
    (
        "chunked twice, list",
        b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked, chunked\r\n\r\n",
        Want::Refuse(K::UnsupportedTransferEncoding),
        &[K::UnsupportedTransferEncoding],
    ),
    (
        "chunked twice, lines",
        b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n\r\n",
        Want::Refuse(K::UnsupportedTransferEncoding),
        &[K::UnsupportedTransferEncoding],
    ),
    (
        "identity",
        b"POST / HTTP/1.1\r\nTransfer-Encoding: identity\r\n\r\n",
        Want::Refuse(K::UnsupportedTransferEncoding),
        &[K::UnsupportedTransferEncoding],
    ),
    (
        "empty te",
        b"POST / HTTP/1.1\r\nTransfer-Encoding:\r\n\r\n",
        Want::Refuse(K::UnsupportedTransferEncoding),
        &[K::UnsupportedTransferEncoding],
    ),
    (
        "xchunked",
        b"POST / HTTP/1.1\r\nTransfer-Encoding: xchunked\r\n\r\n",
        Want::Refuse(K::UnsupportedTransferEncoding),
        &[K::UnsupportedTransferEncoding],
    ),
    (
        "chunked with a parameter",
        b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked;q=1\r\n\r\n",
        Want::Refuse(K::UnsupportedTransferEncoding),
        &[K::UnsupportedTransferEncoding],
    ),
    (
        "chunked then vertical tab",
        b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\x0b\r\n\r\n",
        Want::Refuse(K::UnsupportedTransferEncoding),
        &[K::UnsupportedTransferEncoding],
    ),
    (
        "te in http/1.0",
        b"POST / HTTP/1.0\r\nTransfer-Encoding: chunked\r\n\r\n",
        Want::Refuse(K::TransferEncodingInHttp10),
        &[K::TransferEncodingInHttp10],
    ),
    (
        "te in http/1.0 with cl",
        b"POST / HTTP/1.0\r\nTransfer-Encoding: chunked\r\nContent-Length: 3\r\n\r\n",
        Want::Refuse(K::TransferEncodingInHttp10),
        &[K::TransferEncodingInHttp10],
    ),
    // Header-line oddities a request may not have.
    (
        "te, whitespace before colon",
        b"POST / HTTP/1.1\r\nTransfer-Encoding : chunked\r\n\r\n",
        Want::Refuse(K::WhitespaceBeforeColon),
        &[],
    ),
    (
        "cl, whitespace before colon",
        b"POST / HTTP/1.1\r\nContent-Length\t: 5\r\n\r\n",
        Want::Refuse(K::WhitespaceBeforeColon),
        &[],
    ),
    (
        "other header, whitespace before colon",
        b"GET / HTTP/1.1\r\nHost : h\r\n\r\n",
        Want::Refuse(K::WhitespaceBeforeColon),
        &[],
    ),
    (
        "obsolete folding",
        b"GET / HTTP/1.1\r\nX: a\r\n b\r\n\r\n",
        Want::Refuse(K::ObsoleteLineFolding),
        &[],
    ),
    (
        "missing colon",
        b"GET / HTTP/1.1\r\nHost: h\r\nnocolon\r\n\r\n",
        Want::Refuse(K::MissingColon),
        &[],
    ),
    (
        "bare lf",
        b"GET / HTTP/1.1\nHost: h\n\n",
        Want::Refuse(K::BareLf),
        &[],
    ),
    (
        "lone cr in a value",
        b"GET / HTTP/1.1\r\nX: a\rb\r\n\r\n",
        Want::Refuse(K::InvalidHeaderValueByte),
        &[],
    ),
    (
        "nul in a value",
        b"GET / HTTP/1.1\r\nX: a\x00b\r\n\r\n",
        Want::Refuse(K::InvalidHeaderValueByte),
        &[],
    ),
    (
        "lone cr after another control byte",
        b"GET / HTTP/1.1\r\nX: \x01a\rb\r\n\r\n",
        Want::Refuse(K::InvalidHeaderValueByte),
        &[],
    ),
    (
        "space before first header",
        b"GET / HTTP/1.1\r\n Host: h\r\n\r\n",
        Want::Refuse(K::InvalidHeaderNameByte),
        &[],
    ),
    (
        "vertical tab in a te name",
        b"POST / HTTP/1.1\r\nTransfer-Encoding\x0b: chunked\r\n\r\n",
        Want::Refuse(K::InvalidHeaderNameByte),
        &[],
    ),
    (
        "empty header name",
        b"GET / HTTP/1.1\r\n: v\r\n\r\n",
        Want::Refuse(K::EmptyHeaderName),
        &[],
    ),
    (
        "unreadable start line",
        b"GET /\r\n\r\n",
        Want::Refuse(K::InvalidStartLine),
        &[],
    ),
    (
        "space in target",
        b"GET /a b HTTP/1.1\r\n\r\n",
        Want::Refuse(K::InvalidTargetByte),
        &[],
    ),
    (
        "space in target after utf-8",
        b"GET /\xc3\xa9 b HTTP/1.1\r\n\r\n",
        Want::Refuse(K::InvalidTargetByte),
        &[],
    ),
    // Oddities that do not change where the message ends.
    (
        "utf-8 target",
        b"GET /caf\xc3\xa9 HTTP/1.1\r\n\r\n",
        Want::Empty,
        &[],
    ),
    (
        "leading empty line",
        b"\r\nGET / HTTP/1.1\r\n\r\n",
        Want::Empty,
        &[],
    ),
    (
        "extra spaces in request line",
        b"GET  / HTTP/1.1\r\n\r\n",
        Want::Empty,
        &[],
    ),
    (
        "duplicate host",
        b"GET / HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n",
        Want::Empty,
        &[],
    ),
    (
        "control byte in an unrelated value",
        b"GET / HTTP/1.1\r\nX: a\x01b\r\n\r\n",
        Want::Empty,
        &[],
    ),
    // CONNECT.
    (
        "connect",
        b"CONNECT h:443 HTTP/1.1\r\nHost: h:443\r\n\r\n",
        Want::Empty,
        &[],
    ),
    (
        "connect, content-length 0",
        b"CONNECT h:443 HTTP/1.1\r\nContent-Length: 0\r\n\r\n",
        Want::Fixed(0),
        &[],
    ),
    (
        "connect with content-length",
        b"CONNECT h:443 HTTP/1.1\r\nContent-Length: 5\r\n\r\n",
        Want::Refuse(K::ConnectWithContent),
        &[K::ConnectWithContent],
    ),
    (
        "connect with chunked",
        b"CONNECT h:443 HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n",
        Want::Refuse(K::ConnectWithContent),
        &[K::ConnectWithContent],
    ),
];

/// (name, request method, head, expected framing, kinds added)
type RespRow = (
    &'static str,
    &'static [u8],
    &'static [u8],
    Want,
    &'static [K],
);

const RESPONSES: &[RespRow] = &[
    (
        "content-length",
        b"GET",
        b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n",
        Want::Fixed(5),
        &[],
    ),
    (
        "content-length 0",
        b"GET",
        b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n",
        Want::Fixed(0),
        &[],
    ),
    (
        "no length: until close",
        b"GET",
        b"HTTP/1.1 200 OK\r\n\r\n",
        Want::Close,
        &[],
    ),
    (
        "http/1.0, no length",
        b"GET",
        b"HTTP/1.0 200 OK\r\n\r\n",
        Want::Close,
        &[],
    ),
    (
        "chunked",
        b"GET",
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n",
        Want::Chunked,
        &[],
    ),
    (
        "identical repeat",
        b"GET",
        b"HTTP/1.1 200 OK\r\nContent-Length: 5, 5\r\n\r\n",
        Want::Fixed(5),
        &[K::RepeatedContentLength],
    ),
    (
        "differing lengths",
        b"GET",
        b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Length: 50\r\n\r\n",
        Want::Refuse(K::ConflictingContentLength),
        &[K::ConflictingContentLength],
    ),
    (
        "invalid length",
        b"GET",
        b"HTTP/1.1 200 OK\r\nContent-Length: -5\r\n\r\n",
        Want::Refuse(K::InvalidContentLength),
        &[K::InvalidContentLength],
    ),
    (
        "cl and te",
        b"GET",
        b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n",
        Want::Refuse(K::ContentLengthWithTransferEncoding),
        &[K::ContentLengthWithTransferEncoding],
    ),
    (
        "te not implemented",
        b"GET",
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\n\r\n",
        Want::Refuse(K::UnsupportedTransferEncoding),
        &[K::UnsupportedTransferEncoding],
    ),
    (
        "te in http/1.0",
        b"GET",
        b"HTTP/1.0 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n",
        Want::Refuse(K::TransferEncodingInHttp10),
        &[K::TransferEncodingInHttp10],
    ),
    // No body whatever the headers say.
    (
        "head",
        b"HEAD",
        b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n",
        Want::Empty,
        &[],
    ),
    (
        "head, chunked",
        b"HEAD",
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n",
        Want::Empty,
        &[],
    ),
    (
        "head, conflicting lengths recorded",
        b"HEAD",
        b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Length: 6\r\n\r\n",
        Want::Empty,
        &[K::ConflictingContentLength],
    ),
    (
        "204",
        b"GET",
        b"HTTP/1.1 204 No Content\r\nContent-Length: 5\r\n\r\n",
        Want::Empty,
        &[],
    ),
    (
        "304",
        b"GET",
        b"HTTP/1.1 304 Not Modified\r\nContent-Length: 5\r\n\r\n",
        Want::Empty,
        &[],
    ),
    (
        "100",
        b"POST",
        b"HTTP/1.1 100 Continue\r\n\r\n",
        Want::Empty,
        &[],
    ),
    (
        "103",
        b"GET",
        b"HTTP/1.1 103 Early Hints\r\nLink: </a>\r\n\r\n",
        Want::Empty,
        &[],
    ),
    // Tunnels.
    (
        "101",
        b"GET",
        b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\n",
        Want::Tunnel,
        &[],
    ),
    (
        "101 with a length",
        b"GET",
        b"HTTP/1.1 101 Switching Protocols\r\nContent-Length: 5\r\n\r\n",
        Want::Tunnel,
        &[],
    ),
    (
        "connect 200",
        b"CONNECT",
        b"HTTP/1.1 200 Connection Established\r\n\r\n",
        Want::Tunnel,
        &[],
    ),
    (
        "connect 200 with a length",
        b"CONNECT",
        b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n",
        Want::Tunnel,
        &[],
    ),
    (
        "connect 407",
        b"CONNECT",
        b"HTTP/1.1 407 Proxy Auth\r\nContent-Length: 5\r\n\r\n",
        Want::Fixed(5),
        &[],
    ),
    (
        "lower-case connect is not connect",
        b"connect",
        b"HTTP/1.1 200 OK\r\n\r\n",
        Want::Close,
        &[],
    ),
    // Tolerated in a response.
    (
        "cl, whitespace before colon, used trimmed",
        b"GET",
        b"HTTP/1.1 200 OK\r\nContent-Length : 5\r\n\r\n",
        Want::Fixed(5),
        &[],
    ),
    (
        "te, whitespace before colon, used trimmed",
        b"GET",
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding : chunked\r\n\r\n",
        Want::Chunked,
        &[],
    ),
    (
        "folded te",
        b"GET",
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding:\r\n chunked\r\n\r\n",
        Want::Chunked,
        &[],
    ),
    (
        "folded unrelated header",
        b"GET",
        b"HTTP/1.1 200 OK\r\nX: a\r\n b\r\nContent-Length: 1\r\n\r\n",
        Want::Fixed(1),
        &[],
    ),
    (
        "bare lf",
        b"GET",
        b"HTTP/1.1 200 OK\nContent-Length: 2\n\n",
        Want::Fixed(2),
        &[],
    ),
    (
        "missing colon, unrelated",
        b"GET",
        b"HTTP/1.1 200 OK\r\nnocolon\r\nContent-Length: 2\r\n\r\n",
        Want::Fixed(2),
        &[],
    ),
    // Refused in a response.
    (
        "content-length with no colon",
        b"GET",
        b"HTTP/1.1 200 OK\r\nContent-Length\r\n\r\n",
        Want::Refuse(K::MissingColon),
        &[],
    ),
    (
        "vertical tab in a cl name",
        b"GET",
        b"HTTP/1.1 200 OK\r\nContent-Length\x0b: 5\r\n\r\n",
        Want::Refuse(K::InvalidHeaderNameByte),
        &[],
    ),
    (
        "status 600",
        b"GET",
        b"HTTP/1.1 600 Odd\r\n\r\n",
        Want::Refuse(K::InvalidStartLine),
        &[K::InvalidStartLine],
    ),
    (
        "status 099",
        b"GET",
        b"HTTP/1.1 099 Odd\r\n\r\n",
        Want::Refuse(K::InvalidStartLine),
        &[K::InvalidStartLine],
    ),
    (
        "no status code",
        b"GET",
        b"HTTP/1.1 OK\r\n\r\n",
        Want::Refuse(K::InvalidStartLine),
        &[],
    ),
];

fn check_row(name: &str, head: &Head, decision: &Decision, expected: Want, added: &[K]) {
    assert_eq!(want(&decision.framing), expected, "{name}: framing");
    let kinds: Vec<K> = decision.anomalies.iter().map(|a| a.kind).collect();
    assert_eq!(kinds, added, "{name}: anomalies added");
    for anomaly in &decision.anomalies {
        let offset = anomaly.offset.unwrap_or(u64::MAX);
        assert!(
            offset < head.raw.len() as u64,
            "{name}: offset inside the head"
        );
    }
    if let Framing::Ambiguous(anomaly) = &decision.framing {
        // The two byte-dependent request refusals (a lone CR or NUL in a
        // value, whitespace or a control byte in the target) reuse the
        // scanner's kinds.
        assert!(
            anomaly.kind.breaks_request_framing()
                || matches!(
                    anomaly.kind,
                    K::InvalidHeaderValueByte | K::InvalidTargetByte
                ),
            "{name}: a refusal names a framing-breaking kind"
        );
        let recorded = head.anomalies.contains(anomaly) || decision.anomalies.contains(anomaly);
        assert!(recorded, "{name}: the refusal's anomaly is on the message");
    }
    assert_eq!(
        decision.framing.is_forwardable(),
        !matches!(expected, Want::Refuse(_)),
        "{name}"
    );
}

#[test]
fn request_framing_table() {
    for &(name, bytes, expected, added) in REQUESTS {
        let head = parse_head(MessageKind::Request, bytes);
        let decision = decide_request(&head);
        check_row(name, &head, &decision, expected, added);
    }
}

#[test]
fn response_framing_table() {
    for &(name, method, bytes, expected, added) in RESPONSES {
        let head = parse_head(MessageKind::Response, bytes);
        let decision = decide_response(&head, method);
        check_row(name, &head, &decision, expected, added);
    }
}

#[test]
fn response_refusals_name_framing_breaking_kinds_only() {
    // A response refusal comes from `breaks_framing`, or from a disguised
    // framing header or a status outside 100..=599.
    for &(name, method, bytes, expected, _) in RESPONSES {
        let head = parse_head(MessageKind::Response, bytes);
        if let Framing::Ambiguous(a) = decide_response(&head, method).framing {
            assert!(
                a.kind.breaks_framing()
                    || matches!(a.kind, K::MissingColon | K::InvalidHeaderNameByte),
                "{name}: {expected:?}"
            );
        }
    }
}

#[test]
fn a_head_of_the_wrong_kind_is_refused() {
    let response = parse_head(MessageKind::Response, b"HTTP/1.1 200 OK\r\n\r\n");
    assert_eq!(
        want(&decide_request(&response).framing),
        Want::Refuse(K::InvalidStartLine)
    );
    let request = parse_head(MessageKind::Request, b"GET / HTTP/1.1\r\n\r\n");
    assert_eq!(
        want(&decide_response(&request, b"GET").framing),
        Want::Refuse(K::InvalidStartLine)
    );
}

#[test]
fn added_anomalies_point_at_their_header_line() {
    let bytes = b"\r\nPOST / HTTP/1.1\r\nX: a\r\nContent-Length: 5\r\nContent-Length: 6\r\n\r\n";
    let head = parse_head(MessageKind::Request, bytes);
    let decision = decide_request(&head);
    let Framing::Ambiguous(anomaly) = &decision.framing else {
        panic!("not refused");
    };
    assert_eq!((anomaly.header, anomaly.offset), (Some(2), Some(44)));
    assert_eq!(&bytes[44..61], b"Content-Length: 6");

    let folded = b"HTTP/1.1 200 OK\r\nX: a\r\n b\r\nContent-Length: 1, 1\r\n\r\n";
    let head = parse_head(MessageKind::Response, folded);
    let decision = decide_response(&head, b"GET");
    assert_eq!(decision.anomalies[0].offset, Some(27));
    assert_eq!(&folded[27..41], b"Content-Length");
}

#[test]
fn framing_predicates() {
    assert!(Framing::Chunked.allows_next_message());
    assert!(Framing::FixedLength(3).allows_next_message());
    assert!(Framing::Empty.allows_next_message());
    assert!(!Framing::UntilClose.allows_next_message());
    assert!(!Framing::Tunnel.allows_next_message());
    let refused = Framing::Ambiguous(Anomaly::new(K::InvalidContentLength));
    assert!(!refused.allows_next_message());
    assert_eq!(
        refused.ambiguity().map(|a| a.kind),
        Some(K::InvalidContentLength)
    );
    assert!(Framing::Tunnel.ambiguity().is_none());
}

#[test]
fn every_new_framing_kind_breaks_framing_and_extensions_do_not() {
    for kind in [
        K::TransferEncodingInHttp10,
        K::ConnectWithContent,
        K::InvalidChunkExtension,
        K::ChunkExtensionTooLong,
        K::MissingChunkCrlf,
        K::TrailersTooLarge,
    ] {
        assert!(kind.breaks_framing(), "{kind}");
        assert!(kind.breaks_request_framing(), "{kind}");
    }
    assert!(!K::ChunkExtension.breaks_framing());
    assert!(!K::RepeatedContentLength.breaks_request_framing());
    for kind in [
        K::WhitespaceBeforeColon,
        K::ObsoleteLineFolding,
        K::BareLf,
        K::MissingColon,
    ] {
        assert!(
            !kind.breaks_framing() && kind.breaks_request_framing(),
            "{kind}"
        );
    }
}
