//! Corpus of well-formed and odd heads (bn-136).
//!
//! Each case is a file under `heads/` holding one head exactly as it would
//! arrive (the files double as fuzz seeds, bn-24k), and a row here with
//! what the head parser must report: which parser produced it, the start
//! line, the headers, and every anomaly with its byte offset. Offsets were
//! worked out from the bytes, not copied from the parser's output.
//!
//! Every case is also checked for exact retention: the head's `raw` equals
//! the file, the bytes after it come back as leftover, and feeding it one
//! byte at a time gives the same result.

mod bodies;

use teapot_core::codec::event::Event;
use teapot_core::codec::head::{
    Feed, Head, HeadParser, MessageKind, ParsedBy, Refusal, StartLine, TargetForm,
};
use teapot_core::codec::limits::Limits;
use teapot_core::flow::AnomalyKind as K;

use MessageKind::{Request as Req, Response as Resp};

const H: ParsedBy = ParsedBy::Httparse;

const fn s(refusal: Refusal) -> ParsedBy {
    ParsedBy::Scanner(refusal)
}

enum Start {
    Req(&'static [u8], &'static [u8], &'static [u8], TargetForm),
    Resp(&'static [u8], u16, &'static [u8]),
    Unparsed,
}

type Pair<'a> = (&'a [u8], &'a [u8]);

struct Case {
    name: &'static str,
    bytes: &'static [u8],
    kind: MessageKind,
    parsed_by: ParsedBy,
    start: Start,
    /// Expected headers; `None` skips the check (cases about the start line).
    headers: Option<&'static [Pair<'static>]>,
    /// (kind, offset, header index)
    anomalies: &'static [(K, u64, Option<u32>)],
}

macro_rules! file {
    ($name:literal) => {
        ($name, include_bytes!(concat!("heads/", $name, ".http")))
    };
}

use TargetForm::{Absolute, Asterisk, Authority, Origin};

fn cases() -> Vec<Case> {
    let case = |(name, bytes): (&'static str, &'static [u8]),
                kind,
                parsed_by,
                start,
                headers,
                anomalies| Case {
        name,
        bytes,
        kind,
        parsed_by,
        start,
        headers,
        anomalies,
    };
    vec![
        // Well-formed.
        case(
            file!("req_get_simple"),
            Req,
            H,
            Start::Req(b"GET", b"/index.html?q=1", b"HTTP/1.1", Origin),
            Some(&[
                (b"Host", b"example.com"),
                (b"User-Agent", b"t"),
                (b"Accept", b"*/*"),
            ]),
            &[],
        ),
        case(
            file!("req_proxy_form"),
            Req,
            H,
            Start::Req(b"POST", b"http://example.com/api", b"HTTP/1.1", Absolute),
            Some(&[
                (b"Host", b"example.com"),
                (b"Content-Length", b"2"),
                (b"Proxy-Authorization", b"Basic eDp5"),
            ]),
            &[],
        ),
        case(
            file!("req_connect"),
            Req,
            H,
            Start::Req(b"CONNECT", b"example.com:443", b"HTTP/1.1", Authority),
            Some(&[(b"Host", b"example.com:443")]),
            &[],
        ),
        case(
            file!("req_options_asterisk"),
            Req,
            H,
            Start::Req(b"OPTIONS", b"*", b"HTTP/1.1", Asterisk),
            Some(&[(b"Host", b"h")]),
            &[],
        ),
        case(
            file!("req_http10_no_headers"),
            Req,
            H,
            Start::Req(b"GET", b"/", b"HTTP/1.0", Origin),
            Some(&[]),
            &[],
        ),
        case(
            file!("req_duplicate_content_length"),
            Req,
            H,
            Start::Req(b"POST", b"/", b"HTTP/1.1", Origin),
            Some(&[(b"Content-Length", b"1"), (b"Content-Length", b"2")]),
            // Content-Length repeats are bn-3gj's framing anomalies.
            &[],
        ),
        case(
            file!("req_utf8_target"),
            Req,
            H,
            Start::Req(b"GET", b"/caf\xc3\xa9", b"HTTP/1.1", Origin),
            Some(&[]),
            &[(K::InvalidTargetByte, 8, None)],
        ),
        case(
            file!("resp_ok"),
            Resp,
            H,
            Start::Resp(b"HTTP/1.1", 200, b"OK"),
            Some(&[(b"Content-Type", b"text/html"), (b"Content-Length", b"0")]),
            &[],
        ),
        case(
            file!("resp_no_reason"),
            Resp,
            H,
            Start::Resp(b"HTTP/1.1", 204, b""),
            Some(&[]),
            &[],
        ),
        case(
            file!("resp_obs_text_value"),
            Resp,
            H,
            Start::Resp(b"HTTP/1.1", 200, b"OK"),
            Some(&[(b"X", b"caf\xe9")]),
            &[],
        ),
        case(
            file!("resp_reason_obs_text"),
            Resp,
            H,
            Start::Resp(b"HTTP/1.1", 200, b"\xc3\x9c"),
            Some(&[]),
            &[],
        ),
        // Line endings.
        case(
            file!("req_bare_lf"),
            Req,
            H,
            Start::Req(b"GET", b"/", b"HTTP/1.1", Origin),
            Some(&[(b"Host", b"h")]),
            &[
                (K::BareLf, 14, None),
                (K::BareLf, 22, Some(0)),
                (K::BareLf, 23, None),
            ],
        ),
        case(
            file!("req_mixed_endings"),
            Req,
            H,
            Start::Req(b"GET", b"/", b"HTTP/1.1", Origin),
            Some(&[(b"Host", b"h"), (b"X", b"y")]),
            &[(K::BareLf, 23, Some(0))],
        ),
        case(
            file!("req_leading_crlf"),
            Req,
            H,
            Start::Req(b"GET", b"/", b"HTTP/1.1", Origin),
            Some(&[(b"Host", b"h")]),
            &[(K::LeadingEmptyLine, 0, None)],
        ),
        case(
            file!("req_lone_cr_in_value"),
            Req,
            s(Refusal::HeaderValue),
            Start::Req(b"GET", b"/", b"HTTP/1.1", Origin),
            Some(&[(b"X", b"a\rb")]),
            &[(K::InvalidHeaderValueByte, 20, Some(0))],
        ),
        // Header lines.
        case(
            file!("req_ws_before_colon"),
            Req,
            s(Refusal::HeaderName),
            Start::Req(b"GET", b"/", b"HTTP/1.1", Origin),
            Some(&[(b"Host", b"h")]),
            &[(K::WhitespaceBeforeColon, 20, Some(0))],
        ),
        case(
            file!("req_te_ws_before_colon"),
            Req,
            s(Refusal::HeaderName),
            Start::Req(b"POST", b"/", b"HTTP/1.1", Origin),
            Some(&[
                (b"Host", b"h"),
                (b"Transfer-Encoding", b"chunked"),
                (b"Content-Length", b"4"),
            ]),
            &[(K::WhitespaceBeforeColon, 43, Some(1))],
        ),
        case(
            file!("resp_ws_before_colon"),
            Resp,
            H,
            Start::Resp(b"HTTP/1.1", 200, b"OK"),
            Some(&[(b"Content-Type", b"text/plain")]),
            &[(K::WhitespaceBeforeColon, 29, Some(0))],
        ),
        case(
            file!("req_obs_fold"),
            Req,
            s(Refusal::HeaderName),
            Start::Req(b"GET", b"/", b"HTTP/1.1", Origin),
            Some(&[(b"X-Folded", b"a\r\n b")]),
            &[(K::ObsoleteLineFolding, 29, Some(0))],
        ),
        case(
            file!("resp_obs_fold"),
            Resp,
            H,
            Start::Resp(b"HTTP/1.1", 200, b"OK"),
            Some(&[(b"X-Folded", b"a\r\n b\r\n\tc"), (b"Y", b"z")]),
            &[
                (K::ObsoleteLineFolding, 30, Some(0)),
                (K::ObsoleteLineFolding, 34, Some(0)),
            ],
        ),
        case(
            file!("req_space_before_first_header"),
            Req,
            s(Refusal::HeaderName),
            Start::Req(b"GET", b"/", b"HTTP/1.1", Origin),
            Some(&[(b" Host", b"h")]),
            &[(K::InvalidHeaderNameByte, 16, Some(0))],
        ),
        case(
            file!("req_invalid_name_byte"),
            Req,
            s(Refusal::HeaderName),
            Start::Req(b"GET", b"/", b"HTTP/1.1", Origin),
            Some(&[(b"X(a)", b"1")]),
            &[(K::InvalidHeaderNameByte, 17, Some(0))],
        ),
        case(
            file!("req_nul_in_value"),
            Req,
            s(Refusal::HeaderValue),
            Start::Req(b"GET", b"/", b"HTTP/1.1", Origin),
            Some(&[(b"X", b"a\x00b")]),
            &[(K::InvalidHeaderValueByte, 20, Some(0))],
        ),
        case(
            file!("req_missing_colon"),
            Req,
            s(Refusal::HeaderName),
            Start::Req(b"GET", b"/", b"HTTP/1.1", Origin),
            Some(&[(b"Host", b"h"), (b"nocolon", b"")]),
            &[(K::MissingColon, 25, Some(1))],
        ),
        case(
            file!("req_empty_name"),
            Req,
            s(Refusal::HeaderName),
            Start::Req(b"GET", b"/", b"HTTP/1.1", Origin),
            Some(&[(b"", b"v")]),
            &[(K::EmptyHeaderName, 16, Some(0))],
        ),
        case(
            file!("req_duplicate_host"),
            Req,
            H,
            Start::Req(b"GET", b"/", b"HTTP/1.1", Origin),
            Some(&[(b"Host", b"a"), (b"host", b"b")]),
            &[(K::DuplicateHeader, 25, Some(1))],
        ),
        case(
            file!("resp_extra_spaces"),
            Resp,
            H,
            Start::Resp(b"HTTP/1.1", 404, b"Not Found"),
            // Set-Cookie is a list field: repeats are normal.
            Some(&[(b"Set-Cookie", b"a=1"), (b"Set-Cookie", b"b=2")]),
            &[(K::StartLineWhitespace, 8, None)],
        ),
        // Start lines.
        case(
            file!("req_multiple_spaces"),
            Req,
            H,
            Start::Req(b"GET", b"/", b"HTTP/1.1", Origin),
            None,
            &[(K::StartLineWhitespace, 3, None)],
        ),
        case(
            file!("req_tab_delimiter"),
            Req,
            s(Refusal::Token),
            Start::Req(b"GET", b"/", b"HTTP/1.1", Origin),
            None,
            &[(K::StartLineWhitespace, 3, None)],
        ),
        case(
            file!("req_space_in_target"),
            Req,
            s(Refusal::Version),
            Start::Req(b"GET", b"/a b", b"HTTP/1.1", Origin),
            None,
            &[(K::InvalidTargetByte, 6, None)],
        ),
        case(
            file!("req_http09"),
            Req,
            s(Refusal::Token),
            Start::Unparsed,
            Some(&[]),
            &[(K::InvalidStartLine, 0, None)],
        ),
        case(
            file!("req_lowercase_version"),
            Req,
            s(Refusal::Version),
            Start::Req(b"GET", b"/", b"http/1.1", Origin),
            None,
            &[(K::InvalidStartLine, 6, None)],
        ),
        case(
            file!("req_h2_preface"),
            Req,
            s(Refusal::Version),
            Start::Req(b"PRI", b"*", b"HTTP/2.0", Asterisk),
            None,
            &[
                (K::TargetFormMismatch, 4, None),
                (K::InvalidStartLine, 6, None),
            ],
        ),
        case(
            file!("req_connect_origin_form"),
            Req,
            H,
            Start::Req(b"CONNECT", b"/", b"HTTP/1.1", Origin),
            None,
            &[(K::TargetFormMismatch, 8, None)],
        ),
        case(
            file!("req_get_authority_form"),
            Req,
            H,
            Start::Req(b"GET", b"example.com:80", b"HTTP/1.1", Authority),
            None,
            &[(K::TargetFormMismatch, 4, None)],
        ),
        case(
            file!("req_invalid_utf8_target"),
            Req,
            s(Refusal::Token),
            Start::Req(b"GET", b"/\xff", b"HTTP/1.1", Origin),
            None,
            &[(K::InvalidTargetByte, 5, None)],
        ),
        case(
            file!("resp_two_digit_status"),
            Resp,
            s(Refusal::Status),
            Start::Resp(b"HTTP/1.1", 20, b"OK"),
            None,
            &[(K::InvalidStartLine, 9, None)],
        ),
        case(
            file!("resp_icy"),
            Resp,
            s(Refusal::Version),
            Start::Resp(b"ICY", 200, b"OK"),
            None,
            &[(K::InvalidStartLine, 0, None)],
        ),
        case(
            file!("resp_reason_ctl"),
            Resp,
            s(Refusal::Status),
            Start::Resp(b"HTTP/1.1", 200, b"O\x01K"),
            None,
            &[(K::InvalidReasonByte, 14, None)],
        ),
        case(
            file!("resp_no_status_code"),
            Resp,
            s(Refusal::Status),
            Start::Unparsed,
            Some(&[]),
            &[(K::InvalidStartLine, 9, None)],
        ),
    ]
}

/// Feeds `input` in chunks of `chunk` bytes; returns the head and the bytes
/// after it.
fn parse(kind: MessageKind, input: &[u8], chunk: usize) -> Option<(Head, Vec<u8>)> {
    let mut parser = HeadParser::new(kind, Limits::default());
    let mut chunks = input.chunks(chunk.max(1));
    while let Some(piece) = chunks.next() {
        if let Feed::Done(done) = parser.feed(piece) {
            let Event::Head(head) = done.event else {
                return None;
            };
            let mut after = done.leftover;
            after.extend(chunks.flatten());
            return Some((*head, after));
        }
    }
    None
}

fn check_start(name: &str, start: &StartLine, expected: &Start) {
    match (start, expected) {
        (StartLine::Request { line, form }, Start::Req(method, target, version, want_form)) => {
            assert_eq!(line.method.as_bytes(), *method, "{name}: method");
            assert_eq!(line.target.as_bytes(), *target, "{name}: target");
            assert_eq!(line.version.as_bytes(), *version, "{name}: version");
            assert_eq!(form, want_form, "{name}: form");
        }
        (StartLine::Response { line }, Start::Resp(version, status, reason)) => {
            assert_eq!(line.version.as_bytes(), *version, "{name}: version");
            assert_eq!(line.status, *status, "{name}: status");
            assert_eq!(line.reason.as_bytes(), *reason, "{name}: reason");
        }
        (StartLine::Unparsed, Start::Unparsed) => {}
        (got, _) => panic!("{name}: unexpected start line {got:?}"),
    }
}

#[test]
fn corpus_heads_parse_with_the_expected_anomalies() {
    let cases = cases();
    let on_disk = std::fs::read_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/corpus/heads"))
        .map_or(0, Iterator::count);
    assert_eq!(on_disk, cases.len(), "every corpus file has a row");

    for case in &cases {
        let name = case.name;
        let body = b"BODY\r\n\r\nGET / HTTP/1.1\r\n\r\n";
        let mut input = case.bytes.to_vec();
        input.extend_from_slice(body);
        let Some((head, after)) = parse(case.kind, &input, input.len()) else {
            panic!("{name}: no head");
        };

        assert_eq!(head.raw, case.bytes, "{name}: raw bytes retained exactly");
        assert_eq!(after, body, "{name}: bytes after the head handed back");
        assert_eq!(head.parsed_by, case.parsed_by, "{name}: parser");
        check_start(name, &head.start, &case.start);
        if let Some(headers) = case.headers {
            let got: Vec<Pair> = head.headers.iter().map(|h| (h.name(), h.value())).collect();
            assert_eq!(got, headers, "{name}: headers");
        }
        let anomalies: Vec<(K, u64, Option<u32>)> = head
            .anomalies
            .iter()
            .map(|a| (a.kind, a.offset.unwrap_or(u64::MAX), a.header))
            .collect();
        assert_eq!(anomalies, case.anomalies, "{name}: anomalies");

        let byte_at_a_time = parse(case.kind, &input, 1);
        assert_eq!(
            byte_at_a_time,
            Some((head, after)),
            "{name}: split at every byte"
        );
    }
}
