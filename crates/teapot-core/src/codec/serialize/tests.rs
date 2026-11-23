use proptest::prelude::*;

use super::*;
use crate::codec::event::Event;
use crate::codec::head::{Feed, Head, HeadParser};
use crate::codec::limits::Limits;
use crate::flow::{Header, WireBytes};

fn parse(kind: MessageKind, raw: &[u8]) -> Head {
    let mut parser = HeadParser::new(kind, Limits::default());
    let Feed::Done(done) = parser.feed(raw) else {
        panic!("head did not end: {}", raw.escape_ascii());
    };
    match done.event {
        Event::Head(head) => *head,
        other => panic!("not a head: {other:?}"),
    }
}

const fn fwd(next_hop: NextHop, persistence: Persistence, framing: OutFraming) -> Forwarding {
    Forwarding {
        next_hop,
        persistence,
        framing,
    }
}

const NO_BODY: OutFraming = OutFraming::NoBody {
    advertised_length: None,
};
const ORIGIN: Forwarding = fwd(NextHop::Origin, Persistence::KeepAlive, NO_BODY);

fn write(head: &Head, forwarding: &Forwarding) -> Result<Vec<u8>, ForwardError> {
    let message = Message::of_head(head)?;
    let mut out = Vec::new();
    let written = write_head(&message, forwarding, &mut out)?;
    assert_eq!(written.bytes, out.len());
    Ok(out)
}

fn forward(
    kind: MessageKind,
    raw: &[u8],
    forwarding: &Forwarding,
) -> Result<Vec<u8>, ForwardError> {
    write(&parse(kind, raw), forwarding)
}

fn req(raw: &[u8], forwarding: &Forwarding) -> Vec<u8> {
    forward(MessageKind::Request, raw, forwarding).unwrap_or_else(|e| panic!("{e}"))
}

fn resp(raw: &[u8], forwarding: &Forwarding) -> Vec<u8> {
    forward(MessageKind::Response, raw, forwarding).unwrap_or_else(|e| panic!("{e}"))
}

fn text(bytes: &[u8]) -> String {
    bytes.escape_ascii().to_string()
}

/// The framing a well-formed head declares, for round trips.
fn declared_framing(head: &Head) -> OutFraming {
    if head.headers.contains(b"transfer-encoding") {
        return OutFraming::Chunked;
    }
    head.headers
        .get(b"content-length")
        .and_then(|v| std::str::from_utf8(v).ok()?.parse().ok())
        .map_or(NO_BODY, OutFraming::Length)
}

fn corpus() -> Vec<(String, Vec<u8>)> {
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/corpus/heads");
    let mut files: Vec<_> = std::fs::read_dir(dir).map_or_else(
        |_| Vec::new(),
        |entries| entries.filter_map(Result::ok).map(|e| e.path()).collect(),
    );
    files.sort();
    assert!(files.len() > 30, "corpus not found at {dir}");
    files
        .into_iter()
        .map(|path| {
            let name = path
                .file_name()
                .map_or_else(String::new, |n| n.to_string_lossy().into_owned());
            (name, std::fs::read(&path).unwrap_or_default())
        })
        .collect()
}

/// Every corpus head: well-formed heads (no anomaly) round-trip to the same
/// start line and headers, and to the same bytes when nothing hop-by-hop
/// had to change. Odd heads are either refused or written so that the
/// written head parses with no anomaly at all.
#[test]
fn corpus_round_trip() {
    let mut round_tripped = 0;
    for (name, raw) in corpus() {
        let kind = if name.starts_with("resp_") {
            MessageKind::Response
        } else {
            MessageKind::Request
        };
        let head = parse(kind, &raw);
        let absolute = head.start.target_form() == Some(TargetForm::Absolute);
        let next_hop = if absolute {
            NextHop::Proxy
        } else {
            NextHop::Origin
        };
        let forwarding = fwd(next_hop, Persistence::KeepAlive, declared_framing(&head));
        let result = write(&head, &forwarding);
        if head.anomalies.is_empty() {
            let out = result.unwrap_or_else(|e| panic!("{name}: {e}"));
            let again = parse(kind, &out);
            assert!(again.anomalies.is_empty(), "{name}: {:?}", again.anomalies);
            assert_eq!(again.start, head.start, "{name}");
            let mut expected = head.headers.clone();
            expected.remove_all(b"proxy-authorization");
            match forwarding.framing {
                OutFraming::Length(n) => expected.set(b"content-length", n.to_string()),
                OutFraming::Chunked => expected.set(b"transfer-encoding", "chunked"),
                _ => {}
            }
            let http10 = matches!(&head.start, StartLine::Request { line, .. } if line.version == HttpVersion::Http10);
            if http10 && !expected.contains(b"connection") {
                expected.push("Connection", "keep-alive");
            }
            assert_eq!(again.headers, expected, "{name}");
            // An empty reason phrase is written after its required SP.
            let empty_reason = head
                .start
                .status_line()
                .is_some_and(|l| l.reason.as_bytes().is_empty());
            if expected == head.headers && !empty_reason {
                assert_eq!(text(&out), text(&raw), "{name}: bytes");
            }
            round_tripped += 1;
        } else if let Ok(out) = result {
            let again = parse(kind, &out);
            assert!(
                again.anomalies.iter().all(|a| !matches!(
                    a.kind,
                    AnomalyKind::BareLf
                        | AnomalyKind::WhitespaceBeforeColon
                        | AnomalyKind::ObsoleteLineFolding
                        | AnomalyKind::MissingColon
                        | AnomalyKind::EmptyHeaderName
                        | AnomalyKind::InvalidHeaderNameByte
                        | AnomalyKind::StartLineWhitespace
                        | AnomalyKind::LeadingEmptyLine
                )),
                "{name}: {:?}",
                again.anomalies
            );
        }
    }
    assert!(round_tripped >= 8, "only {round_tripped} well-formed heads");
}

#[test]
fn order_casing_and_duplicates_are_kept_byte_for_byte() {
    let raw = b"GET /a?b HTTP/1.1\r\nhOsT: x\r\nset-cookie: 1\r\nX-B: \r\nSet-Cookie: 2\r\nx-a: \xff\x01\tz\r\nSET-COOKIE: 3\r\n\r\n";
    assert_eq!(text(&req(raw, &ORIGIN)), text(raw));
    let resp_raw =
        b"HTTP/1.1 404 Not  Found\r\nSet-Cookie: a\r\nset-cookie: b\r\nContent-Length: 0\r\n\r\n";
    let framing = fwd(
        NextHop::Origin,
        Persistence::KeepAlive,
        OutFraming::Length(0),
    );
    assert_eq!(text(&resp(resp_raw, &framing)), text(resp_raw));
}

#[test]
fn proxy_authorization_never_reaches_the_next_hop() {
    for hop in [NextHop::Origin, NextHop::Proxy] {
        let raw = b"GET http://h/ HTTP/1.1\r\nProxy-Authorization: Basic eDp5\r\nHost: h\r\nPROXY-AUTHORIZATION: again\r\n\r\n";
        let out = req(raw, &fwd(hop, Persistence::KeepAlive, NO_BODY));
        assert!(
            !text(&out)
                .to_ascii_lowercase()
                .contains("proxy-authorization"),
            "{}",
            text(&out)
        );
    }
    let raw = b"HTTP/1.1 407 Auth\r\nProxy-Authenticate: Basic\r\nProxy-Authentication-Info: x\r\nX: y\r\n\r\n";
    assert_eq!(
        text(&resp(raw, &ORIGIN)),
        "HTTP/1.1 407 Auth\\r\\nX: y\\r\\n\\r\\n"
    );
}

#[test]
fn hop_by_hop_headers_are_removed_and_connection_written_back() {
    let raw = b"GET / HTTP/1.1\r\nHost: h\r\nConnection: keep-alive, X-Secret,  Host\r\nKeep-Alive: 5\r\nTE: trailers\r\nProxy-Connection: keep-alive\r\nUpgrade: websocket\r\nX-Secret: s\r\nx-secret: t\r\nAccept: */*\r\n\r\n";
    // Connection written where it was, in its casing; Host survives being
    // named in Connection.
    assert_eq!(
        text(&req(raw, &ORIGIN)),
        "GET / HTTP/1.1\\r\\nHost: h\\r\\nConnection: keep-alive\\r\\nAccept: */*\\r\\n\\r\\n"
    );
    let close = fwd(NextHop::Origin, Persistence::Close, NO_BODY);
    assert!(text(&req(raw, &close)).contains("Connection: close\\r\\nAccept"));

    // No Connection on HTTP/1.1 keep-alive: nothing written; HTTP/1.0 and
    // close: written at the end.
    let plain = b"GET / HTTP/1.1\r\nHost: h\r\n\r\n";
    assert_eq!(text(&req(plain, &ORIGIN)), text(plain));
    assert_eq!(
        text(&req(b"GET / HTTP/1.0\r\nHost: h\r\n\r\n", &ORIGIN)),
        "GET / HTTP/1.0\\r\\nHost: h\\r\\nConnection: keep-alive\\r\\n\\r\\n"
    );
    assert_eq!(
        text(&req(plain, &close)),
        "GET / HTTP/1.1\\r\\nHost: h\\r\\nConnection: close\\r\\n\\r\\n"
    );

    // bn-1mko: an HTTP/1.1 response to an HTTP/1.0 client that stays open
    // says so, with or without a Connection header of its own; a
    // Connection header it had is replaced, not repeated.
    let announced = fwd(NextHop::Origin, Persistence::AnnouncedKeepAlive, NO_BODY);
    assert_eq!(
        text(&resp(
            b"HTTP/1.1 204 No Content\r\nX: y\r\n\r\n",
            &announced
        )),
        "HTTP/1.1 204 No Content\\r\\nX: y\\r\\nConnection: keep-alive\\r\\n\\r\\n"
    );
    assert_eq!(
        text(&resp(
            b"HTTP/1.1 204 No Content\r\nConnection: close\r\nX: y\r\n\r\n",
            &announced
        )),
        "HTTP/1.1 204 No Content\\r\\nConnection: keep-alive\\r\\nX: y\\r\\n\\r\\n"
    );
}

#[test]
fn upgrade_is_kept_only_when_relayed() {
    let raw = b"GET /ws HTTP/1.1\r\nHost: h\r\nconnection: keep-alive, Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: k\r\n\r\n";
    let relay = fwd(NextHop::Origin, Persistence::Upgrade, NO_BODY);
    assert_eq!(
        text(&req(raw, &relay)),
        "GET /ws HTTP/1.1\\r\\nHost: h\\r\\nconnection: Upgrade\\r\\nUpgrade: websocket\\r\\nSec-WebSocket-Key: k\\r\\n\\r\\n"
    );
    let not = req(raw, &ORIGIN);
    assert!(!text(&not).contains("Upgrade"), "{}", text(&not));
    let switching =
        b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n";
    assert_eq!(text(&resp(switching, &relay)), text(switching));
    let folded = b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: web\r\n socket\r\nConnection: Upgrade\r\n\r\n";
    assert_eq!(
        text(&resp(folded, &relay)),
        "HTTP/1.1 101 Switching Protocols\\r\\nUpgrade: web socket\\r\\nConnection: Upgrade\\r\\n\\r\\n"
    );
    assert_eq!(
        forward(
            MessageKind::Request,
            b"GET / HTTP/1.1\r\nHost: h\r\n\r\n",
            &relay
        ),
        Err(ForwardError::UpgradeWithoutHeader)
    );
}

#[test]
fn target_forms() {
    type Case = (
        &'static [u8],
        Forwarding,
        Result<&'static str, ForwardError>,
    );
    let proxy = fwd(NextHop::Proxy, Persistence::KeepAlive, NO_BODY);
    let cases: &[Case] = &[
        // Proxy-form to origin-form; Host from the target, in place.
        (
            b"GET http://example.com:8080/a/b?c=d HTTP/1.1\r\nHost: evil.test\r\nX: 1\r\nhost: dup\r\n\r\n",
            ORIGIN,
            Ok("GET /a/b?c=d HTTP/1.1\r\nHost: example.com:8080\r\nX: 1\r\n\r\n"),
        ),
        // Empty path; userinfo dropped; Host added first when missing.
        (
            b"GET https://u:p@h.test?q HTTP/1.1\r\nX: 1\r\n\r\n",
            ORIGIN,
            Ok("GET /?q HTTP/1.1\r\nHost: h.test\r\nX: 1\r\n\r\n"),
        ),
        (b"OPTIONS http://h HTTP/1.1\r\n\r\n", ORIGIN, Ok("OPTIONS * HTTP/1.1\r\nHost: h\r\n\r\n")),
        (b"OPTIONS http://h/ HTTP/1.1\r\n\r\n", ORIGIN, Ok("OPTIONS / HTTP/1.1\r\nHost: h\r\n\r\n")),
        // Kept absolute for an upstream proxy, Host still from the target.
        (
            b"GET http://h/x HTTP/1.1\r\nHost: other\r\n\r\n",
            proxy,
            Ok("GET http://h/x HTTP/1.1\r\nHost: h\r\n\r\n"),
        ),
        // CONNECT and * are kept for either hop.
        (
            b"CONNECT h:443 HTTP/1.1\r\nHost: h:443\r\n\r\n",
            proxy,
            Ok("CONNECT h:443 HTTP/1.1\r\nHost: h:443\r\n\r\n"),
        ),
        (
            b"CONNECT [::1]:443 HTTP/1.1\r\n\r\n",
            ORIGIN,
            Ok("CONNECT [::1]:443 HTTP/1.1\r\n\r\n"),
        ),
        (b"OPTIONS * HTTP/1.1\r\nHost: h\r\n\r\n", proxy, Ok("OPTIONS * HTTP/1.1\r\nHost: h\r\n\r\n")),
        (b"GET / HTTP/1.1\r\n\r\n", ORIGIN, Ok("GET / HTTP/1.1\r\n\r\n")),
        (b"GET / HTTP/1.1\r\n\r\n", proxy, Err(ForwardError::OriginFormToProxy)),
        (b"GET http:///x HTTP/1.1\r\n\r\n", ORIGIN, Err(ForwardError::TargetWithoutHost)),
        (b"GET http://u@/x HTTP/1.1\r\n\r\n", ORIGIN, Err(ForwardError::TargetWithoutHost)),
        (b"GET urn:x HTTP/1.1\r\n\r\n", ORIGIN, Err(ForwardError::TargetNotRewritable)),
    ];
    for (raw, forwarding, expected) in cases {
        let got = forward(MessageKind::Request, raw, forwarding).map(|out| text(&out));
        let expected = expected.clone().map(|s| text(s.as_bytes()));
        assert_eq!(got, expected, "{}", text(raw));
    }
}

#[test]
fn framing_is_written_from_the_decision_only() {
    let raw =
        b"POST / HTTP/1.1\r\nHost: h\r\ncontent-length: 10\r\nX: 1\r\nContent-Length: 10\r\n\r\n";
    // Corrected in place, keeping the first one's casing; duplicates gone.
    let edited = fwd(
        NextHop::Origin,
        Persistence::KeepAlive,
        OutFraming::Length(3),
    );
    assert_eq!(
        text(&req(raw, &edited)),
        "POST / HTTP/1.1\\r\\nHost: h\\r\\ncontent-length: 3\\r\\nX: 1\\r\\n\\r\\n"
    );
    // Chunked replaces Content-Length in its place: never both.
    let chunked = fwd(NextHop::Origin, Persistence::KeepAlive, OutFraming::Chunked);
    let out = text(&req(raw, &chunked));
    assert_eq!(
        out,
        "POST / HTTP/1.1\\r\\nHost: h\\r\\nTransfer-Encoding: chunked\\r\\nX: 1\\r\\n\\r\\n"
    );
    // Both on the input, one on the output.
    let both = b"POST / HTTP/1.1\r\nTransfer-Encoding: gzip, chunked\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n";
    assert_eq!(
        text(&req(both, &edited)),
        "POST / HTTP/1.1\\r\\nContent-Length: 3\\r\\n\\r\\n"
    );
    assert_eq!(
        text(&req(both, &chunked)),
        "POST / HTTP/1.1\\r\\nTransfer-Encoding: chunked\\r\\n\\r\\n"
    );
    // A bodiless response keeps the advertised length, or none.
    let head_resp =
        b"HTTP/1.1 200 OK\r\nContent-Length: 1234\r\nTransfer-Encoding: chunked\r\n\r\n";
    let keep = fwd(
        NextHop::Origin,
        Persistence::KeepAlive,
        OutFraming::NoBody {
            advertised_length: Some(1234),
        },
    );
    assert_eq!(
        text(&resp(head_resp, &keep)),
        "HTTP/1.1 200 OK\\r\\nContent-Length: 1234\\r\\n\\r\\n"
    );
    assert_eq!(
        text(&resp(head_resp, &ORIGIN)),
        "HTTP/1.1 200 OK\\r\\n\\r\\n"
    );
    // Until close: no framing header, and the connection must close.
    let until = fwd(NextHop::Origin, Persistence::Close, OutFraming::UntilClose);
    assert_eq!(
        text(&resp(head_resp, &until)),
        "HTTP/1.1 200 OK\\r\\nConnection: close\\r\\n\\r\\n"
    );
    let until_keep = fwd(
        NextHop::Origin,
        Persistence::KeepAlive,
        OutFraming::UntilClose,
    );
    assert_eq!(
        forward(MessageKind::Response, head_resp, &until_keep),
        Err(ForwardError::UntilCloseNeedsClose)
    );
    for bad in [until, keep] {
        assert_eq!(
            forward(MessageKind::Request, raw, &bad),
            Err(ForwardError::FramingNotForRequests)
        );
    }
    assert_eq!(
        forward(MessageKind::Request, b"POST / HTTP/1.0\r\n\r\n", &chunked),
        Err(ForwardError::ChunkedOnHttp10)
    );
}

#[test]
fn buffered_body_gets_its_content_length_corrected() {
    let raw = b"POST /f HTTP/1.1\r\nHost: h\r\nContent-Length: 5\r\nX: y\r\n\r\n";
    let head = parse(MessageKind::Request, raw);
    let message = Message::of_head(&head).unwrap_or_else(|e| panic!("{e}"));
    let mut out = b"before".to_vec();
    let written = write_buffered(
        &message,
        Some(b"edited body"),
        NextHop::Origin,
        Persistence::KeepAlive,
        &mut out,
    )
    .unwrap_or_else(|e| panic!("{e}"));
    let expected = "POST /f HTTP/1.1\r\nHost: h\r\nContent-Length: 11\r\nX: y\r\n\r\nedited body";
    assert_eq!(text(&out[6..]), text(expected.as_bytes()));
    assert_eq!(written.bytes, expected.len());
    assert_eq!(written.target.as_deref(), Some(&b"/f"[..]));
    assert_eq!(written.headers.get(b"content-length"), Some(&b"11"[..]));

    // No body section: the stale Content-Length is removed.
    let mut out = Vec::new();
    write_buffered(
        &message,
        None,
        NextHop::Origin,
        Persistence::KeepAlive,
        &mut out,
    )
    .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(
        text(&out),
        text(b"POST /f HTTP/1.1\r\nHost: h\r\nX: y\r\n\r\n")
    );
}

#[test]
fn response_folds_become_one_space_and_request_folds_are_refused() {
    let raw = b"HTTP/1.1 200 OK\r\nX-Folded: a  \r\n b\r\n\tc\r\nY: z\n\t w\r\n\r\n";
    assert_eq!(
        text(&resp(raw, &ORIGIN)),
        "HTTP/1.1 200 OK\\r\\nX-Folded: a b c\\r\\nY: z w\\r\\n\\r\\n"
    );
    let folded = b"GET / HTTP/1.1\r\nX-Folded: a\r\n b\r\n\r\n";
    assert_eq!(
        forward(MessageKind::Request, folded, &ORIGIN),
        Err(ForwardError::Folded(FieldAt {
            section: Section::Header,
            index: 0
        }))
    );
}

fn hostile_request(method: &[u8], target: &[u8], version: &[u8], headers: Headers) -> Request {
    Request {
        line: Some(RequestLine {
            method: WireBytes::from(method),
            target: WireBytes::from(target),
            version: HttpVersion::from_bytes(version),
        }),
        headers,
        body: None,
        trailers: None,
        raw_head: WireBytes::default(),
        anomalies: Vec::new(),
        timing: crate::flow::Timing::starting(time::OffsetDateTime::UNIX_EPOCH),
    }
}

fn hostile_response(status: u16, reason: &[u8], headers: Headers) -> Response {
    Response {
        line: Some(StatusLine {
            version: HttpVersion::Http11,
            status,
            reason: WireBytes::from(reason),
        }),
        headers,
        body: None,
        trailers: None,
        raw_head: WireBytes::default(),
        anomalies: Vec::new(),
        timing: crate::flow::Timing::starting(time::OffsetDateTime::UNIX_EPOCH),
    }
}

const fn at(index: usize) -> FieldAt {
    FieldAt {
        section: Section::Header,
        index,
    }
}

/// Every hostile header is refused (or, for a response fold, folded) and
/// the refusal names the header; nothing is written on a refusal.
#[test]
#[expect(clippy::too_many_lines, reason = "one table of hostile headers")]
fn hostile_headers_are_refused_by_index() {
    use ForwardError as E;
    type Case = (
        (&'static [u8], &'static [u8]),
        Option<ForwardError>,
        Option<ForwardError>,
    );
    let ok: (&[u8], &[u8]) = (b"Host", b"h");
    // (header at index 1, request result, response result); None = written.
    let cases: &[Case] = &[
        (
            (b"X", b"a\r\nInjected: 1"),
            Some(E::ValueByte {
                field: at(1),
                byte: b'\r',
                offset: 1,
            }),
            Some(E::ValueByte {
                field: at(1),
                byte: b'\r',
                offset: 1,
            }),
        ),
        (
            (b"X", b"a\nInjected: 1"),
            Some(E::ValueByte {
                field: at(1),
                byte: b'\n',
                offset: 1,
            }),
            Some(E::ValueByte {
                field: at(1),
                byte: b'\n',
                offset: 1,
            }),
        ),
        (
            (b"X", b"a\rb"),
            Some(E::ValueByte {
                field: at(1),
                byte: b'\r',
                offset: 1,
            }),
            Some(E::ValueByte {
                field: at(1),
                byte: b'\r',
                offset: 1,
            }),
        ),
        (
            (b"X", b"a\0b"),
            Some(E::ValueByte {
                field: at(1),
                byte: 0,
                offset: 1,
            }),
            Some(E::ValueByte {
                field: at(1),
                byte: 0,
                offset: 1,
            }),
        ),
        (
            (b"X", b"a\r\n"),
            Some(E::ValueByte {
                field: at(1),
                byte: b'\r',
                offset: 1,
            }),
            Some(E::ValueByte {
                field: at(1),
                byte: b'\r',
                offset: 1,
            }),
        ),
        (
            (b"X", b"a\r\n\r\nGET /smuggle HTTP/1.1"),
            Some(E::ValueByte {
                field: at(1),
                byte: b'\r',
                offset: 1,
            }),
            Some(E::ValueByte {
                field: at(1),
                byte: b'\r',
                offset: 1,
            }),
        ),
        ((b"X", b"a\r\n b"), Some(E::Folded(at(1))), None),
        (
            (b"X", b"a\r\n b\rc"),
            Some(E::Folded(at(1))),
            Some(E::ValueByte {
                field: at(1),
                byte: b'\r',
                offset: 5,
            }),
        ),
        (
            (b"", b"v"),
            Some(E::EmptyName(at(1))),
            Some(E::EmptyName(at(1))),
        ),
        (
            (b"X Y", b"v"),
            Some(E::NameByte {
                field: at(1),
                byte: b' ',
                offset: 1,
            }),
            Some(E::NameByte {
                field: at(1),
                byte: b' ',
                offset: 1,
            }),
        ),
        (
            (b"X\r\nY", b"v"),
            Some(E::NameByte {
                field: at(1),
                byte: b'\r',
                offset: 1,
            }),
            Some(E::NameByte {
                field: at(1),
                byte: b'\r',
                offset: 1,
            }),
        ),
        (
            (b"X:Y", b"v"),
            Some(E::NameByte {
                field: at(1),
                byte: b':',
                offset: 1,
            }),
            Some(E::NameByte {
                field: at(1),
                byte: b':',
                offset: 1,
            }),
        ),
        (
            (b"X\0", b"v"),
            Some(E::NameByte {
                field: at(1),
                byte: 0,
                offset: 1,
            }),
            Some(E::NameByte {
                field: at(1),
                byte: 0,
                offset: 1,
            }),
        ),
        (
            (b"\xff", b"v"),
            Some(E::NameByte {
                field: at(1),
                byte: 0xff,
                offset: 0,
            }),
            Some(E::NameByte {
                field: at(1),
                byte: 0xff,
                offset: 0,
            }),
        ),
        // A hop-by-hop header is checked too, though it would be dropped.
        (
            (b"Keep-Alive", b"\0"),
            Some(E::ValueByte {
                field: at(1),
                byte: 0,
                offset: 0,
            }),
            Some(E::ValueByte {
                field: at(1),
                byte: 0,
                offset: 0,
            }),
        ),
        // Other control bytes and obs-text in a value are not ambiguous.
        ((b"X", b"\x01\x7f\xff\t"), None, None),
    ];
    for ((name, value), on_request, on_response) in cases {
        let headers: Headers = [ok, (name, value)].into_iter().collect();
        let request = hostile_request(b"GET", b"/", b"HTTP/1.1", headers.clone());
        let response = hostile_response(200, b"OK", headers);
        for (message, expected) in [
            (Message::of_request(&request), on_request),
            (Message::of_response(&response), on_response),
        ] {
            let message = message.unwrap_or_else(|e| panic!("{e}"));
            let mut out = b"keep".to_vec();
            let got = write_head(&message, &ORIGIN, &mut out).err();
            assert_eq!(&got, expected, "{}: {}", text(name), text(value));
            if got.is_some() {
                assert_eq!(out, b"keep", "nothing written on a refusal");
            } else {
                assert_crlf_only_as_terminators(&out[4..], 2);
            }
        }
    }
    let refused = ForwardError::NameByte {
        field: at(3),
        byte: b' ',
        offset: 1,
    };
    assert_eq!(
        refused.to_string(),
        "cannot forward: header 3 name has byte 0x20 at offset 1"
    );
}

#[test]
fn missing_colon_lines_are_refused() {
    let raw = b"GET / HTTP/1.1\r\nHost: h\r\nnocolon\r\n\r\n";
    assert_eq!(
        forward(MessageKind::Request, raw, &ORIGIN),
        Err(ForwardError::MissingColon(at(1)))
    );
    let raw = b"HTTP/1.1 200 OK\r\nnocolon\r\n\r\n";
    assert_eq!(
        forward(MessageKind::Response, raw, &ORIGIN),
        Err(ForwardError::MissingColon(at(0)))
    );
}

#[test]
#[expect(clippy::too_many_lines, reason = "one table of hostile start lines")]
fn hostile_start_lines_are_refused() {
    use ForwardError as E;
    use StartPart as P;
    type Case = (&'static [u8], &'static [u8], &'static [u8], ForwardError);
    let none = Headers::new();
    let cases: &[Case] = &[
        (
            b"",
            b"/",
            b"HTTP/1.1",
            E::EmptyStartPart { part: P::Method },
        ),
        (
            b"G T",
            b"/",
            b"HTTP/1.1",
            E::StartLineByte {
                part: P::Method,
                byte: b' ',
                offset: 1,
            },
        ),
        (
            b"GET\r\n",
            b"/",
            b"HTTP/1.1",
            E::StartLineByte {
                part: P::Method,
                byte: b'\r',
                offset: 3,
            },
        ),
        (
            b"GET",
            b"",
            b"HTTP/1.1",
            E::EmptyStartPart { part: P::Target },
        ),
        (
            b"GET",
            b"/a b",
            b"HTTP/1.1",
            E::StartLineByte {
                part: P::Target,
                byte: b' ',
                offset: 2,
            },
        ),
        (
            b"GET",
            b"/\r\nX: 1",
            b"HTTP/1.1",
            E::StartLineByte {
                part: P::Target,
                byte: b'\r',
                offset: 1,
            },
        ),
        (
            b"GET",
            b"/\0",
            b"HTTP/1.1",
            E::StartLineByte {
                part: P::Target,
                byte: 0,
                offset: 1,
            },
        ),
        (
            b"GET",
            b"/\t",
            b"HTTP/1.1",
            E::StartLineByte {
                part: P::Target,
                byte: b'\t',
                offset: 1,
            },
        ),
        (
            b"GET",
            b"/",
            b"HTTP/1.1\r\nX: 1",
            E::StartLineByte {
                part: P::Version,
                byte: b'\r',
                offset: 8,
            },
        ),
        (b"GET", b"/", b"", E::EmptyStartPart { part: P::Version }),
        // The authority becomes `Host` on rewrite, so it is checked although
        // the origin-form target written does not contain it.
        (
            b"GET",
            b"http://h\r\nX: 1/p",
            b"HTTP/1.1",
            E::StartLineByte {
                part: P::Target,
                byte: b'\r',
                offset: 8,
            },
        ),
        (
            b"GET",
            b"http://h\0/p",
            b"HTTP/1.1",
            E::StartLineByte {
                part: P::Target,
                byte: 0,
                offset: 8,
            },
        ),
    ];
    for (method, target, version, expected) in cases {
        let request = hostile_request(method, target, version, none.clone());
        let message = Message::of_request(&request).unwrap_or_else(|e| panic!("{e}"));
        let mut out = Vec::new();
        assert_eq!(
            write_head(&message, &ORIGIN, &mut out).err().as_ref(),
            Some(expected)
        );
        assert_eq!(out, b"");
    }
    for (status, reason, expected) in [
        (
            200,
            &b"O\r\nK"[..],
            Some(E::StartLineByte {
                part: P::Reason,
                byte: b'\r',
                offset: 1,
            }),
        ),
        (
            200,
            b"O\x01K",
            Some(E::StartLineByte {
                part: P::Reason,
                byte: 1,
                offset: 1,
            }),
        ),
        (20, b"OK", Some(E::Status(20))),
        (1000, b"OK", Some(E::Status(1000))),
        (200, b"\tO\xffK ", None),
    ] {
        let response = hostile_response(status, reason, none.clone());
        let message = Message::of_response(&response).unwrap_or_else(|e| panic!("{e}"));
        let mut out = Vec::new();
        assert_eq!(write_head(&message, &ORIGIN, &mut out).err(), expected);
    }
    let mut unparsed = hostile_request(b"GET", b"/", b"HTTP/1.1", none);
    unparsed.line = None;
    assert_eq!(Message::of_request(&unparsed).err(), Some(E::NoStartLine));
}

/// The head splits into lines at CRLF only, none holding a CR or LF, with
/// `header_lines` header lines between the start line and the empty line.
fn assert_crlf_only_as_terminators(out: &[u8], header_lines: usize) {
    let body = out
        .strip_suffix(b"\r\n\r\n")
        .unwrap_or_else(|| panic!("no end: {}", text(out)));
    let lines: Vec<&[u8]> = body
        .windows(2)
        .enumerate()
        .filter(|(_, w)| w == b"\r\n")
        .map(|(i, _)| i)
        .chain(std::iter::once(body.len()))
        .scan(0, |start, end| {
            let line = &body[*start..end];
            *start = end + 2;
            Some(line)
        })
        .collect();
    for line in &lines {
        assert!(
            !line.iter().any(|&b| b == b'\r' || b == b'\n'),
            "{}",
            text(out)
        );
    }
    assert_eq!(lines.len(), header_lines + 1, "{}", text(out));
}

/// Short runs of pieces that matter to a head: line breaks, folds, NUL,
/// whitespace, colons, commas, and arbitrary bytes.
fn hostile_bytes() -> impl Strategy<Value = Vec<u8>> {
    let piece = prop_oneof![
        3 => prop::sample::select(vec![
            &b"\r\n "[..], b"\r\n\t", b"\n ", b"\r\n", b"\r", b"\n", b"\0", b" ", b"\t",
            b":", b",", b"a", b"Z-", b"\r\n\r\n",
        ])
        .prop_map(<[u8]>::to_vec),
        1 => any::<u8>().prop_map(|b| vec![b]),
    ];
    prop::collection::vec(piece, 0..8).prop_map(|pieces| pieces.concat())
}

fn hostile_name() -> impl Strategy<Value = Vec<u8>> {
    prop_oneof![
        12 => prop::sample::select(vec![
            "Connection", "Content-Length", "Transfer-Encoding", "Host", "Upgrade",
            "Proxy-Authorization", "Keep-Alive", "TE", "X-A",
        ])
        .prop_map(|n| n.as_bytes().to_vec()),
        1 => hostile_bytes(),
    ]
}

/// Mostly plain values, often with obsolete folds (accepted in responses),
/// sometimes anything.
fn hostile_value() -> impl Strategy<Value = Vec<u8>> {
    let fold = prop::sample::select(vec![&b"\r\n "[..], b"\n\t", b" \r\n\t "]);
    prop_oneof![
        12 => "[ -~]{0,8}".prop_map(String::into_bytes),
        3 => ("[!-~]{1,4}", fold, "[!-~]{0,4}").prop_map(|(a, f, b)| [a.as_bytes(), f, b.as_bytes()].concat()),
        1 => hostile_bytes(),
    ]
}

/// Header lists where most cases can be written: hostile bytes are the
/// exception, so the checks after a successful write run often (see
/// `property_inputs_are_mostly_writable`). Half have an `Upgrade` header,
/// so `Persistence::Upgrade` is often writable.
fn hostile_headers() -> impl Strategy<Value = Headers> {
    (
        prop::collection::vec((hostile_name(), hostile_value()), 0..6),
        any::<bool>(),
        any::<prop::sample::Index>(),
    )
        .prop_map(|(mut pairs, upgrade, at)| {
            if upgrade {
                let at = at.index(pairs.len() + 1);
                pairs.insert(at, (b"Upgrade".to_vec(), b"websocket".to_vec()));
            }
            pairs.into_iter().collect()
        })
}

fn any_forwarding() -> impl Strategy<Value = Forwarding> {
    (
        prop::sample::select(vec![NextHop::Origin, NextHop::Proxy]),
        prop::sample::select(vec![
            Persistence::KeepAlive,
            Persistence::AnnouncedKeepAlive,
            Persistence::Close,
            Persistence::Upgrade,
        ]),
        prop::sample::select(vec![
            NO_BODY,
            NO_BODY,
            OutFraming::NoBody {
                advertised_length: Some(7),
            },
            OutFraming::Length(3),
            OutFraming::Length(3),
            OutFraming::Chunked,
            OutFraming::UntilClose,
        ]),
    )
        .prop_map(|(next_hop, persistence, framing)| Forwarding {
            next_hop,
            persistence,
            framing,
        })
}

fn target() -> impl Strategy<Value = Vec<u8>> {
    prop_oneof![
        2 => prop::sample::select(vec!["/", "http://h/x", "http://u@h", "h:443", "*", "urn:x"])
            .prop_map(|t| t.as_bytes().to_vec()),
        1 => hostile_bytes(),
        // Absolute-form with a hostile authority or path: the authority
        // becomes `Host` when rewritten.
        3 => (
            "[a-z0-9.:@]{1,6}",
            prop_oneof![3 => Just(Vec::new()), 1 => hostile_value()],
            hostile_value(),
        ).prop_map(|(host, odd, path)| {
            [&b"http://"[..], host.as_bytes(), &odd, b"/", &path].concat()
        }),
    ]
}

/// Checks a written head: CR and LF only as terminators, one header line
/// per entry of `written.headers`, at most one framing header, and no
/// hop-by-hop header teapot does not write itself.
fn check_written(out: &[u8], written: &WrittenHead, forwarding: &Forwarding) {
    assert_eq!(written.bytes, out.len());
    assert_crlf_only_as_terminators(out, written.headers.len());
    let h = &written.headers;
    assert!(
        h.count(b"content-length") + h.count(b"transfer-encoding") <= 1,
        "{h:?}"
    );
    assert!(h.count(b"connection") <= 1, "{h:?}");
    for gone in [
        &b"proxy-authorization"[..],
        b"keep-alive",
        b"te",
        b"proxy-connection",
    ] {
        assert!(!h.contains(gone), "{h:?}");
    }
    if forwarding.persistence != Persistence::Upgrade {
        assert!(!h.contains(b"upgrade"), "{h:?}");
    }
}

/// Headers with values trimmed of SP and HTAB, as the parser reads them.
fn trimmed(headers: &Headers) -> Vec<(Vec<u8>, Vec<u8>)> {
    headers
        .iter()
        .map(|h| {
            let v = h.value();
            let start = v
                .iter()
                .position(|&b| b != b' ' && b != b'\t')
                .unwrap_or(v.len());
            let end = v
                .iter()
                .rposition(|&b| b != b' ' && b != b'\t')
                .map_or(start, |i| i + 1);
            (h.name().to_vec(), v[start..end].to_vec())
        })
        .collect()
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(1024))]

    /// Arbitrary hostile request heads: either refused, or written with CR
    /// and LF only as the line terminators the serializer wrote itself.
    #[test]
    fn requests_never_carry_injected_line_breaks(
        method in prop_oneof![Just(b"GET".to_vec()), Just(b"OPTIONS".to_vec()), Just(b"CONNECT".to_vec()), hostile_bytes()],
        target in target(),
        version in prop_oneof![Just(b"HTTP/1.1".to_vec()), Just(b"HTTP/1.0".to_vec()), hostile_bytes()],
        headers in hostile_headers(),
        forwarding in any_forwarding(),
    ) {
        let request = hostile_request(&method, &target, &version, headers);
        let message = Message::of_request(&request).map_err(|e| TestCaseError::fail(e.to_string()))?;
        let mut out = Vec::new();
        if let Ok(written) = write_head(&message, &forwarding, &mut out) {
            check_written(&out, &written, &forwarding);
            let again = parse(MessageKind::Request, &out);
            prop_assert_eq!(trimmed(&again.headers), trimmed(&written.headers));
        } else {
            prop_assert!(out.is_empty());
        }
    }

    /// The same for responses, where folds are replaced rather than refused.
    #[test]
    fn responses_never_carry_injected_line_breaks(
        status in 0u16..1200,
        reason in hostile_bytes(),
        headers in hostile_headers(),
        forwarding in any_forwarding(),
    ) {
        let response = hostile_response(status, &reason, headers);
        let message = Message::of_response(&response).map_err(|e| TestCaseError::fail(e.to_string()))?;
        let mut out = Vec::new();
        if let Ok(written) = write_head(&message, &forwarding, &mut out) {
            check_written(&out, &written, &forwarding);
            let again = parse(MessageKind::Response, &out);
            prop_assert_eq!(trimmed(&again.headers), trimmed(&written.headers));
        } else {
            prop_assert!(out.is_empty());
        }
    }

    /// Chunked bodies decode, with an independent decoder, to the pieces
    /// written and the trailers given.
    #[test]
    fn chunk_writer_round_trips(
        pieces in prop::collection::vec(prop::collection::vec(any::<u8>(), 0..300), 0..8),
        trailers in prop::collection::vec(("[A-Za-z-]{1,8}", "[ -~]{0,10}"), 0..3),
    ) {
        let trailers: Headers = trailers
            .into_iter()
            .map(|(n, v)| (n, v.trim_matches(' ').to_owned()))
            .collect();
        let mut writer = BodyWriter::new(OutFraming::Chunked);
        let mut out = Vec::new();
        let mut reported = 0;
        for piece in &pieces {
            reported += writer.write(piece, &mut out).map_err(|e| TestCaseError::fail(e.to_string()))?;
        }
        reported += writer.finish(Some(&trailers), &mut out).map_err(|e| TestCaseError::fail(e.to_string()))?;
        prop_assert_eq!(reported, out.len());
        let (body, got_trailers, rest) = decode_chunked(&out).ok_or_else(|| TestCaseError::fail(text(&out)))?;
        prop_assert_eq!(body, pieces.concat());
        prop_assert_eq!(got_trailers, trailers);
        prop_assert!(rest.is_empty());
        prop_assert_eq!(writer.body_bytes(), pieces.concat().len() as u64);
    }
}

/// The property tests above are not vacuous: a good share of their inputs
/// is written (so the checks after a write run), and a good share refused.
#[test]
fn property_inputs_are_mostly_writable() {
    use proptest::strategy::ValueTree as _;
    use proptest::test_runner::TestRunner;
    let mut runner = TestRunner::deterministic();
    let strategy = (target(), hostile_headers(), any_forwarding(), any::<bool>());
    let (mut written, mut refused, mut rewritten, mut folded) = (0, 0, 0, 0);
    for _ in 0..2000 {
        let Ok(tree) = strategy.new_tree(&mut runner) else {
            continue;
        };
        let (target, headers, forwarding, is_request) = tree.current();
        let folds = headers.iter().any(|h| h.value().contains(&b'\n'));
        let request = hostile_request(b"GET", &target, b"HTTP/1.1", headers.clone());
        let response = hostile_response(200, b"OK", headers);
        let message = if is_request {
            Message::of_request(&request)
        } else {
            Message::of_response(&response)
        };
        let Ok(message) = message else { continue };
        let mut out = Vec::new();
        if write_head(&message, &forwarding, &mut out).is_ok() {
            written += 1;
            rewritten += usize::from(
                is_request
                    && target.starts_with(b"http://")
                    && forwarding.next_hop == NextHop::Origin,
            );
            folded += usize::from(!is_request && folds);
        } else {
            refused += 1;
        }
    }
    assert!(
        written > 400 && refused > 400,
        "written {written}, refused {refused}"
    );
    assert!(
        rewritten > 30 && folded > 50,
        "rewritten {rewritten}, folded {folded}"
    );
}

/// A tiny chunked decoder written from RFC 9112 7.1, independent of the
/// codec: hex size, CRLF, data, CRLF, ..., `0` CRLF, trailer lines, CRLF.
fn decode_chunked(mut input: &[u8]) -> Option<(Vec<u8>, Headers, &[u8])> {
    fn line(input: &mut &[u8]) -> Option<Vec<u8>> {
        let end = input.windows(2).position(|w| w == b"\r\n")?;
        let found = input[..end].to_vec();
        *input = &input[end + 2..];
        Some(found)
    }
    let mut body = Vec::new();
    loop {
        let size = usize::from_str_radix(std::str::from_utf8(&line(&mut input)?).ok()?, 16).ok()?;
        if size == 0 {
            break;
        }
        body.extend_from_slice(input.get(..size)?);
        input = input.get(size..)?.strip_prefix(b"\r\n")?;
    }
    let mut trailers = Headers::new();
    loop {
        let field = line(&mut input)?;
        if field.is_empty() {
            return Some((body, trailers, input));
        }
        let colon = field.iter().position(|&b| b == b':')?;
        trailers.push(&field[..colon], field[colon + 1..].trim_ascii().to_vec());
    }
}

#[test]
fn content_length_mismatch_is_a_typed_error() {
    let mut out = Vec::new();
    let mut writer = BodyWriter::new(OutFraming::Length(5));
    assert_eq!(writer.write(b"abc", &mut out), Ok(3));
    assert_eq!(
        writer.write(b"def", &mut out),
        Err(BodyError::TooLong {
            declared: 5,
            attempted: 6
        })
    );
    assert_eq!(out, b"abc", "the over-long piece is not written");
    assert_eq!(
        writer.finish(None, &mut out),
        Err(BodyError::TooShort {
            declared: 5,
            written: 3
        })
    );
    assert_eq!(writer.write(b"de", &mut out), Ok(2));
    assert_eq!(writer.finish(None, &mut out), Ok(0));
    assert_eq!(writer.write(b"x", &mut out), Err(BodyError::Finished));
    assert_eq!(out, b"abcde");

    let mut none = BodyWriter::new(NO_BODY);
    assert_eq!(none.write(b"x", &mut out), Err(BodyError::NoBodyAllowed));
    assert_eq!(none.write(b"", &mut out), Ok(0));
    let trailers: Headers = std::iter::once(("X", "1")).collect();
    let mut length = BodyWriter::new(OutFraming::Length(0));
    assert_eq!(
        length.finish(Some(&trailers), &mut out),
        Err(BodyError::TrailersNeedChunked)
    );
}

#[test]
fn chunk_writer_bytes_and_hostile_trailers() {
    let mut out = Vec::new();
    let mut writer = BodyWriter::new(OutFraming::Chunked);
    assert_eq!(
        writer.write(b"", &mut out),
        Ok(0),
        "an empty piece is not a last chunk"
    );
    assert_eq!(writer.write(&[b'a'; 26], &mut out), Ok(2 + 2 + 26 + 2));
    let bad: Headers = [("Ok", &b"1"[..]), ("X", b"a\r\nInjected: 1")]
        .into_iter()
        .collect();
    assert_eq!(
        writer.finish(Some(&bad), &mut out),
        Err(BodyError::Trailer(ForwardError::ValueByte {
            field: FieldAt {
                section: Section::Trailer,
                index: 1
            },
            byte: b'\r',
            offset: 1
        }))
    );
    let folded: Headers = std::iter::once(("X", &b"a\r\n b"[..])).collect();
    assert!(matches!(
        writer.finish(Some(&folded), &mut out),
        Err(BodyError::Trailer(ForwardError::Folded(_)))
    ));
    assert_eq!(writer.finish(None, &mut out), Ok(5));
    assert_eq!(
        text(&out),
        text(&[&b"1a\r\n"[..], &[b'a'; 26], b"\r\n0\r\n\r\n"].concat())
    );

    let mut until = BodyWriter::new(OutFraming::UntilClose);
    let mut out = Vec::new();
    assert_eq!(until.write(b"\r\n0\r\n\r\n", &mut out), Ok(7));
    assert_eq!(until.finish(None, &mut out), Ok(0));
}

#[test]
fn written_head_records_what_was_sent() {
    let raw = b"GET http://h/p HTTP/1.1\r\nHost: x\r\nProxy-Authorization: y\r\nA: b\r\n\r\n";
    let head = parse(MessageKind::Request, raw);
    let message = Message::of_head(&head).unwrap_or_else(|e| panic!("{e}"));
    let mut out = Vec::new();
    let written = write_head(&message, &ORIGIN, &mut out).unwrap_or_else(|e| panic!("{e}"));
    let again = parse(MessageKind::Request, &out);
    assert_eq!(written.headers, again.headers);
    assert_eq!(written.target.as_deref(), Some(&b"/p"[..]));
    assert_eq!(
        written.headers.iter().map(Header::name).collect::<Vec<_>>(),
        vec![&b"Host"[..], b"A"]
    );
}

/// `host_rewrite` says `Some` exactly when the head written for either next
/// hop has other `Host` lines than the request (bn-2j4o): the point writer
/// relies on it to never send a `Host` nobody wrote.
#[test]
fn host_rewrite_is_exactly_when_the_written_host_lines_differ() {
    let hosts = |raw: &[u8]| -> Vec<Vec<u8>> {
        let head = parse(MessageKind::Request, raw);
        head.headers.get_all(b"host").map(<[u8]>::to_vec).collect()
    };
    let cases: &[(&[u8], Option<&[u8]>)] = &[
        (
            b"GET http://example.com/api HTTP/1.1\r\nHost: shop.example\r\n\r\n",
            Some(b"example.com"),
        ),
        (
            b"GET https://example.com/api HTTP/1.1\r\nHost: shop.example\r\n\r\n",
            Some(b"example.com"),
        ),
        (
            b"GET http://example.com/api HTTP/1.1\r\nHost: example.com\r\n\r\n",
            None,
        ),
        (
            b"GET http://example.com/api HTTP/1.1\r\n\r\n",
            Some(b"example.com"),
        ),
        (
            b"GET http://a/ HTTP/1.1\r\nHost: a\r\nHost: a\r\n\r\n",
            Some(b"a"),
        ),
        (b"GET http://u:p@a:81/ HTTP/1.1\r\nHost: a:81\r\n\r\n", None),
        (
            b"GET http://a:81/ HTTP/1.1\r\nHost: a\r\n\r\n",
            Some(b"a:81"),
        ),
        (b"GET http://A/ HTTP/1.1\r\nHost: a\r\n\r\n", Some(b"A")),
        (b"GET /api HTTP/1.1\r\nHost: shop.example\r\n\r\n", None),
        (b"GET /api HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n", None),
        (b"GET /api HTTP/1.1\r\n\r\n", None),
        (
            b"CONNECT example.com:443 HTTP/1.1\r\nHost: shop.example\r\n\r\n",
            None,
        ),
        (b"OPTIONS * HTTP/1.1\r\nHost: a\r\n\r\n", None),
    ];
    for &(raw, want) in cases {
        let head = parse(MessageKind::Request, raw);
        let StartLine::Request { line, .. } = &head.start else {
            panic!("not a request");
        };
        let got = host_rewrite(
            line.method.as_bytes(),
            line.target.as_bytes(),
            &head.headers,
        );
        assert_eq!(got, want, "{}", text(raw));
        for hop in [NextHop::Origin, NextHop::Proxy] {
            let forwarding = fwd(hop, Persistence::KeepAlive, NO_BODY);
            let Ok(out) = forward(MessageKind::Request, raw, &forwarding) else {
                continue; // CONNECT and `*` are not this hop's to write
            };
            let written = hosts(&out);
            assert_eq!(
                written != hosts(raw),
                want.is_some(),
                "{} via {hop:?}: {}",
                text(raw),
                text(&out)
            );
            if let Some(host) = want {
                assert_eq!(written, vec![host.to_vec()]);
            }
        }
    }
}
