//! Head parser tests: leftover bytes, limits, buffer bounds, split
//! independence, and agreement between httparse and the scanner. The
//! table-driven corpus is in `crates/teapot-core/tests/corpus/`.

use proptest::prelude::*;

use super::*;
use crate::flow::AnomalyKind;

/// Feeds `input` cut at `cuts`; returns the first finished event, the bytes
/// after the head (leftover plus the chunks never fed), and every `consumed`
/// check made on the way.
fn run(
    kind: MessageKind,
    limits: Limits,
    input: &[u8],
    cuts: &[usize],
) -> (Option<Event>, Vec<u8>) {
    let mut parser = HeadParser::new(kind, limits);
    let mut points: Vec<usize> = cuts.iter().map(|&c| c.min(input.len())).collect();
    points.push(0);
    points.push(input.len());
    points.sort_unstable();
    points.dedup();
    for pair in points.windows(2) {
        let chunk = &input[pair[0]..pair[1]];
        match parser.feed(chunk) {
            Feed::NeedMore => {
                assert!(parser.buffered().len() <= limits.max_head_bytes);
                assert!(parser.buf.capacity() <= limits.max_head_bytes.max(1));
            }
            Feed::Done(done) => {
                assert_eq!(done.leftover, &chunk[done.consumed..]);
                assert!(parser.is_idle());
                let mut after = done.leftover;
                after.extend_from_slice(&input[pair[1]..]);
                return (Some(done.event), after);
            }
        }
    }
    (None, parser.buffered().to_vec())
}

fn expect_head(event: Option<&Event>) -> &Head {
    let Some(head) = event.and_then(Event::as_head) else {
        panic!("expected a head, got {event:?}");
    };
    head
}

fn expect_over(event: Option<&Event>) -> &HeadOverLimit {
    let Some(over) = event.and_then(Event::as_over_limit) else {
        panic!("expected a limit error, got {event:?}");
    };
    over
}

/// The start of a TLS 1.3 `ClientHello` record, with LF, CRLF and an empty
/// line inside it so a parser that kept scanning would misread it.
fn client_hello_prefix() -> Vec<u8> {
    let mut hello = vec![
        0x16, 0x03, 0x01, 0x02, 0x00, 0x01, 0x00, 0x01, 0xfc, 0x03, 0x03,
    ];
    hello.extend((0u8..32).map(|i| i.wrapping_mul(37)));
    hello.extend_from_slice(b"\x20\r\n\r\n\x0a\x00\x3e\x13\x02\x13\x03\x13\x01");
    hello.extend_from_slice(b"\x00\x00\x00\x10\x00\x0e\x00\x00\x0bexample.com");
    hello
}

#[test]
fn connect_head_and_client_hello_in_one_buffer_returns_every_hello_byte() {
    let connect = b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\nProxy-Connection: keep-alive\r\n\r\n";
    let hello = client_hello_prefix();
    let mut input = connect.to_vec();
    input.extend_from_slice(&hello);

    let mut parser = HeadParser::new(MessageKind::Request, Limits::default());
    let Feed::Done(done) = parser.feed(&input) else {
        panic!("head not finished");
    };
    assert_eq!(done.consumed, connect.len());
    assert_eq!(done.leftover, hello);
    let head = expect_head(Some(&done.event));
    assert_eq!(head.raw, connect);
    assert_eq!(head.parsed_by, ParsedBy::Httparse);
    assert_eq!(head.start.target_form(), Some(TargetForm::Authority));
    assert_eq!(
        head.start.request_line().map(|l| l.target.as_bytes()),
        Some(&b"example.com:443"[..])
    );
    assert!(head.anomalies.is_empty(), "{:?}", head.anomalies);

    // The same at every split of the input: the hello always comes back whole.
    for cut in 0..=input.len() {
        let (event, after) = run(MessageKind::Request, Limits::default(), &input, &[cut]);
        assert_eq!(expect_head(event.as_ref()).raw, connect, "cut {cut}");
        assert_eq!(after, hello, "cut {cut}");
    }
}

#[test]
fn pipelined_heads_come_back_one_at_a_time() {
    let first = b"GET /a HTTP/1.1\r\nHost: h\r\n\r\n";
    let second = b"GET /b HTTP/1.1\nHost: h\n\n";
    let mut input = first.to_vec();
    input.extend_from_slice(second);
    let mut parser = HeadParser::new(MessageKind::Request, Limits::default());
    let Feed::Done(done) = parser.feed(&input) else {
        panic!("first head not finished");
    };
    assert_eq!(expect_head(Some(&done.event)).raw, first);
    assert_eq!(done.leftover, second);
    let Feed::Done(next) = parser.feed(&done.leftover) else {
        panic!("second head not finished");
    };
    let second_head = expect_head(Some(&next.event));
    assert_eq!(second_head.raw, second);
    assert_eq!(next.leftover, Vec::<u8>::new());
    let bare: Vec<u64> = second_head
        .anomalies
        .iter()
        .filter(|a| a.kind == AnomalyKind::BareLf)
        .filter_map(|a| a.offset)
        .collect();
    assert_eq!(bare, vec![15, 23, 24]);
}

#[test]
fn head_bytes_limit_is_a_typed_error_with_the_capture() {
    let limits = Limits::default().with_max_head_bytes(64);
    let mut input = b"GET / HTTP/1.1\r\nHost: h\r\nX-Long: ".to_vec();
    input.extend(std::iter::repeat_n(b'a', 200));
    input.extend_from_slice(b"\r\n\r\n");
    let (event, after) = run(MessageKind::Request, limits, &input, &[]);
    let over = expect_over(event.as_ref());
    assert_eq!(over.limit, LimitExceeded::HeadBytes { limit: 64 });
    assert_eq!(over.raw, &input[..64]);
    assert_eq!(after, &input[64..]);
    assert_eq!(over.headers.get(b"host"), Some(&b"h"[..]));
    assert!(over.start.request_line().is_some());
    let last = over.anomalies.last().map(|a| (a.kind, a.offset));
    assert_eq!(last, Some((AnomalyKind::HeadTooLarge, Some(64))));
}

#[test]
fn a_head_of_exactly_the_limit_is_accepted() {
    let input = b"GET / HTTP/1.1\r\nHost: h\r\n\r\n";
    let limits = Limits::default().with_max_head_bytes(input.len());
    let (event, _) = run(MessageKind::Request, limits, input, &[]);
    assert_eq!(expect_head(event.as_ref()).raw, input);
    let limits = Limits::default().with_max_head_bytes(input.len() - 1);
    let (event, _) = run(MessageKind::Request, limits, input, &[]);
    assert_eq!(expect_over(event.as_ref()).raw.len(), input.len() - 1);
}

#[test]
fn header_line_limit_is_a_typed_error() {
    let limits = Limits::default().with_max_header_lines(3);
    let ok = b"HTTP/1.1 200 OK\r\na: 1\r\nb: 2\r\n c\r\n\r\n";
    let (event, _) = run(MessageKind::Response, limits, ok, &[]);
    assert_eq!(expect_head(event.as_ref()).headers.len(), 2);

    let input = b"HTTP/1.1 200 OK\r\na: 1\r\nb: 2\r\nc: 3\r\nd: 4\r\n\r\n";
    let (event, after) = run(MessageKind::Response, limits, input, &[]);
    let over = expect_over(event.as_ref());
    assert_eq!(over.limit, LimitExceeded::HeaderLines { limit: 3 });
    assert_eq!(over.raw, &input[..input.len() - 2]);
    assert_eq!(after, b"\r\n");
    assert_eq!(over.headers.len(), 4);
    assert_eq!(
        over.anomalies.last().map(|a| a.kind),
        Some(AnomalyKind::TooManyHeaders)
    );
}

#[test]
fn start_line_limit_is_a_typed_error() {
    let limits = Limits::default().with_max_start_line_bytes(16);
    let fits = b"\r\nGET / HTTP/1.1\r\n\r\n";
    let (event, _) = run(MessageKind::Request, limits, fits, &[]);
    assert!(expect_head(event.as_ref()).start.request_line().is_some());

    let input = b"GET /abc HTTP/1.1\r\n\r\n";
    let (event, after) = run(MessageKind::Request, limits, input, &[3]);
    let over = expect_over(event.as_ref());
    assert_eq!(over.limit, LimitExceeded::StartLineBytes { limit: 16 });
    assert_eq!(over.raw, &input[..16]);
    assert_eq!(after, &input[16..]);
    assert_eq!(over.start, StartLine::Unparsed);
    assert_eq!(
        over.anomalies.last().map(|a| (a.kind, a.offset)),
        Some((AnomalyKind::StartLineTooLong, Some(16)))
    );
}

#[test]
fn buffer_never_grows_past_the_limit_on_endless_input() {
    let limits = Limits::default()
        .with_max_head_bytes(1000)
        .with_max_start_line_bytes(5000);
    for chunk in [1, 7, 333, 4096] {
        let mut parser = HeadParser::new(MessageKind::Request, limits);
        let line = vec![b'a'; chunk];
        let mut finished = false;
        for _ in 0..(5000 / chunk + 2) {
            match parser.feed(&line) {
                Feed::NeedMore => assert!(parser.buf.capacity() <= 1000),
                Feed::Done(done) => {
                    let over = expect_over(Some(&done.event));
                    assert_eq!(over.raw.len(), 1000);
                    finished = true;
                    break;
                }
            }
        }
        assert!(finished, "chunk {chunk}");
    }
}

#[test]
fn many_short_lines_stop_at_the_line_limit() {
    let limits = Limits::default();
    let mut input = b"GET / HTTP/1.1\r\n".to_vec();
    input.extend(std::iter::repeat_n(&b"a:\n"[..], 10_000).flatten());
    let (event, _) = run(MessageKind::Request, limits, &input, &[]);
    let over = expect_over(event.as_ref());
    assert_eq!(over.limit, LimitExceeded::HeaderLines { limit: 256 });
    // At most a few anomalies per line, not per byte.
    assert!(
        over.anomalies.len() <= 2 * 257 + 2,
        "{}",
        over.anomalies.len()
    );
}

#[test]
fn leading_empty_lines_are_kept_and_reported_once() {
    let input = b"\r\n\n\r\nGET / HTTP/1.1\r\n\r\n";
    let (event, _) = run(MessageKind::Request, Limits::default(), input, &[]);
    let head = expect_head(event.as_ref());
    assert_eq!(head.raw, input);
    let kinds: Vec<_> = head.anomalies.iter().map(|a| (a.kind, a.offset)).collect();
    assert_eq!(
        kinds,
        vec![
            (AnomalyKind::LeadingEmptyLine, Some(0)),
            (AnomalyKind::BareLf, Some(2)),
        ]
    );
    assert_eq!(head.parsed_by, ParsedBy::Httparse);
}

#[test]
fn unfinished_head_is_returned_on_close() {
    let mut parser = HeadParser::new(MessageKind::Request, Limits::default());
    assert!(parser.is_idle());
    assert_eq!(parser.feed(b"GET / HT"), Feed::NeedMore);
    assert!(!parser.is_idle());
    assert_eq!(parser.take_buffered(), b"GET / HT");
    assert!(parser.is_idle());
    assert_eq!(parser.feed(b""), Feed::NeedMore);
}

#[test]
fn target_forms() {
    let cases: &[(&[u8], TargetForm)] = &[
        (b"/", TargetForm::Origin),
        (b"/a?b=c", TargetForm::Origin),
        (b"//x", TargetForm::Origin),
        (b"http://example.com/a", TargetForm::Absolute),
        (b"HTTPS://example.com:8443", TargetForm::Absolute),
        (b"urn:isbn:1", TargetForm::Absolute),
        (b"example.com:443", TargetForm::Authority),
        (b"[::1]:8080", TargetForm::Authority),
        (b"192.0.2.1:22", TargetForm::Authority),
        (b"user@example.com:443", TargetForm::Unrecognised),
        (b"*", TargetForm::Asterisk),
        (b"**", TargetForm::Unrecognised),
        (b"example.com", TargetForm::Unrecognised),
        (b":443", TargetForm::Unrecognised),
        (b"", TargetForm::Unrecognised),
    ];
    for (target, form) in cases {
        assert_eq!(TargetForm::of(target), *form, "{}", target.escape_ascii());
    }
    assert!(TargetForm::Authority.suits(b"CONNECT"));
    assert!(!TargetForm::Authority.suits(b"GET"));
    assert!(!TargetForm::Origin.suits(b"CONNECT"));
    assert!(TargetForm::Asterisk.suits(b"OPTIONS"));
    assert!(!TargetForm::Asterisk.suits(b"GET"));
    assert!(TargetForm::Absolute.suits(b"GET"));
}

#[test]
fn reason_with_high_bytes_is_kept_although_httparse_drops_it() {
    let input = b"HTTP/1.1 200 \xc3\x9cberall OK\r\n\r\n";
    let (event, _) = run(MessageKind::Response, Limits::default(), input, &[]);
    let head = expect_head(event.as_ref());
    assert_eq!(head.parsed_by, ParsedBy::Httparse);
    assert_eq!(
        head.start.status_line().map(|l| l.reason.as_bytes()),
        Some("\u{dc}berall OK".as_bytes())
    );
}

#[test]
fn into_request_and_response_carry_everything() {
    let at = time::macros::datetime!(2026-11-19 10:00:00 UTC);
    let input = b"GET /x HTTP/1.0\r\nHost : h\r\n\r\n";
    let (event, _) = run(MessageKind::Request, Limits::default(), input, &[]);
    let head = expect_head(event.as_ref()).clone();
    let anomalies = head.anomalies.clone();
    let request = head.into_request(Timing::starting(at));
    assert_eq!(request.raw_head.as_bytes(), input);
    assert_eq!(request.method(), Some(&b"GET"[..]));
    assert_eq!(request.headers.get(b"Host"), Some(&b"h"[..]));
    assert_eq!(request.anomalies, anomalies);
    assert!(request.body.is_none());

    let input = b"HTTP/1.1 204 No Content\r\n\r\n";
    let (event, _) = run(MessageKind::Response, Limits::default(), input, &[]);
    let response = expect_head(event.as_ref())
        .clone()
        .into_response(Timing::starting(at));
    assert_eq!(response.status(), Some(204));
}

// ---- property tests ------------------------------------------------------

/// Heads built from well-formed and odd pieces, so most of them reach the
/// interesting paths (both parsers, folds, every anomaly) rather than
/// failing on the first byte as random bytes do.
#[expect(clippy::too_many_lines, reason = "one table of head pieces")]
fn odd_head(kind: MessageKind) -> impl Strategy<Value = Vec<u8>> {
    let eol = prop::sample::select(vec![&b"\r\n"[..], b"\n", b"\r\n", b"\r\r\n"]);
    let leading = prop::collection::vec(prop::sample::select(vec![&b"\r\n"[..], b"\n"]), 0..2);
    let sep = prop::sample::select(vec![&b" "[..], b" ", b" ", b"  ", b"\t", b" \t"]);
    let start = match kind {
        MessageKind::Request => (
            prop::sample::select(vec![
                &b"GET"[..],
                b"POST",
                b"CONNECT",
                b"OPTIONS",
                b"get",
                b"G@T",
                b"",
            ]),
            sep.clone(),
            prop::sample::select(vec![
                &b"/"[..],
                b"/a?b=1",
                b"http://h/x",
                b"h:443",
                b"*",
                b"/a b",
                b"/\xff",
                b"/\xc3\xa9",
                b"/\x7f",
                b"",
            ]),
            sep.clone(),
            prop::sample::select(vec![
                &b"HTTP/1.1"[..],
                b"HTTP/1.1",
                b"HTTP/1.0",
                b"HTTP/2",
                b"http/1.1",
                b"HTTP/1.2",
                b"HTTP/1.1 ",
            ]),
        )
            .prop_map(|parts| <[&[u8]; 5]>::from(parts).concat())
            .boxed(),
        MessageKind::Response => (
            prop::sample::select(vec![&b"HTTP/1.1"[..], b"HTTP/1.0", b"ICY", b" HTTP/1.1"]),
            sep.clone(),
            prop::sample::select(vec![&b"200"[..], b"404", b"20", b"2000", b"abc", b""]),
            prop::sample::select(vec![
                &b" OK"[..],
                b"",
                b" ",
                b" \tOK",
                b"\tOK",
                b"   Not  Found ",
                b" \xffx",
                b" a\x01",
            ]),
        )
            .prop_map(|parts| <[&[u8]; 4]>::from(parts).concat())
            .boxed(),
    };
    let header = (
        prop::sample::select(vec![
            &b"Host"[..],
            b"host",
            b"X-A",
            b"Content-Length",
            b" Bad",
            b"Na me",
            b"",
            b"X\x7f",
            b"X\xff",
        ]),
        prop::sample::select(vec![&b""[..], b"", b"", b" ", b"\t"]),
        prop::sample::select(vec![&b":"[..], b":", b":", b""]),
        prop::sample::select(vec![
            &b" v"[..],
            b"",
            b" a b ",
            b"\x01",
            b" \xff",
            b"  x\t",
            b"x\ry",
            b":",
        ]),
        eol.clone(),
        prop::option::weighted(
            0.2,
            (
                prop::sample::select(vec![&b" cont"[..], b"\tc", b"  "]),
                eol.clone(),
            ),
        ),
    )
        .prop_map(|(name, ws, colon, value, end, fold)| {
            let mut line = [name, ws, colon, value].concat();
            if line.is_empty() {
                // An empty line would end the head early.
                line.push(b'X');
            }
            line.extend_from_slice(end);
            if let Some((more, end)) = fold {
                line.extend_from_slice(more);
                line.extend_from_slice(end);
            }
            line
        });
    (
        leading,
        start,
        eol.clone(),
        prop::collection::vec(header, 0..6),
        prop::sample::select(vec![&b"\r\n"[..], b"\n"]),
    )
        .prop_map(|(leading, start, eol, headers, end)| {
            let mut out = leading.concat();
            out.extend_from_slice(&start);
            out.extend_from_slice(eol);
            out.extend(headers.concat());
            out.extend_from_slice(end);
            out
        })
}

fn kind_strategy() -> impl Strategy<Value = MessageKind> {
    prop_oneof![Just(MessageKind::Request), Just(MessageKind::Response)]
}

fn check_invariants(event: &Event, limits: Limits) -> Result<(), TestCaseError> {
    match event {
        Event::Head(head) => {
            prop_assert!(head.raw.len() <= limits.max_head_bytes);
            prop_assert!(head.headers.len() <= limits.max_header_lines);
            prop_assert!(
                !matches!(
                    head.parsed_by,
                    ParsedBy::Scanner(Refusal::Disagreed | Refusal::Incomplete)
                ),
                "httparse and the scanner disagree on {:?}: {:?}",
                head.raw.escape_ascii().to_string(),
                head.parsed_by
            );
            for anomaly in &head.anomalies {
                prop_assert!(anomaly.offset.is_some_and(|o| o < head.raw.len() as u64));
            }
        }
        Event::HeadOverLimit(over) => {
            prop_assert!(over.raw.len() <= limits.max_head_bytes);
            prop_assert!(over.headers.len() <= limits.max_header_lines + 1);
            prop_assert!(
                over.anomalies
                    .last()
                    .is_some_and(|a| a.kind == over.limit.anomaly_kind())
            );
        }
        // The head parser yields only the two head events (bn-3gj adds the rest).
        _ => prop_assert!(false, "not a head event: {event:?}"),
    }
    Ok(())
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    /// Any split of the input gives the same event and the same bytes after
    /// the head, for odd heads followed by arbitrary bytes.
    #[test]
    fn splits_do_not_change_the_events(
        kind in kind_strategy(),
        head in prop_oneof![odd_head(MessageKind::Request), odd_head(MessageKind::Response)],
        tail in prop::collection::vec(any::<u8>(), 0..32),
        cuts in prop::collection::vec(0usize..256, 0..8),
    ) {
        let mut input = head;
        input.extend_from_slice(&tail);
        let limits = Limits::default();
        let whole = run(kind, limits, &input, &[]);
        let split = run(kind, limits, &input, &cuts);
        prop_assert_eq!(&whole, &split);
        let every_byte: Vec<usize> = (1..input.len()).collect();
        prop_assert_eq!(&whole, &run(kind, limits, &input, &every_byte));
        if let (Some(event), after) = &whole {
            let raw: &[u8] = match event {
                Event::Head(h) => &h.raw,
                Event::HeadOverLimit(o) => &o.raw,
                _ => return Err(TestCaseError::fail("not a head event")),
            };
            let raw_len = raw.len();
            prop_assert_eq!(&input[..raw_len], raw);
            prop_assert_eq!(&input[raw_len..], &after[..]);
        }
    }

    /// Odd heads: exact bytes kept, both parsers agree whenever httparse
    /// accepts, every anomaly points inside the head.
    #[test]
    fn odd_heads_are_captured_exactly(
        kind in kind_strategy(),
        head in prop_oneof![odd_head(MessageKind::Request), odd_head(MessageKind::Response)],
    ) {
        let limits = Limits::default();
        let (event, after) = run(kind, limits, &head, &[]);
        prop_assert!(after.is_empty());
        let Some(event) = event else {
            return Err(TestCaseError::fail("generated head did not finish"));
        };
        check_invariants(&event, limits)?;
        let parsed = event.as_head().map(|h| h.raw.clone());
        prop_assert_eq!(parsed, Some(head));
    }

    /// Arbitrary bytes, in arbitrary splits, under small limits: no panic,
    /// nothing over a limit, and the same result for any split.
    #[test]
    fn arbitrary_bytes_never_panic_or_exceed_limits(
        kind in kind_strategy(),
        input in prop::collection::vec(
            prop_oneof![4 => any::<u8>(), 1 => Just(b'\n'), 1 => Just(b'\r'), 1 => Just(b':'), 1 => Just(b' ')],
            0..400,
        ),
        cuts in prop::collection::vec(0usize..400, 0..6),
        max_head in 1usize..300,
        max_lines in 0usize..8,
        max_start in 1usize..100,
    ) {
        let limits = Limits::default()
            .with_max_head_bytes(max_head)
            .with_max_header_lines(max_lines)
            .with_max_start_line_bytes(max_start);
        let whole = run(kind, limits, &input, &[]);
        prop_assert_eq!(&whole, &run(kind, limits, &input, &cuts));
        match &whole {
            (Some(event), _) => check_invariants(event, limits)?,
            (None, buffered) => prop_assert!(buffered.len() <= max_head),
        }
    }
}

/// bn-wgw2: only an absolute-form target has an authority, and the form is
/// decided before anything is searched for `://`.
#[test]
fn only_an_absolute_form_target_has_something_after_its_authority() {
    for (target, after) in [
        (
            "https://shop.test:8443/x?u=http://y/z",
            Some("/x?u=http://y/z"),
        ),
        ("http://shop.test?u=http://y/z", Some("?u=http://y/z")),
        ("http://shop.test", Some("")),
        ("/r?u=http://y/z", None),
        ("/go/http://y/z", None),
        ("*", None),
        ("shop.test:443", None),
        ("urn:x", None),
    ] {
        assert_eq!(
            TargetForm::after_authority(target.as_bytes()),
            after.map(str::as_bytes),
            "{target}"
        );
    }
}

#[test]
fn only_an_absolute_form_target_has_an_authority() {
    let parts = |t: &str| {
        TargetForm::absolute_parts(t.as_bytes()).map(|(s, a)| {
            (
                String::from_utf8_lossy(s).into_owned(),
                String::from_utf8_lossy(a).into_owned(),
            )
        })
    };
    assert_eq!(
        parts("https://shop.test:8443/x?y=1"),
        Some(("https".to_owned(), "shop.test:8443".to_owned()))
    );
    assert_eq!(
        parts("HTTP://u@shop.test?x"),
        Some(("HTTP".to_owned(), "u@shop.test".to_owned()))
    );
    // URL text inside an origin-form or asterisk-form target, or anywhere
    // that is not a leading scheme, is no authority.
    for target in [
        "/fetch?url=https://other.test/x",
        "/a://b",
        "//other.test/x",
        "*",
        "shop.test:8080",
        "urn:x://y",
        "not a scheme://x",
        "urn:x",
        "",
    ] {
        assert_eq!(parts(target), None, "{target}");
    }
}

/// bn-sqkk7: a path is the one the origin is sent.
#[test]
fn path_and_query_are_of_what_the_origin_is_sent() {
    let get = |target| TargetForm::path_and_query(b"GET", target);
    let options = |target| TargetForm::path_and_query(b"OPTIONS", target);
    assert_eq!(get("/a/b?x=1#f"), (Some("/a/b"), Some("x=1")));
    assert_eq!(get("/a"), (Some("/a"), None));
    assert_eq!(get("http://h:8080/p?q"), (Some("/p"), Some("q")));
    assert_eq!(get("http://h"), (Some("/"), None));
    assert_eq!(get("https://h?x"), (Some("/"), Some("x")));
    assert_eq!(get("http://h#f"), (Some("/"), None));
    assert_eq!(options("http://h"), (Some("*"), None));
    assert_eq!(options("http://h/"), (Some("/"), None));
    assert_eq!(options("http://h?x"), (Some("/"), Some("x")));
    assert_eq!(options("*"), (Some("*"), None));
    for none in ["example.com:443", "", "://x/y"] {
        assert_eq!(get(none), (None, None), "{none:?}");
    }
}
