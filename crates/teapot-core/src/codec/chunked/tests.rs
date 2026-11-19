//! Chunked decoder: size lines, extensions, CRLFs, trailers, limits, and the
//! de-chunking and split properties.

use proptest::prelude::*;

use super::*;

/// How a decode ended.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Ending {
    NeedMore,
    Done(Trailers),
    Error(ChunkError, u64),
}

/// Decodes `input` fed in pieces cut at `cuts`; returns the data, how it
/// ended, and how many bytes were taken in all.
fn decode(limits: Limits, input: &[u8], cuts: &[usize]) -> (Vec<u8>, Ending, usize) {
    let mut decoder = ChunkedDecoder::new(limits);
    let mut points: Vec<usize> = cuts.iter().map(|&c| c.min(input.len())).collect();
    points.extend([0, input.len()]);
    points.sort_unstable();
    points.dedup();
    let mut data = Vec::new();
    let mut taken = 0;
    for pair in points.windows(2) {
        let mut piece = &input[pair[0]..pair[1]];
        loop {
            let (used, step) = decoder.step(piece);
            taken += used;
            assert!(decoder.buffered_len() <= limits.max_head_bytes + decoder.max_line() + 1);
            match step {
                Decoded::Data(range) => data.extend_from_slice(&piece[range]),
                Decoded::NeedMore => {
                    assert_eq!(used, piece.len());
                    break;
                }
                Decoded::Done(trailers) => return (data, Ending::Done(*trailers), taken),
                Decoded::Error(error, at) => return (data, Ending::Error(error, at), taken),
            }
            piece = &piece[used..];
        }
    }
    (data, Ending::NeedMore, taken)
}

fn ok(input: &[u8]) -> (Vec<u8>, Trailers, usize) {
    match decode(Limits::default(), input, &[]) {
        (data, Ending::Done(trailers), taken) => (data, trailers, taken),
        other => panic!("{}: {other:?}", input.escape_ascii()),
    }
}

fn error(input: &[u8]) -> (ChunkError, u64) {
    match decode(Limits::default(), input, &[]) {
        (_, Ending::Error(error, at), _) => (error, at),
        other => panic!("{}: {other:?}", input.escape_ascii()),
    }
}

#[test]
fn simple_body_and_bytes_after_it() {
    let input = b"5\r\nhello\r\n6\r\n world\r\n0\r\n\r\nGET / HTTP/1.1\r\n";
    let (data, trailers, taken) = ok(input);
    assert_eq!(data, b"hello world");
    assert_eq!(&input[taken..], b"GET / HTTP/1.1\r\n");
    assert_eq!(
        trailers,
        Trailers {
            headers: Headers::new(),
            raw: b"\r\n".to_vec(),
            anomalies: Vec::new()
        }
    );
}

#[test]
fn hex_sizes_in_any_case_and_with_leading_zeros() {
    let body = vec![b'x'; 0xab];
    let mut input = b"00Ab\r\n".to_vec();
    input.extend_from_slice(&body);
    input.extend_from_slice(b"\r\n0000000000000000\r\n\r\n");
    assert_eq!(ok(&input).0, body);
}

#[test]
fn size_lines_that_a_next_hop_could_read_differently_are_refused() {
    let cases: &[&[u8]] = &[
        b"\r\n",                  // no digits
        b"-5\r\n",                // sign
        b"+5\r\n",                // sign
        b"0x5\r\n",               // prefix
        b" 5\r\n",                // leading space
        b"5 \r\n",                // trailing space, no extension
        b"5\t\r\n",               // trailing tab
        b"5\n",                   // bare LF
        b"5\r\r\n",               // lone CR
        b"5\rx\r\n",              // lone CR
        b"g\r\n",                 // not hex
        b"5g\r\n",                // junk after the size
        b"5,6\r\n",               // list
        b"00000000000000005\r\n", // 17 digits
        b"fffffffffffffffff\r\n", // overflows a u64
    ];
    for line in cases {
        let mut input = line.to_vec();
        input.extend_from_slice(b"hello\r\n0\r\n\r\n");
        assert_eq!(
            error(&input),
            (ChunkError::InvalidSize, 0),
            "{}",
            line.escape_ascii()
        );
    }
}

#[test]
fn a_long_size_line_without_extensions_is_cut_at_the_limit() {
    let limits = Limits::default().with_max_chunk_extension_bytes(8);
    let input = vec![b'0'; 1000];
    let (_, ending, taken) = decode(limits, &input, &[]);
    assert_eq!(ending, Ending::Error(ChunkError::InvalidSize, 0));
    assert_eq!(taken, MAX_CHUNK_SIZE_DIGITS + 8 + 2 + 1);
}

#[test]
fn extensions_are_tolerated_and_recorded_once() {
    let input = b"5;a=1\r\nhello\r\n1 ; b = \"q\\\"x\" ;c\r\n!\r\n0;last\r\n\r\n";
    let mut decoder = ChunkedDecoder::new(Limits::default());
    let mut data = Vec::new();
    let mut rest = &input[..];
    loop {
        let (used, step) = decoder.step(rest);
        match step {
            Decoded::Data(range) => data.extend_from_slice(&rest[range]),
            Decoded::Done(_) => break,
            other => panic!("{other:?}"),
        }
        rest = &rest[used..];
    }
    assert_eq!(data, b"hello!");
    assert_eq!(
        decoder.anomalies(),
        &[Anomaly::new(AnomalyKind::ChunkExtension).at(0)]
    );
}

#[test]
fn malformed_extensions_are_refused() {
    let cases: &[&[u8]] = &[
        b"5;\r\n",           // no name
        b"5;=1\r\n",         // no name
        b"5;a=\r\n",         // no value
        b"5;a=\"x\r\n",      // unterminated quote
        b"5;a b\r\n",        // two names
        b"5;a \r\n",         // trailing whitespace
        b"5;a=1;\r\n",       // dangling semicolon
        b"5;a(b)\r\n",       // not a token
        b"5;a=\"\x01\"\r\n", // control byte in a quoted string
    ];
    for line in cases {
        let mut input = line.to_vec();
        input.extend_from_slice(b"hello\r\n0\r\n\r\n");
        assert_eq!(
            error(&input),
            (ChunkError::InvalidExtension, 0),
            "{}",
            line.escape_ascii()
        );
    }
}

#[test]
fn extensions_over_the_limit_are_refused() {
    let limits = Limits::default().with_max_chunk_extension_bytes(8);
    // Exactly at the limit: accepted.
    let (data, ending, _) = decode(limits, b"1;abcdefg\r\nx\r\n0\r\n\r\n", &[]);
    assert!(matches!(ending, Ending::Done(_)), "{ending:?}");
    assert_eq!(data, b"x");
    // One over, with the line complete.
    let (_, ending, _) = decode(limits, b"1;abcdefgh\r\nx\r\n0\r\n\r\n", &[]);
    assert_eq!(
        ending,
        Ending::Error(ChunkError::ExtensionTooLong { limit: 8 }, 0)
    );
    // An endless extension stops at the line bound.
    let mut endless = b"1;".to_vec();
    endless.extend(std::iter::repeat_n(b'a', 10_000));
    let (_, ending, taken) = decode(limits, &endless, &[]);
    assert_eq!(
        ending,
        Ending::Error(ChunkError::ExtensionTooLong { limit: 8 }, 0)
    );
    assert!(taken <= MAX_CHUNK_SIZE_DIGITS + 8 + 3);
}

#[test]
fn chunk_data_must_be_followed_by_crlf() {
    assert_eq!(
        error(b"5\r\nhelloX\r\n0\r\n\r\n"),
        (ChunkError::MissingCrlf, 8)
    );
    assert_eq!(
        error(b"5\r\nhello\rX0\r\n\r\n"),
        (ChunkError::MissingCrlf, 9)
    );
    assert_eq!(
        error(b"5\r\nhello\n0\r\n\r\n"),
        (ChunkError::MissingCrlf, 8)
    );
    // A chunk longer than declared.
    assert_eq!(
        error(b"3\r\nhello\r\n0\r\n\r\n"),
        (ChunkError::MissingCrlf, 6)
    );
}

#[test]
fn trailers_are_read_and_kept() {
    let input = b"1\r\nx\r\n0\r\nExpires: never\r\nX-Sum : 1\r\n\r\nNEXT";
    let (data, trailers, taken) = ok(input);
    assert_eq!(data, b"x");
    assert_eq!(&input[taken..], b"NEXT");
    let got: Vec<(&[u8], &[u8])> = trailers
        .headers
        .iter()
        .map(|h| (h.name(), h.value()))
        .collect();
    assert_eq!(
        got,
        vec![(&b"Expires"[..], &b"never"[..]), (b"X-Sum", b"1")]
    );
    assert_eq!(trailers.raw, b"Expires: never\r\nX-Sum : 1\r\n\r\n");
    // `X-Sum :` starts at body offset 9 + 16, its space at 30.
    assert_eq!(
        trailers.anomalies,
        vec![
            Anomaly::new(AnomalyKind::WhitespaceBeforeColon)
                .at(30)
                .on_header(1)
        ]
    );
}

#[test]
fn trailer_lines_must_end_in_crlf() {
    assert_eq!(
        error(b"0\r\nA: b\n\r\n"),
        (ChunkError::TrailerLineEnding, 3)
    );
    assert_eq!(error(b"0\r\n\n"), (ChunkError::TrailerLineEnding, 3));
    assert_eq!(
        error(b"0\r\nA: b\rc\r\n\r\n"),
        (ChunkError::TrailerLineEnding, 3)
    );
}

#[test]
fn trailers_over_the_head_limits_are_refused() {
    let limits = Limits::default()
        .with_max_head_bytes(32)
        .with_max_header_lines(2);
    let (_, ending, _) = decode(limits, b"0\r\nA: 1\r\nB: 2\r\nC: 3\r\n\r\n", &[]);
    assert!(
        matches!(ending, Ending::Error(ChunkError::TrailersTooLarge, _)),
        "{ending:?}"
    );
    let mut long = b"0\r\nA: ".to_vec();
    long.extend(std::iter::repeat_n(b'a', 1000));
    let (_, ending, taken) = decode(limits, &long, &[]);
    assert!(
        matches!(ending, Ending::Error(ChunkError::TrailersTooLarge, _)),
        "{ending:?}"
    );
    assert!(taken <= 3 + 32);
}

#[test]
fn after_done_nothing_more_is_taken_and_errors_repeat() {
    let mut decoder = ChunkedDecoder::new(Limits::default());
    let (_, step) = decoder.step(b"0\r\n\r\n");
    assert!(matches!(step, Decoded::Done(_)));
    assert!(decoder.is_done());
    assert_eq!(decoder.step(b"more"), (0, Decoded::NeedMore));

    let mut decoder = ChunkedDecoder::new(Limits::default());
    let first = decoder.step(b"z\r\n");
    assert_eq!(first, (3, Decoded::Error(ChunkError::InvalidSize, 0)));
    assert_eq!(
        decoder.step(b"more"),
        (0, Decoded::Error(ChunkError::InvalidSize, 0))
    );
}

#[test]
fn every_error_has_a_framing_breaking_kind() {
    for error in [
        ChunkError::InvalidSize,
        ChunkError::InvalidExtension,
        ChunkError::ExtensionTooLong { limit: 1 },
        ChunkError::MissingCrlf,
        ChunkError::TrailerLineEnding,
        ChunkError::TrailersTooLarge,
    ] {
        assert!(error.anomaly_kind().breaks_framing(), "{error}");
    }
}

/// Chunks `body` at the given sizes (cycled), with optional extensions on
/// some size lines and optional trailers.
fn chunk(body: &[u8], sizes: &[usize], ext: bool, trailers: &[(String, String)]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut rest = body;
    let mut i = 0;
    while !rest.is_empty() {
        let n = sizes
            .get(i % sizes.len().max(1))
            .copied()
            .unwrap_or(1)
            .clamp(1, rest.len());
        out.extend_from_slice(format!("{n:x}").as_bytes());
        if ext && i % 2 == 0 {
            out.extend_from_slice(b";n=\"v\"");
        }
        out.extend_from_slice(b"\r\n");
        out.extend_from_slice(&rest[..n]);
        out.extend_from_slice(b"\r\n");
        rest = &rest[n..];
        i += 1;
    }
    out.extend_from_slice(b"0\r\n");
    for (name, value) in trailers {
        out.extend_from_slice(format!("{name}: {value}\r\n").as_bytes());
    }
    out.extend_from_slice(b"\r\n");
    out
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    /// De-chunking a randomly chunked body returns the original, the
    /// trailers, and exactly the bytes after it, however the input is split.
    #[test]
    fn dechunking_returns_the_original(
        body in proptest::collection::vec(any::<u8>(), 0..2048),
        sizes in proptest::collection::vec(1usize..300, 1..8),
        ext in any::<bool>(),
        trailers in proptest::collection::vec(("[A-Za-z][A-Za-z0-9-]{0,8}", "[ -~]{0,12}"), 0..3),
        after in proptest::collection::vec(any::<u8>(), 0..32),
        cuts in proptest::collection::vec(0usize..4096, 0..12),
    ) {
        let trailers: Vec<(String, String)> = trailers
            .into_iter()
            .map(|(n, v)| (n, v.trim_matches([' ', '\t']).to_owned()))
            .collect();
        let wire = chunk(&body, &sizes, ext, &trailers);
        let mut input = wire.clone();
        input.extend_from_slice(&after);
        let (data, ending, taken) = decode(Limits::default(), &input, &cuts);
        prop_assert_eq!(&data, &body);
        prop_assert_eq!(taken, wire.len());
        let Ending::Done(got) = ending else {
            return Err(TestCaseError::fail(format!("{ending:?}")));
        };
        let names: Vec<(Vec<u8>, Vec<u8>)> = got.headers.iter().map(|h| (h.name().to_vec(), h.value().to_vec())).collect();
        let expected: Vec<(Vec<u8>, Vec<u8>)> = trailers.iter().map(|(n, v)| (n.clone().into_bytes(), v.clone().into_bytes())).collect();
        prop_assert_eq!(names, expected);
    }

    /// Arbitrary bytes: no panic, bounded buffers, and the same result
    /// however the input is split.
    #[test]
    fn arbitrary_bytes_split_anywhere_agree(
        input in proptest::collection::vec(prop_oneof![
            4 => any::<u8>(),
            2 => Just(b'\r'), 2 => Just(b'\n'), 2 => Just(b'0'), 1 => Just(b';'), 1 => Just(b'a'),
        ], 0..512),
        cuts in proptest::collection::vec(0usize..512, 0..12),
    ) {
        let limits = Limits::default().with_max_head_bytes(64).with_max_header_lines(4).with_max_chunk_extension_bytes(16);
        let whole = decode(limits, &input, &[]);
        let split = decode(limits, &input, &cuts);
        prop_assert_eq!(&whole, &split);
        let every_byte: Vec<usize> = (1..input.len()).collect();
        prop_assert_eq!(&whole, &decode(limits, &input, &every_byte));
    }
}
