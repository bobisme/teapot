//! Property tests for the codec across modules (bn-24k): parse, serialize and
//! parse again; the smuggling invariant; the raw writer. The checks live in
//! `codec_props/cross.rs`, which the `roundtrip` and `raw` fuzz targets
//! include, so a fuzz finding replays here as an ordinary test. Per-module
//! properties (split points, chunked round trips, hostile headers) stay in
//! each module's own tests.
//!
//! Regression inputs from the fuzzer go in `tests/corpus/regress/`: see the
//! fuzz README.

#[path = "codec_props/cross.rs"]
mod cross;

use cross::{Outcome, Setup, check_raw, check_roundtrip};
use proptest::prelude::*;
use proptest::test_runner::TestRunner;

fn read_dir(sub: &str) -> Vec<(String, Vec<u8>)> {
    let dir = format!("{}/tests/corpus/{sub}", env!("CARGO_MANIFEST_DIR"));
    let mut files: Vec<_> = std::fs::read_dir(&dir).map_or_else(
        |_| Vec::new(),
        |entries| entries.filter_map(Result::ok).map(|e| e.path()).collect(),
    );
    files.sort();
    files
        .into_iter()
        .filter(|p| p.is_file() && p.extension().is_some_and(|e| e == "http" || e == "bin"))
        .map(|p| {
            let name = p
                .file_name()
                .map_or_else(String::new, |n| n.to_string_lossy().into_owned());
            (name, std::fs::read(&p).unwrap_or_default())
        })
        .collect()
}

/// Every corpus file that is a message stream, with whether it is a response.
fn corpus() -> Vec<(String, Vec<u8>, bool)> {
    let mut all = Vec::new();
    for sub in ["heads", "bodies"] {
        for (name, bytes) in read_dir(sub) {
            let response = name.starts_with("resp_");
            all.push((format!("{sub}/{name}"), bytes, response));
        }
    }
    assert!(all.len() > 50, "corpus not found");
    all
}

/// The setups to try on one corpus file: every limit, hop and persistence, and
/// for a response each method it may answer.
fn setups(response: bool) -> Vec<Setup> {
    let mut all = Vec::new();
    for control in 0..64u8 {
        if (control & 1 == 1) == response {
            all.push(Setup::from_control(control, usize::from(control) / 3));
        }
    }
    all
}

#[test]
fn corpus_roundtrips_and_is_not_vacuous() {
    let mut checked = 0;
    let mut forwardable = std::collections::BTreeSet::new();
    for (name, bytes, response) in corpus() {
        for setup in setups(response) {
            if check_roundtrip(&setup, &bytes) == Outcome::Checked {
                checked += 1;
                forwardable.insert(name.clone());
            }
            check_raw(&setup, &bytes);
        }
    }
    assert!(
        forwardable.len() >= 20,
        "only {} corpus files were checked end to end: {forwardable:?}",
        forwardable.len()
    );
    assert!(checked >= 500, "only {checked} checks reached the re-read");
}

/// Inputs saved from fuzz findings: first byte is the control byte (see the
/// `roundtrip` target), the rest the input.
#[test]
fn regression_inputs() {
    for (name, data) in read_dir("regress") {
        let Some((&control, input)) = data.split_first() else {
            continue;
        };
        let setup = Setup::from_control(control, usize::from(control >> 6));
        let _ = check_roundtrip(&setup, input);
        check_raw(&setup, input);
        println!("regress/{name}: ok");
    }
}

// ---- generated messages ---------------------------------------------------

fn pick<T: Clone + std::fmt::Debug + 'static>(items: &[T]) -> BoxedStrategy<T> {
    proptest::sample::select(items.to_vec()).boxed()
}

fn token() -> BoxedStrategy<String> {
    pick(
        &[
            "X-A",
            "x-b",
            "Accept",
            "Cookie",
            "X-Forwarded-For",
            "Via",
            "Etag",
            "A",
        ]
        .map(String::from),
    )
}

fn value() -> BoxedStrategy<String> {
    pick(&["1", "a b", "text/html", "", " x ", "a,b", "\"q\"", "x\ty"].map(String::from))
}

/// One header line, in the forms that matter for framing and hop-by-hop
/// handling, some of them hostile.
fn header_line() -> BoxedStrategy<String> {
    prop_oneof![
        8 => (token(), value()).prop_map(|(n, v)| format!("{n}: {v}\r\n")),
        3 => pick(&[
            "Content-Length: 0", "Content-Length: 5", "content-length: 7", "Content-Length: 3, 3",
            "Content-Length: 1, 2", "Content-Length: +5", "Content-Length: abc", "Content-Length: ",
            "Content-Length: 99999999999999999999", "Content-Length : 5",
            "Transfer-Encoding: chunked", "Transfer-Encoding: gzip, chunked",
            "Transfer-Encoding: chunked, chunked", "Transfer-Encoding: identity",
            "Transfer-Encoding: xchunked", "Transfer-Encoding:", "Transfer-Encoding : chunked",
            "TE: trailers", "Trailer: X-T",
        ].map(String::from)).prop_map(|l| format!("{l}\r\n")),
        4 => pick(&[
            "Connection: close", "Connection: keep-alive", "Connection: X-A, close",
            "Connection: Upgrade", "Upgrade: websocket", "Keep-Alive: timeout=5",
            "Proxy-Connection: keep-alive", "Proxy-Authorization: Basic eA==",
            "Host: example.com", "Host: other.test:8080", "host: a", "Expect: 100-continue",
        ].map(String::from)).prop_map(|l| format!("{l}\r\n")),
        1 => pick(&[
            "X: a\r\n b\r\n", "X: a\r\n\tb\r\n", "bad line\r\n", "X: a\nY: b\r\n", "X: a\rb\r\n",
            ": empty\r\n", "X Y: z\r\n", "X: \0\r\n", "Host: a\r\nHost: b\r\n",
        ].map(String::from)),
    ]
    .boxed()
}

fn request_start() -> BoxedStrategy<String> {
    let method = pick(
        &[
            "GET", "POST", "HEAD", "CONNECT", "OPTIONS", "PUT", "g e", "",
        ]
        .map(String::from),
    );
    let target = pick(
        &[
            "/",
            "/a/b?c=d",
            "http://h.test/p",
            "http://u:p@h.test:81/",
            "http://h.test",
            "h.test:443",
            "*",
            "",
            "/a b",
        ]
        .map(String::from),
    );
    let version = pick(
        &[
            "HTTP/1.1", "HTTP/1.1", "HTTP/1.0", "HTTP/1.2", "http/1.1", "HTTP/2.0",
        ]
        .map(String::from),
    );
    (method, target, version)
        .prop_map(|(m, t, v)| format!("{m} {t} {v}\r\n"))
        .boxed()
}

fn response_start() -> BoxedStrategy<String> {
    let status = pick(
        &[
            "200", "204", "304", "100", "101", "404", "301", "199", "600", "20", "2000",
        ]
        .map(String::from),
    );
    let reason = pick(&["OK", "", "No Content", "x\ty"].map(String::from));
    let version = pick(&["HTTP/1.1", "HTTP/1.0", "HTTP/1.2"].map(String::from));
    (version, status, reason)
        .prop_map(|(v, s, r)| format!("{v} {s} {r}\r\n"))
        .boxed()
}

/// A body after the head: none, bytes as they are, with a matching
/// `Content-Length`, or chunked with a matching `Transfer-Encoding`.
fn message(start: BoxedStrategy<String>) -> BoxedStrategy<Vec<u8>> {
    let body = proptest::collection::vec(any::<u8>(), 0..24);
    let chunks = proptest::collection::vec(1usize..8, 0..4);
    let trailers =
        pick(&["", "X-T: 1\r\n", "Content-Length: 4\r\n", "A: b\r\n c\r\n"].map(String::from));
    (
        start,
        proptest::collection::vec(header_line(), 0..6),
        0u8..4,
        body,
        chunks,
        trailers,
        proptest::collection::vec(any::<u8>(), 0..8),
    )
        .prop_map(|(start, headers, mode, body, chunks, trailers, tail)| {
            let mut out = start.into_bytes();
            for line in headers {
                out.extend_from_slice(line.as_bytes());
            }
            match mode {
                0 => {
                    out.extend_from_slice(b"\r\n");
                    out.extend_from_slice(&body);
                }
                1 => {
                    out.extend_from_slice(
                        format!("Content-Length: {}\r\n\r\n", body.len()).as_bytes(),
                    );
                    out.extend_from_slice(&body);
                }
                2 => {
                    out.extend_from_slice(b"Transfer-Encoding: chunked\r\n\r\n");
                    let mut rest = &body[..];
                    for size in chunks.iter().cycle().take(chunks.len().max(1) * 3) {
                        let n = (*size).min(rest.len());
                        if n == 0 {
                            break;
                        }
                        out.extend_from_slice(format!("{n:x}\r\n").as_bytes());
                        out.extend_from_slice(&rest[..n]);
                        out.extend_from_slice(b"\r\n");
                        rest = &rest[n..];
                    }
                    out.extend_from_slice(b"0\r\n");
                    out.extend_from_slice(trailers.as_bytes());
                    out.extend_from_slice(b"\r\n");
                }
                _ => out.extend_from_slice(b"\r\n"),
            }
            out.extend_from_slice(&tail);
            out
        })
        .boxed()
}

fn any_setup(response: bool) -> BoxedStrategy<Setup> {
    (any::<u8>(), 0usize..40)
        .prop_map(move |(control, cut)| {
            Setup::from_control((control & !1) | u8::from(response), cut)
        })
        .boxed()
}

fn inputs(response: bool) -> BoxedStrategy<(Setup, Vec<u8>)> {
    let start = if response {
        response_start()
    } else {
        request_start()
    };
    (any_setup(response), message(start)).boxed()
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(4000))]

    #[test]
    fn requests_roundtrip((setup, bytes) in inputs(false)) {
        check_roundtrip(&setup, &bytes);
        check_raw(&setup, &bytes);
    }

    #[test]
    fn responses_roundtrip((setup, bytes) in inputs(true)) {
        check_roundtrip(&setup, &bytes);
        check_raw(&setup, &bytes);
    }

    #[test]
    fn arbitrary_bytes_never_break_the_invariants(
        control in any::<u8>(),
        bytes in proptest::collection::vec(any::<u8>(), 0..300),
    ) {
        let setup = Setup::from_control(control, usize::from(control >> 4));
        check_roundtrip(&setup, &bytes);
        check_raw(&setup, &bytes);
    }

    /// Corpus files with a few byte edits: the odd heads one byte from valid.
    #[test]
    fn mutated_corpus_keeps_the_invariants(
        pick in any::<prop::sample::Index>(),
        control in any::<u8>(),
        edits in proptest::collection::vec((any::<prop::sample::Index>(), any::<u8>(), 0u8..3), 0..4),
    ) {
        let corpus = corpus();
        let (_, original, response) = &corpus[pick.index(corpus.len())];
        let mut bytes = original.clone();
        for (at, byte, how) in edits {
            if bytes.is_empty() { break; }
            let i = at.index(bytes.len());
            match how {
                0 => bytes[i] = byte,
                1 => bytes.insert(i, byte),
                _ => { bytes.remove(i); }
            }
        }
        let setup = Setup::from_control((control & !1) | u8::from(*response), usize::from(control >> 4));
        check_roundtrip(&setup, &bytes);
        check_raw(&setup, &bytes);
    }
}

/// The generators reach the re-read (the properties are not satisfied by
/// everything being refused).
#[test]
fn generated_messages_mostly_reach_the_reread() {
    for response in [false, true] {
        let mut runner = TestRunner::deterministic();
        let strategy = inputs(response);
        let mut counts = std::collections::BTreeMap::new();
        for _ in 0..1500 {
            let Ok(tree) = strategy.new_tree(&mut runner) else {
                continue;
            };
            let (setup, bytes) = tree.current();
            *counts
                .entry(format!("{:?}", check_roundtrip(&setup, &bytes)))
                .or_insert(0usize) += 1;
        }
        let checked = counts.get("Checked").copied().unwrap_or(0);
        eprintln!("response {response}: {counts:?}");
        assert!(
            checked >= 300,
            "response {response}: only {checked} of 1500 reached the re-read: {counts:?}"
        );
        assert!(
            counts.get("NotForwardable").copied().unwrap_or(0) >= 100,
            "{counts:?}"
        );
    }
}
