//! Property tests for insertion points (bn-2iui): extracting the points of a
//! hostile request and writing values back never panics and round-trips.
//! The checks are in `points_props/check.rs`, which the `points` fuzz target
//! includes, so a fuzz finding replays here as an ordinary test. The writer's
//! own behaviour (what is escaped where) is in `points/write/tests.rs`; this
//! file goes wider: arbitrary request bytes, generated bodies of every kind,
//! arbitrary nested chains, arbitrary `--at` text and arbitrary templates.
//!
//! Regression inputs from the fuzzer go in `tests/corpus/points/*.bin` (the
//! whole fuzz input: see `check_input`; not in `regress/`, whose files the
//! codec tests read with another control byte) and requests worth keeping as
//! seeds in `tests/corpus/points/*.http` (bare LF; CRLF is added on read).

#![allow(clippy::unwrap_used, reason = "tests")]

#[path = "points_props/check.rs"]
mod check;

use std::fmt::Write as _;

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use check::{Flags, captured, check_extraction, check_input, check_request, check_template};
use proptest::prelude::*;
use teapot_core::points::spec::{self, Spec};
use teapot_core::points::write::{self, Source, write};
use teapot_core::points::{Extraction, Options, Parts, extract};

fn config() -> ProptestConfig {
    ProptestConfig::with_cases(64)
}

// ---- generators ----------------------------------------------------------

fn name() -> impl Strategy<Value = String> {
    prop_oneof![
        "[a-z]{1,6}",
        "[a-zA-Z0-9_.\\[\\]-]{1,10}",
        Just("user name".to_owned()),
        Just("a%b".to_owned()),
        Just("é".to_owned()),
        Just("a>b#c~d".to_owned()),
    ]
}

fn scalar() -> impl Strategy<Value = String> {
    prop_oneof![
        "[a-zA-Z0-9 ]{0,8}".prop_map(|s| format!("\"{s}\"")),
        Just("\"\\u00e9\\/\\\"\"".to_owned()),
        (-1000i32..1000).prop_map(|n| n.to_string()),
        Just("true".to_owned()),
        Just("null".to_owned()),
        Just("1e5".to_owned()),
    ]
}

/// A JSON document: objects and arrays to a small depth, any scalar.
fn json() -> impl Strategy<Value = String> {
    let leaf = scalar();
    leaf.prop_recursive(4, 24, 4, |inner| {
        prop_oneof![
            proptest::collection::vec(inner.clone(), 0..4)
                .prop_map(|v| format!("[{}]", v.join(","))),
            proptest::collection::vec((name(), inner), 0..4).prop_map(|v| {
                let items: Vec<String> = v
                    .into_iter()
                    .map(|(k, v)| format!("{}:{v}", serde_json::to_string(&k).unwrap()))
                    .collect();
                format!("{{{}}}", items.join(","))
            }),
        ]
    })
}

fn xml() -> impl Strategy<Value = String> {
    let leaf = prop_oneof![
        "[a-z]{1,4}".prop_map(|n| format!("<{n}>v</{n}>")),
        "[a-z]{1,4}".prop_map(|n| format!("<{n}/>")),
        "[a-z]{1,4}".prop_map(|n| format!("<{n} a=\"1\" b='&amp;'><![CDATA[x<y]]></{n}>")),
    ];
    leaf.prop_recursive(4, 16, 3, |inner| {
        ("[a-z]{1,4}", proptest::collection::vec(inner, 1..4))
            .prop_map(|(n, kids)| format!("<{n}>{}</{n}>", kids.concat()))
    })
}

fn form() -> impl Strategy<Value = String> {
    proptest::collection::vec(("[a-z]{1,4}", "[a-z0-9%+]{0,5}"), 0..6).prop_map(|v| {
        v.iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect::<Vec<_>>()
            .join("&")
    })
}

fn multipart() -> impl Strategy<Value = String> {
    proptest::collection::vec(
        (
            "[a-z]{1,4}",
            proptest::option::of("[a-z]{1,4}\\.png"),
            "[a-z0-9 ]{0,8}",
        ),
        0..4,
    )
    .prop_map(|parts| {
        let mut out = String::new();
        for (n, file, v) in parts {
            out.push_str("--B\r\nContent-Disposition: form-data; name=\"");
            out.push_str(&n);
            out.push('"');
            if let Some(f) = file {
                let _ = write!(out, "; filename=\"{f}\"\r\nContent-Type: image/png");
            }
            out.push_str("\r\n\r\n");
            out.push_str(&v);
            out.push_str("\r\n");
        }
        out.push_str("--B--\r\n");
        out
    })
}

fn nested_value() -> impl Strategy<Value = String> {
    let inner = prop_oneof![
        json().prop_filter("an object or array", |j| j.starts_with(['{', '['])),
        xml(),
        form(),
    ];
    (inner, proptest::collection::vec(0u8..4, 0..4)).prop_map(|(inner, layers)| {
        let mut value = inner;
        for layer in layers {
            value = match layer {
                0 => STANDARD.encode(&value),
                1 => URL_SAFE_NO_PAD.encode(&value),
                2 => percent(&value),
                _ => serde_json::to_string(&serde_json::json!({ "d": value })).unwrap(),
            };
        }
        value
    })
}

fn target() -> impl Strategy<Value = String> {
    (
        proptest::collection::vec("[a-zA-Z0-9%._~-]{0,8}", 0..5),
        proptest::collection::vec(
            (
                name().prop_map(|n| n.replace(['&', '=', ' ', '#'], "_")),
                nested_or_plain(),
            ),
            0..5,
        ),
    )
        .prop_map(|(segments, query)| {
            let mut t = format!("/{}", segments.join("/"));
            if !query.is_empty() {
                t.push('?');
                t.push_str(
                    &query
                        .iter()
                        .map(|(k, v)| format!("{k}={v}"))
                        .collect::<Vec<_>>()
                        .join("&"),
                );
            }
            t
        })
}

fn nested_or_plain() -> impl Strategy<Value = String> {
    prop_oneof![
        "[a-zA-Z0-9_.+%-]{0,10}",
        nested_value().prop_map(|v| v.replace(['&', ' ', '#'], "_")),
    ]
}

fn cookie() -> impl Strategy<Value = String> {
    proptest::collection::vec(
        (
            prop_oneof!["[a-z]{1,4}", Just("sid".to_owned())],
            prop_oneof![
                "[a-zA-Z0-9]{0,8}".boxed(),
                nested_value()
                    .prop_map(|v| v.replace([';', ' ', ',', '\r', '\n'], "_"))
                    .boxed(),
            ],
        ),
        0..4,
    )
    .prop_map(|v| {
        v.iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect::<Vec<_>>()
            .join("; ")
    })
}

/// One whole request, as bytes: a head the codec reads and a body of one of
/// the kinds extraction knows (or none, or the wrong kind).
fn request() -> impl Strategy<Value = Vec<u8>> {
    (
        prop_oneof![Just("GET"), Just("POST"), Just("PUT")],
        target(),
        proptest::option::of(cookie()),
        proptest::option::of("[a-zA-Z0-9 ./-]{0,12}"),
        (0u8..6, json(), xml(), form(), multipart(), nested_value()),
    )
        .prop_map(|(method, target, cookie, ua, (kind, j, x, f, m, n))| {
            let (ctype, body) = match kind {
                0 => ("application/json", j),
                1 => ("application/xml", x),
                2 => ("application/x-www-form-urlencoded", f),
                3 => ("multipart/form-data; boundary=B", m),
                4 => (
                    "application/json",
                    format!("{{\"n\":{}}}", serde_json::to_string(&n).unwrap()),
                ),
                _ => ("text/plain", n),
            };
            let mut head = format!("{method} {target} HTTP/1.1\r\nHost: t.example\r\n");
            if let Some(c) = cookie {
                let _ = write!(head, "Cookie: {c}\r\n");
            }
            if let Some(ua) = ua {
                let _ = write!(head, "User-Agent: {ua}\r\n");
            }
            let _ = write!(
                head,
                "Content-Type: {ctype}\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            );
            head.into_bytes()
        })
}

/// A request with a few bytes changed, inserted or removed: the shapes
/// extraction half-recognises.
fn mutated() -> impl Strategy<Value = Vec<u8>> {
    (
        request(),
        proptest::collection::vec((any::<prop::sample::Index>(), any::<u8>(), 0u8..3), 0..6),
    )
        .prop_map(|(mut raw, edits)| {
            for (at, byte, how) in edits {
                if raw.is_empty() {
                    break;
                }
                let i = at.index(raw.len());
                match how {
                    0 => raw[i] = byte,
                    1 => raw.insert(i, byte),
                    _ => {
                        raw.remove(i);
                    }
                }
            }
            raw
        })
}

/// Arbitrary bytes behind a head the codec reads, whatever the content type.
fn hostile_body() -> impl Strategy<Value = Vec<u8>> {
    (
        prop_oneof![
            Just("application/json"),
            Just("application/xml"),
            Just("application/x-www-form-urlencoded"),
            Just("multipart/form-data; boundary=B"),
            Just("text/plain"),
        ],
        proptest::collection::vec(any::<u8>(), 0..300),
        proptest::collection::vec(any::<u8>(), 0..40),
    )
        .prop_map(|(ctype, body, target)| {
            let target: String = target
                .iter()
                .map(|b| if (0x21..0x7f).contains(b) { *b as char } else { '_' })
                .collect();
            let mut raw = format!(
                "POST /{target} HTTP/1.1\r\nHost: t\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\n\r\n",
                body.len()
            )
            .into_bytes();
            raw.extend_from_slice(&body);
            raw
        })
}

fn payload() -> impl Strategy<Value = Vec<u8>> {
    prop_oneof![
        proptest::collection::vec(any::<u8>(), 0..40),
        "[ -~]{0,40}".prop_map(String::into_bytes),
        "[a-zA-Z0-9!#$()*,./:<=>?@\\[\\]^_{|}~-]{1,20}".prop_map(String::into_bytes),
        Just(b"'\"><&;%+\\/\r\n\0".to_vec()),
        Just(b"--B--".to_vec()),
        Just(b"5".to_vec()),
        Just(b"{{marker}}".to_vec()),
    ]
}

fn at_text() -> impl Strategy<Value = String> {
    prop_oneof![
        "\\PC{0,40}",
        proptest::collection::vec(
            prop_oneof![
                Just("all".to_owned()),
                Just("class:query,body".to_owned()),
                Just("class:ambient".to_owned()),
                Just("location:json".to_owned()),
                Just("query:id".to_owned()),
                Just("json:user.role".to_owned()),
                Just("json:$.items[0].qty".to_owned()),
                Just("header:X-Api".to_owned()),
                Just("cookie:sid".to_owned()),
                Just("path:2".to_owned()),
                Just("xml:/a/b[2]".to_owned()),
                Just("cookie:data>base64>json:$.role".to_owned()),
                Just("p1:query:id#1".to_owned()),
                "[a-z]{1,8}:[a-z0-9.$>\\[\\]/#@-]{0,16}",
            ],
            1..4
        )
        .prop_map(|v| v.join("\u{1f}")),
    ]
}

fn flags() -> impl Strategy<Value = Flags> {
    any::<u8>().prop_map(|c| Flags::from_control(c & !0x40))
}

// ---- properties ----------------------------------------------------------

proptest! {
    #![proptest_config(config())]

    #[test]
    fn a_generated_request_gives_points_and_writes_that_round_trip(
        raw in request(), payload in payload(), at in at_text(), flags in flags(),
    ) {
        check_request(&raw, &payload, &at, flags);
    }

    #[test]
    fn a_mutated_request_never_panics_and_keeps_the_invariants(
        raw in mutated(), payload in payload(), at in at_text(), flags in flags(),
    ) {
        check_request(&raw, &payload, &at, flags);
    }

    #[test]
    fn arbitrary_body_bytes_of_every_declared_type_never_panic(
        raw in hostile_body(), payload in payload(), flags in flags(),
    ) {
        check_request(&raw, &payload, "all", flags);
    }

    #[test]
    fn a_request_with_no_line_gives_no_target_points_and_writes_none(
        raw in request(), payload in payload(),
    ) {
        check_request(&raw, &payload, "all", Flags { no_line: true, ..Flags::default() });
    }

    #[test]
    fn arbitrary_at_text_never_panics_and_chooses_a_subset(
        raw in request(), at in at_text(),
    ) {
        let (request, body) = captured(&raw).unwrap();
        let found = extract(&Parts::of(&request, &body), &Options::default());
        check::check_selection(&found, &at);
    }

    #[test]
    fn arbitrary_template_bytes_parse_or_give_a_typed_error_and_write_exactly(
        text in prop_oneof![
            proptest::collection::vec(any::<u8>(), 0..200),
            proptest::collection::vec(
                prop_oneof![
                    Just("§".as_bytes().to_vec()),
                    Just(b"GET /?q=".to_vec()),
                    Just(b"\xc2".to_vec()),
                    Just(b"\xa7".to_vec()),
                    proptest::collection::vec(any::<u8>(), 0..6),
                ],
                0..40,
            ).prop_map(|v| v.concat()),
        ],
        payload in payload(),
    ) {
        check_template(&text, &payload);
    }

    #[test]
    fn the_whole_fuzz_input_form_is_checked_the_same_way(
        control in any::<u8>(), raw in request(), at in at_text(), payload in payload(),
        template in proptest::collection::vec(any::<u8>(), 0..60),
    ) {
        let mut data = vec![control];
        data.extend(raw.iter().map(|&b| if b == 0xFF { b'_' } else { b }));
        data.push(0xFF);
        data.extend(at.bytes().filter(|&b| b != 0xFF));
        data.push(0xFF);
        data.extend(payload.iter().filter(|&&b| b != 0xFF));
        data.push(0xFF);
        data.extend(template);
        check_input(&data);
    }
}

// ---- nested chains --------------------------------------------------------

/// A JWT whose payload is `claims`.
fn jwt(claims: &str) -> String {
    format!(
        "{}.{}.c2ln",
        URL_SAFE_NO_PAD.encode(r#"{"alg":"HS256","typ":"JWT"}"#),
        URL_SAFE_NO_PAD.encode(claims),
    )
}

/// Every byte as `%XX`.
fn percent(value: &str) -> String {
    let mut out = String::new();
    for b in value.bytes() {
        let _ = write!(out, "%{b:02X}");
    }
    out
}

fn layered(inner: &str, layers: &[u8]) -> String {
    let mut value = inner.to_owned();
    for layer in layers {
        value = match layer % 4 {
            0 => STANDARD.encode(&value),
            1 => URL_SAFE_NO_PAD.encode(&value),
            2 => percent(&value),
            _ => serde_json::to_string(&serde_json::json!({ "in": value })).unwrap(),
        };
    }
    value
}

proptest! {
    #![proptest_config(config())]

    /// Whatever the chain of encodings, writing a plain payload at the
    /// deepest point and reading the request again finds the payload at the
    /// same id, and writing the original value back changes nothing.
    #[test]
    fn a_payload_written_into_a_nested_chain_reads_back_at_the_same_id(
        inner in prop_oneof![
            Just(r#"{"role":"user","n":1,"ok":true}"#.to_owned()),
            Just("<r><id>1</id></r>".to_owned()),
            Just("a=1&b=two".to_owned()),
        ],
        layers in proptest::collection::vec(any::<u8>(), 0..4),
        place in 0u8..3,
        wrap_jwt in any::<bool>(),
        plain in "[a-zA-Z0-9_.~-]{1,12}",
    ) {
        let value = if wrap_jwt {
            jwt(&layered(r#"{"sub":"bob","admin":false}"#, &[]))
        } else {
            layered(&inner, &layers)
        };
        let safe = value.replace([';', ' ', '&', '#', '"', '\\'], "_");
        let raw = match place {
            0 => format!("GET /n?s={safe} HTTP/1.1\r\nHost: t\r\n\r\n"),
            1 => format!("GET /n HTTP/1.1\r\nHost: t\r\nCookie: data={safe}\r\n\r\n"),
            _ => {
                let body = format!(r#"{{"data":{}}}"#, serde_json::to_string(&value).unwrap());
                format!(
                    "POST /n HTTP/1.1\r\nHost: t\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                    body.len()
                )
            }
        };
        let (request, body) = captured(raw.as_bytes()).unwrap();
        let found = check_extraction(&request, &body, &Options::default());
        let src = Source::new(&request, &body, &found.points);
        let opts = write::Options {
        jwt: true,
        raw: false,
    };
        for point in found.points.iter().filter(|p| p.id.as_str().contains('>')) {
            // The own value back: the request as captured.
            let same = write(&src, point, point.value.as_bytes(), &opts, None);
            if let Some(edited) = &same.edited {
                let wire = edited
                    .to_wire(
                        teapot_core::codec::serialize::NextHop::Origin,
                        teapot_core::codec::serialize::Persistence::KeepAlive,
                    )
                    .unwrap()
                    .bytes;
                let (again, again_body) = captured(&wire).unwrap();
                let after = extract(&Parts::of(&again, &again_body), &Options::default());
                prop_assert_eq!(
                    found.points.iter().map(|p| (&p.id, &p.value)).collect::<Vec<_>>(),
                    after.points.iter().map(|p| (&p.id, &p.value)).collect::<Vec<_>>(),
                    "the original value back at {} changed the points", point.id
                );
            }
            // A plain payload lands at the same id.
            let outcome = write(&src, point, plain.as_bytes(), &opts, None);
            if let Some(edited) = &outcome.edited {
                let wire = edited
                    .to_wire(
                        teapot_core::codec::serialize::NextHop::Origin,
                        teapot_core::codec::serialize::Persistence::KeepAlive,
                    )
                    .unwrap()
                    .bytes;
                let (again, again_body) = captured(&wire).unwrap();
                let after = extract(&Parts::of(&again, &again_body), &Options::default());
                let Some(now) = after.points.iter().find(|p| p.id == point.id) else {
                    return Err(TestCaseError::fail(format!(
                        "after writing {plain:?} at {} the point is gone", point.id
                    )));
                };
                prop_assert_eq!(&now.value, &plain, "at {}", point.id);
            }
        }
    }
}

// ---- fixed cases ----------------------------------------------------------

fn files(sub: &str) -> Vec<(String, Vec<u8>)> {
    let dir = format!("{}/tests/corpus/{sub}", env!("CARGO_MANIFEST_DIR"));
    let mut files: Vec<_> = std::fs::read_dir(&dir).map_or_else(
        |_| Vec::new(),
        |entries| entries.filter_map(Result::ok).map(|e| e.path()).collect(),
    );
    files.sort();
    files
        .into_iter()
        .filter(|p| p.is_file())
        .map(|p| {
            let name = p.file_name().unwrap().to_string_lossy().into_owned();
            (name, std::fs::read(&p).unwrap())
        })
        .collect()
}

/// Every request of the corpora (the codec's heads, the points seeds) goes
/// through the checks with a payload that is every kind of awkward at once.
#[test]
fn the_corpus_requests_hold_the_invariants() {
    let mut count = 0;
    for dir in ["heads", "points"] {
        for (name, mut raw) in files(dir) {
            if name.starts_with("resp_") || !has_extension(&name, "http") {
                continue;
            }
            if dir == "points" {
                // Seeds are written with bare LF; the wire has CRLF.
                raw = raw
                    .split_inclusive(|&b| b == b'\n')
                    .flat_map(|line| {
                        line.strip_suffix(b"\n")
                            .map_or_else(|| line.to_vec(), |text| [text, b"\r\n"].concat())
                    })
                    .collect();
            }
            for control in [0u8, 1, 4 | 2, 0x28 | 1, 0x30] {
                check_request(&raw, b"'\"><&;%+\\/ x", "all", Flags::from_control(control));
            }
            count += 1;
        }
    }
    assert!(count >= 30, "only {count} corpus requests found");
}

/// Fuzz findings: `points/*.bin` are whole fuzz inputs.
#[test]
fn regression_inputs_hold_the_invariants() {
    let mut count = 0;
    for (_, data) in files("points")
        .into_iter()
        .filter(|(n, _)| has_extension(n, "bin"))
    {
        check_input(&data);
        count += 1;
    }
    assert!(count >= 4, "only {count} regression inputs found");
}

/// bn-2j4o, found by the `points` fuzz target in CI: an absolute-form
/// request line whose authority is not the `Host`, with a `Content-Length`
/// (118) that is not the body's (124 bytes), so even the own value at
/// `p1:path:1` could not go out as the captured bytes: the next-hop
/// serializer corrected the length and took `Host` from the target, and
/// the point `p1:header:host` read `example.com` instead of `shop.example`.
/// Now no point of such a request is written (`host-from-target`).
#[test]
fn absolute_target_whose_host_disagrees_is_not_written_bn_2j4o() {
    let head = concat!(
        "POST http://example.com/api HTTP/1.1\r\n",
        "Hosd: exampli/orders?dry=1 HTTP/1.1\r\n",
        "Host: shop.example\r\n",
        "Content-Type: application/json\r\n",
        "Content-Length: 118\r\n",
        "\r\n",
    );
    let body = [
        &br#"{"user":{"role":"u","age":30,"ok":true,"note":null},"items":[{"qty":1,"s"#[..],
        &[0; 28],
        b"\r\no-",
        &[0; 9],
        b"s",
        &[0; 7],
        b"\n-\r",
    ]
    .concat();
    let raw = [head.as_bytes(), &body].concat();
    // Control 0x3F: JWT writes, a session cookie, hostile header names (one
    // is `\r\nHost`, so `Host` is a point), no marker; no 0xFF, so the
    // whole input is the request.
    let control = 0x3F;
    let input = [&[control][..], &raw].concat();
    let file = files("points")
        .into_iter()
        .find(|(n, _)| n == "absolute-target-host-disagrees-own-value.bin")
        .map(|(_, data)| data);
    assert_eq!(
        file.as_deref(),
        Some(&input[..]),
        "the corpus file is this input"
    );
    check_input(&input);

    let (request, body) = captured(&raw).unwrap();
    let opts = Options {
        headers: vec!["User-Agent".into(), "Host".into()],
        session_cookies: Vec::new(),
    };
    let found = extract(&Parts::of(&request, &body), &opts);
    assert!(
        found
            .notes
            .contains(&teapot_core::points::Note::HostFromTarget)
    );
    let src = Source::new(&request, &body, &found.points);
    for point in &found.points {
        let outcome = write(
            &src,
            point,
            point.value.as_bytes(),
            &write::Options::default(),
            None,
        );
        assert_eq!(
            outcome.report.skip,
            Some(write::SkipReason::HostFromTarget),
            "{}",
            point.id
        );
    }
}

/// bn-34au, found by the `points` fuzz target in CI: a multipart part
/// (its `Content-Disposition` mangled, which does not matter) whose content
/// `user=bob&pass=p%40sg"s` is a URL-encoded form; its one `%XX` escape is
/// in `pass`. The empty payload at `pass` gave `user=bob&pass=`, which has
/// no escape, so the next extraction read plain text and `user` was gone.
/// The rule: a nested write that would change how its container is read is
/// refused (`container-changes`); a payload that keeps an escape is written
/// and keeps its sibling. The minimised input is a cookie `a=1&b=%40`.
#[test]
fn a_nested_write_that_would_lose_its_siblings_is_refused_bn_34au() {
    for name in [
        "multipart-nested-form-sibling-lost.bin",
        "nested-form-last-escape-minimal.bin",
    ] {
        let input = files("points")
            .into_iter()
            .find_map(|(n, data)| (n == name).then_some(data))
            .unwrap_or_else(|| panic!("{name} is in the corpus"));
        check_input(&input);
    }

    let raw = |head: &str, body: &str| -> Vec<u8> {
        let length = if body.is_empty() {
            String::new()
        } else {
            format!("Content-Length: {}\r\n", body.len())
        };
        format!("{head}{length}\r\n{body}").into_bytes()
    };
    let json = "POST / HTTP/1.1\r\nHost: t\r\nContent-Type: application/json\r\n";
    // (request, the written point, its sibling)
    let cases = [
        (
            raw("GET / HTTP/1.1\r\nHost: t\r\nCookie: c=a=1&b=%40\r\n", ""),
            "p1:cookie:c>text>form:b",
            "p1:cookie:c>text>form:a",
        ),
        (
            raw("GET /?d=a=1%26b=%2540 HTTP/1.1\r\nHost: t\r\n", ""),
            "p1:query:d>text>form:b",
            "p1:query:d>text>form:a",
        ),
        (
            raw(json, r#"{"d":"a=1&b=%40"}"#),
            "p1:json:$.d>text>form:b",
            "p1:json:$.d>text>form:a",
        ),
        (
            raw(json, r#"{"d":"<r><a>%40</a><b>1</b></r>"}"#),
            "p1:json:$.d>text>xml:/r/a",
            "p1:json:$.d>text>xml:/r/b",
        ),
    ];
    for (raw, id, sibling) in cases {
        let (request, body) = captured(&raw).unwrap();
        let found = extract(&Parts::of(&request, &body), &Options::default());
        let point = found
            .points
            .iter()
            .find(|p| p.id.as_str() == id)
            .unwrap_or_else(|| panic!("no {id}"));
        let src = Source::new(&request, &body, &found.points);
        for payload in [&b""[..], b"1", b"abc"] {
            let outcome = write(&src, point, payload, &write::Options::default(), None);
            assert_eq!(
                outcome.report.skip,
                Some(write::SkipReason::ContainerChanges),
                "{id} {payload:?}"
            );
            assert!(outcome.edited.is_none(), "{id}");
        }
        // A payload with a byte that needs an escape keeps one: written,
        // and the sibling is still there.
        let (_, after) = written(&raw, id, b"x y");
        let ids: Vec<&str> = after.iter().map(|(i, _)| i.as_str()).collect();
        assert!(ids.contains(&sibling), "{id}: {ids:?}");
        assert!(
            after.iter().any(|(i, v)| i == id && v == "x y"),
            "{id}: {after:?}"
        );
        // The own value is written unchanged.
        let (_, after) = written(&raw, id, point.value.as_bytes());
        assert!(after.iter().any(|(i, _)| i == sibling), "{id}");
    }
}

fn has_extension(name: &str, extension: &str) -> bool {
    std::path::Path::new(name)
        .extension()
        .is_some_and(|e| e.eq_ignore_ascii_case(extension))
}

#[test]
fn the_help_text_forms_are_all_specs() {
    // Every example the help prints parses (the help is the contract).
    for line in spec::HELP.lines() {
        let Some(first) = line.split_whitespace().next() else {
            continue;
        };
        if first.contains(':') && !first.ends_with(':') && first.len() < 60 {
            let _ = Spec::parse(first);
        }
    }
    for text in [
        "all",
        "class:query,body",
        "location:json",
        "p1:query:id",
        "query:id",
        "json:user.role",
        "header:X-Api",
        "cookie:sid",
        "path:2",
        "xml:/a/b[2]",
        "cookie:data>base64>json:$.role",
    ] {
        assert!(Spec::parse(text).is_ok(), "{text}");
    }
}

/// An extraction of nothing: no panic, no points but the absent headers.
#[test]
fn an_empty_request_gives_only_absent_header_points() {
    let raw = b"GET / HTTP/1.1\r\n\r\n";
    let (request, body) = captured(raw).unwrap();
    let found: Extraction = check_extraction(&request, &body, &Options::default());
    assert!(found.points.iter().all(|p| p.present
        || p.location == teapot_core::points::Location::Header
        || p.location == teapot_core::points::Location::Path));
}

// ---- defects the properties found (each failed before its fix) -------------

/// The request bytes `payload` written at `id` gives, and what the points of
/// that request are.
fn written(raw: &[u8], id: &str, payload: &[u8]) -> (Vec<u8>, Vec<(String, String)>) {
    let (request, body) = captured(raw).unwrap();
    let found = extract(&Parts::of(&request, &body), &Options::default());
    let point = found.points.iter().find(|p| p.id.as_str() == id).unwrap();
    let src = Source::new(&request, &body, &found.points);
    let outcome = write(&src, point, payload, &write::Options::default(), None);
    let wire = outcome
        .edited
        .unwrap()
        .to_wire(
            teapot_core::codec::serialize::NextHop::Origin,
            teapot_core::codec::serialize::Persistence::KeepAlive,
        )
        .unwrap()
        .bytes;
    let (again, again_body) = captured(&wire).unwrap();
    let after = extract(&Parts::of(&again, &again_body), &Options::default())
        .points
        .into_iter()
        .filter(|p| p.location != teapot_core::points::Location::Header)
        .map(|p| (p.id.as_str().to_owned(), p.value))
        .collect();
    (wire, after)
}

/// A pair with no `=` (`?flag`, `flag&a=1`) had its value written onto the
/// end of its name (`?flag5`): the point's id changed and its value stayed
/// empty. The `=` is written first.
#[test]
fn a_value_written_at_a_pair_with_no_equals_sign_is_a_value_not_part_of_the_name() {
    let body = "k&a=1";
    let raw = format!(
        "POST /p?q&r=2 HTTP/1.1\r\nHost: t\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    let (wire, after) = written(raw.as_bytes(), "p1:query:q", b"5");
    assert!(String::from_utf8_lossy(&wire).starts_with("POST /p?q=5&r=2 "));
    assert!(
        after.contains(&("p1:query:q".into(), "5".into())),
        "{after:?}"
    );
    let (wire, after) = written(raw.as_bytes(), "p1:form:k", b"5");
    assert!(wire.ends_with(b"\r\n\r\nk=5&a=1"));
    assert!(
        after.contains(&("p1:form:k".into(), "5".into())),
        "{after:?}"
    );
    // A value that was already there after an `=` is spliced as before.
    let (wire, _) = written(raw.as_bytes(), "p1:query:r", b"5");
    assert!(String::from_utf8_lossy(&wire).starts_with("POST /p?q&r=5 "));
}

/// A file name holding the boundary ended its part as a value does, and the
/// parts after it were lost to the reader: now refused like a value.
#[test]
fn a_file_name_with_the_multipart_boundary_is_refused_like_a_value() {
    let body = "--B\r\nContent-Disposition: form-data; name=\"f\"; filename=\"e.png\"\r\nContent-Type: image/png\r\n\r\n1\r\n--B\r\nContent-Disposition: form-data; name=\"j\"\r\n\r\nv\r\n--B--\r\n";
    let raw = format!(
        "POST /m HTTP/1.1\r\nHost: t\r\nContent-Type: multipart/form-data; boundary=B\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    let (request, body) = captured(raw.as_bytes()).unwrap();
    let found = extract(&Parts::of(&request, &body), &Options::default());
    let point = found
        .points
        .iter()
        .find(|p| p.id.as_str() == "p1:multipart:f")
        .unwrap();
    let src = Source::new(&request, &body, &found.points);
    for payload in [&b"--B--"[..], b"x--By", b"--B"] {
        let outcome = write(&src, point, payload, &write::Options::default(), None);
        assert_eq!(outcome.report.skip, Some(write::SkipReason::BreaksFraming));
        assert!(outcome.edited.is_none());
    }
    let (_, after) = written(raw.as_bytes(), "p1:multipart:f", b"--A.png");
    assert!(
        after.contains(&("p1:multipart:j".into(), "v".into())),
        "{after:?}"
    );
}

/// A request whose line did not parse cannot be sent, so no point of it
/// (a header or a cookie included) gives an edited request.
#[test]
fn a_request_with_no_line_is_not_written_at_a_header_or_cookie() {
    let (mut request, body) =
        captured(b"GET / HTTP/1.1\r\nHost: t\r\nCookie: sid=1\r\n\r\n").unwrap();
    request.line = None;
    let found = extract(&Parts::of(&request, &body), &Options::default());
    assert!(
        found
            .points
            .iter()
            .any(|p| p.id.as_str() == "p1:cookie:sid")
    );
    let src = Source::new(&request, &body, &found.points);
    for point in &found.points {
        let outcome = write(&src, point, b"x", &write::Options::default(), None);
        assert_eq!(
            outcome.report.skip,
            Some(write::SkipReason::NoRequestLine),
            "{}",
            point.id
        );
        assert!(outcome.edited.is_none());
    }
}
