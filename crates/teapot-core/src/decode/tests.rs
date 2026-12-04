//! Decoder tests: round trips, limits, bombs built at test time, corrupt and
//! truncated input, and properties over arbitrary bytes.

use std::io::Write;
use std::time::{Duration, Instant};

use flate2::Compression;
use flate2::write::{DeflateEncoder, GzEncoder, ZlibEncoder};
use proptest::prelude::*;

use super::*;
use crate::flow::Headers;

const MIB: usize = 1024 * 1024;

/// Hang guard only (not a performance bound): one bomb decode in a debug build
/// under load must finish in 30 s or more of slack. A bomb that is inflated in
/// full would take far longer and run the machine out of memory first.
const BOMB_TIME: Duration = Duration::from_secs(30);

/// Text that compresses about as well as real prose (3 to 5 times), so round
/// trips stay under the ratio limit: words picked by a fixed LCG.
fn text(len: usize) -> Vec<u8> {
    const WORDS: [&str; 16] = [
        "alpha", "bravo", "charlie", "delta", "echo", "foxtrot", "golf", "hotel", "india",
        "juliet", "kilo", "lima", "mike", "november", "oscar", "papa",
    ];
    let mut state: u64 = 0x2545_f491_4f6c_dd1d;
    let mut out = Vec::with_capacity(len + 16);
    while out.len() < len {
        state = state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        let word = WORDS[usize::try_from(state >> 60).unwrap_or(0)];
        out.extend_from_slice(word.as_bytes());
        out.extend_from_slice(format!("{} ", (state >> 40) & 0xfff).as_bytes());
    }
    out.truncate(len);
    out
}

fn gzip(data: &[u8]) -> Vec<u8> {
    let mut enc = GzEncoder::new(Vec::new(), Compression::fast());
    enc.write_all(data).ok();
    enc.finish().unwrap_or_default()
}

fn zlib(data: &[u8]) -> Vec<u8> {
    let mut enc = ZlibEncoder::new(Vec::new(), Compression::fast());
    enc.write_all(data).ok();
    enc.finish().unwrap_or_default()
}

fn raw_deflate(data: &[u8]) -> Vec<u8> {
    let mut enc = DeflateEncoder::new(Vec::new(), Compression::fast());
    enc.write_all(data).ok();
    enc.finish().unwrap_or_default()
}

fn brotli(data: &[u8], lgwin: u32) -> Vec<u8> {
    let mut out = Vec::new();
    {
        let mut enc = ::brotli::CompressorWriter::new(&mut out, 4096, 1, lgwin);
        enc.write_all(data).ok();
    }
    out
}

fn zstd(data: &[u8]) -> Vec<u8> {
    ::zstd::stream::encode_all(data, 1).unwrap_or_default()
}

fn zstd_with_window(data: &[u8], window_log: u32) -> Vec<u8> {
    let Ok(mut enc) = ::zstd::stream::Encoder::new(Vec::new(), 1) else {
        return Vec::new();
    };
    enc.window_log(window_log).ok();
    enc.include_contentsize(false).ok();
    enc.write_all(data).ok();
    enc.finish().unwrap_or_default()
}

fn encode(coding: Coding, data: &[u8]) -> Vec<u8> {
    match coding {
        Coding::Gzip => gzip(data),
        Coding::Deflate => zlib(data),
        Coding::Brotli => brotli(data, 22),
        Coding::Zstd => zstd(data),
    }
}

fn decode(header: &str, input: &[u8]) -> Decoded {
    decode_content_encoding(header, input, &Limits::default()).unwrap_or_else(|e| Decoded {
        data: e.to_string().into_bytes(),
        status: Status::Malformed {
            coding: Coding::Gzip,
            fault: Fault::Corrupt,
        },
        codings: Vec::new(),
    })
}

/// A raw deflate stream that inflates to `mib` MiB of zeros from about 1 KiB
/// of input per MiB: one sync-flushed block that emits 1 MiB of zeros, copied
/// `mib` times, then an empty final block. Building it costs one 1 MiB
/// compression, so a gigabyte bomb is cheap to make.
fn deflate_bomb(mib: usize) -> Vec<u8> {
    let mut compress = flate2::Compress::new(Compression::best(), false);
    let zeros = vec![0u8; MIB];
    let mut block = Vec::with_capacity(64 * 1024);
    compress
        .compress_vec(&zeros, &mut block, flate2::FlushCompress::Sync)
        .ok();
    let mut out = Vec::with_capacity(block.len() * mib + 2);
    for _ in 0..mib {
        out.extend_from_slice(&block);
    }
    // Final fixed-Huffman block holding only end-of-block.
    out.extend_from_slice(&[0x03, 0x00]);
    out
}

/// The deflate bomb in a gzip member (the trailer is never reached).
fn gzip_bomb(mib: usize) -> Vec<u8> {
    let mut out = vec![0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 0xff];
    out.extend_from_slice(&deflate_bomb(mib));
    out.extend_from_slice(&[0; 8]);
    out
}

fn assert_zeros(data: &[u8]) {
    assert!(data.iter().all(|&b| b == 0), "bomb output is not zeros");
}

// ---- round trips ----------------------------------------------------------

#[test]
fn each_coding_round_trips() {
    let body = text(300_000);
    for coding in [Coding::Gzip, Coding::Deflate, Coding::Brotli, Coding::Zstd] {
        let token = match coding {
            Coding::Gzip => "gzip",
            Coding::Deflate => "deflate",
            Coding::Brotli => "br",
            Coding::Zstd => "zstd",
        };
        let out = decode(token, &encode(coding, &body));
        assert_eq!(out.status, Status::Complete, "{token}");
        assert_eq!(out.data, body, "{token}");
        assert_eq!(out.codings, vec![coding]);
    }
}

#[test]
fn raw_and_zlib_deflate_both_decode() {
    let body = text(50_000);
    for input in [zlib(&body), raw_deflate(&body)] {
        let out = decode("deflate", &input);
        assert_eq!(out.status, Status::Complete);
        assert_eq!(out.data, body);
    }
}

#[test]
fn raw_deflate_that_looks_like_zlib_still_decodes() {
    // Find a body whose raw deflate stream starts with a valid zlib header.
    let found = (0u32..5000).find_map(|i| {
        let body = format!("body {i} {}", "x".repeat((i % 50) as usize)).into_bytes();
        let raw = raw_deflate(&body);
        let looks = raw.len() > 2
            && raw[0] & 0x0f == 8
            && raw[0] >> 4 <= 7
            && raw[1] & 0x20 == 0
            && (u16::from(raw[0]) << 8 | u16::from(raw[1])) % 31 == 0;
        looks.then_some((body, raw))
    });
    // Raw deflate's first byte is a block header, so method 8 in its low
    // nibble is rare but possible; if none was found the case is untested.
    if let Some((body, raw)) = found {
        let out = decode("deflate", &raw);
        assert_eq!(out.data, body);
        assert_eq!(out.status, Status::Complete);
    }
}

#[test]
fn identity_and_empty() {
    let out = decode("identity", b"plain");
    assert_eq!(
        (out.data.as_slice(), out.status),
        (&b"plain"[..], Status::Complete)
    );
    assert_eq!(out.codings, Vec::<Coding>::new());
    let out = decode("", b"");
    assert_eq!(out.status, Status::Complete);
    assert_eq!(out.data, Vec::<u8>::new());
}

#[test]
fn identity_is_still_capped() {
    let limits = Limits {
        max_output: 3,
        ..Limits::default()
    };
    let out = decode_content_encoding("identity", b"plain", &limits).ok();
    assert_eq!(
        out.map(|d| (d.data, d.status)),
        Some((
            b"pla".to_vec(),
            Status::Truncated {
                reason: TruncationReason::OutputLimit
            }
        ))
    );
}

#[test]
fn multi_member_gzip() {
    let mut input = gzip(b"first ");
    input.extend_from_slice(&gzip(b"second"));
    let out = decode("x-gzip", &input);
    assert_eq!(out.data, b"first second");
    assert_eq!(out.status, Status::Complete);
}

#[test]
fn chains_are_undone_from_the_right() {
    let body = text(100_000);
    let input = zstd(&brotli(&gzip(&body), 22));
    let out = decode("gzip, br, zstd", &input);
    assert_eq!(out.status, Status::Complete);
    assert_eq!(out.data, body);
    assert_eq!(
        out.codings,
        vec![Coding::Zstd, Coding::Brotli, Coding::Gzip]
    );

    // The same bytes in the wrong order fail at the first stage, typed.
    let wrong = decode("zstd, br, gzip", &input);
    assert!(matches!(
        wrong.status,
        Status::Malformed {
            coding: Coding::Gzip,
            ..
        }
    ));
}

#[test]
fn identity_tokens_do_not_count_toward_depth() {
    let body = b"hello".to_vec();
    let input = gzip(&gzip(&body));
    let out = decode("identity, gzip, identity, gzip", &input);
    assert_eq!(out.data, body);
}

#[test]
fn several_header_lines_are_one_list() {
    let body = text(1000);
    let input = brotli(&gzip(&body), 18);
    let mut headers = Headers::default();
    headers.push(&b"Content-Encoding"[..], &b"gzip"[..]);
    headers.push(&b"content-type"[..], &b"text/plain"[..]);
    headers.push(&b"content-encoding"[..], &b"br"[..]);
    let out = decode_body(&headers, &input, &Limits::default()).ok();
    assert_eq!(
        out.map(|d| (d.data, d.status)),
        Some((body, Status::Complete))
    );

    let plain = Headers::default();
    let out = decode_body(&plain, b"as is", &Limits::default()).ok();
    assert_eq!(out.map(|d| d.data), Some(b"as is".to_vec()));
}

// ---- refusals ---------------------------------------------------------------

#[test]
fn unknown_codings_are_refused_not_guessed() {
    let limits = Limits::default();
    for header in ["compress", "gzip, x-custom", "pack200-gzip", "gzip;q=1"] {
        let err = decode_content_encoding(header, &gzip(b"x"), &limits).err();
        assert!(
            matches!(err, Some(ChainError::UnknownCoding(_))),
            "{header}: {err:?}"
        );
    }
    let long = "z".repeat(10_000);
    let err = decode_content_encoding(&long, b"", &limits).err();
    // bn-13yf: cut to 32 characters with its `...`.
    assert_eq!(
        err,
        Some(ChainError::UnknownCoding(format!("{}...", "z".repeat(29))))
    );

    let mut headers = Headers::default();
    headers.push(&b"content-encoding"[..], &b"gz\xffip"[..]);
    assert!(matches!(
        decode_body(&headers, b"", &limits),
        Err(ChainError::UnknownCoding(_))
    ));
}

#[test]
fn chains_deeper_than_three_are_refused() {
    let limits = Limits::default();
    let err = decode_content_encoding("gzip, gzip, gzip, gzip", b"", &limits).err();
    assert_eq!(err, Some(ChainError::TooDeep { found: 4, max: 3 }));
    let header = vec!["gzip"; 5000].join(",");
    let err = decode_content_encoding(&header, b"", &limits).err();
    assert_eq!(
        err,
        Some(ChainError::TooDeep {
            found: 5000,
            max: 3
        })
    );
    let err = decode_chain(&[Coding::Gzip; 4], b"", &limits).err();
    assert_eq!(err, Some(ChainError::TooDeep { found: 4, max: 3 }));
    let small = Limits {
        max_depth: 1,
        ..limits
    };
    assert!(decode_content_encoding("gzip, br", b"", &small).is_err());
}

// ---- limits with small values ---------------------------------------------

#[test]
fn output_limit_returns_the_exact_prefix() {
    let body = text(10_000);
    let limits = Limits {
        max_output: 1000,
        ..Limits::default()
    };
    for coding in [Coding::Gzip, Coding::Deflate, Coding::Brotli, Coding::Zstd] {
        let out = decode_chain(&[coding], &encode(coding, &body), &limits).ok();
        assert_eq!(
            out.map(|d| (d.data, d.status)),
            Some((
                body[..1000].to_vec(),
                Status::Truncated {
                    reason: TruncationReason::OutputLimit
                }
            )),
            "{coding:?}"
        );
    }
}

#[test]
fn output_exactly_at_the_limit_is_complete() {
    let body = text(1000);
    let limits = Limits {
        max_output: 1000,
        ..Limits::default()
    };
    let out = decode_chain(&[Coding::Gzip], &gzip(&body), &limits).ok();
    assert_eq!(out.map(|d| d.status), Some(Status::Complete));
}

#[test]
fn ratio_limit_is_measured_against_the_original_input() {
    let body = vec![b'a'; 100_000];
    let input = gzip(&gzip(&body));
    let limits = Limits {
        max_ratio: 10,
        ratio_floor: 0,
        ..Limits::default()
    };
    let Ok(out) = decode_chain(&[Coding::Gzip, Coding::Gzip], &input, &limits) else {
        panic!("chain refused");
    };
    assert_eq!(
        out.status,
        Status::Truncated {
            reason: TruncationReason::RatioLimit
        }
    );
    assert_eq!(out.data.len(), input.len() * 10);
    assert!(out.data.iter().all(|&b| b == b'a'));
}

#[test]
fn repetitive_ordinary_bodies_decode_whole_by_default() {
    // 300 KB of one repeated line compresses well over 100 times; the default
    // guard (1000, above 1 MiB) must let it through.
    let phrase = b"the quick brown fox jumps over the lazy dog 0123456789\n";
    let body: Vec<u8> = phrase.iter().copied().cycle().take(300_000).collect();
    for coding in [Coding::Gzip, Coding::Deflate, Coding::Brotli, Coding::Zstd] {
        let Ok(out) = decode_chain(&[coding], &encode(coding, &body), &Limits::default()) else {
            panic!("chain refused");
        };
        assert_eq!(out.status, Status::Complete, "{coding:?}");
        assert_eq!(out.data, body, "{coding:?}");
    }
    // Repeated JSON records, 2 MiB.
    let record = br#"{"id": 1, "level": "info", "msg": "request served", "ms": 3},"#;
    let mut json = b"[".to_vec();
    while json.len() < 2 * MIB {
        json.extend_from_slice(record);
    }
    json.extend_from_slice(b"{}]");
    let out = decode("gzip", &gzip(&json));
    assert_eq!(out.status, Status::Complete);
    assert_eq!(out.data, json);
}

#[test]
fn ratio_floor_spares_small_bodies() {
    // 40 bytes of gzip to 10 KB is a ratio of 250, but far under the floor.
    let body = vec![b'a'; 10_000];
    let out = decode("gzip", &gzip(&body));
    assert_eq!(out.status, Status::Complete);
    assert_eq!(out.data, body);
}

#[test]
fn input_limit_decodes_the_prefix() {
    let body = text(200_000);
    let input = gzip(&body);
    let limits = Limits {
        max_input: input.len() / 2,
        ..Limits::default()
    };
    let Ok(out) = decode_chain(&[Coding::Gzip], &input, &limits) else {
        panic!("chain refused");
    };
    assert_eq!(
        out.status,
        Status::Truncated {
            reason: TruncationReason::InputLimit
        }
    );
    assert_ne!(out.data, Vec::<u8>::new());
    assert!(body.starts_with(&out.data));
}

// ---- bombs ----------------------------------------------------------------

#[test]
fn gigabyte_gzip_bomb_stops_at_the_output_limit() {
    let input = gzip_bomb(1024);
    assert!(input.len() < 2 * MIB, "bomb is {} bytes", input.len());
    let start = Instant::now();
    let out = decode("gzip", &input);
    assert!(start.elapsed() < BOMB_TIME, "took {:?}", start.elapsed());
    assert_eq!(
        out.status,
        Status::Truncated {
            reason: TruncationReason::OutputLimit
        }
    );
    assert_eq!(out.data.len(), DEFAULT_MAX_OUTPUT);
    assert!(out.data.capacity() <= DEFAULT_MAX_OUTPUT);
    assert_zeros(&out.data);
}

#[test]
fn small_bomb_stops_at_a_configured_ratio_limit() {
    // About 64 KiB in, 64 MiB out: with ratio 100 (6.4 MB) the ratio rule
    // bites before the output cap.
    let input = gzip_bomb(64);
    let limits = Limits {
        max_ratio: 100,
        ratio_floor: 64 * 1024,
        ..Limits::default()
    };
    let Ok(out) = decode_content_encoding("gzip", &input, &limits) else {
        panic!("chain refused");
    };
    assert_eq!(
        out.status,
        Status::Truncated {
            reason: TruncationReason::RatioLimit
        }
    );
    assert_eq!(out.data.len(), input.len() * 100);
    assert_zeros(&out.data);
}

#[test]
fn nested_gzip_bomb_is_decoded_through_every_stage() {
    // gzip(gzip(bomb)): the outer layer shrinks the inner bomb further.
    let inner = gzip_bomb(1024);
    let input = gzip(&gzip(&inner));
    assert!(input.len() < 64 * 1024, "bomb is {} bytes", input.len());
    let start = Instant::now();
    let out = decode("gzip, gzip, gzip", &input);
    assert!(start.elapsed() < BOMB_TIME, "took {:?}", start.elapsed());
    assert!(
        matches!(out.status, Status::Truncated { .. }),
        "{:?}",
        out.status
    );
    let (allowed, _) = Limits::default().allowance(input.len());
    assert!(out.data.len() <= allowed);
    // The bytes are the bomb's zeros, not a prefix of an inner gzip stream.
    assert_ne!(out.data, Vec::<u8>::new());
    assert_zeros(&out.data);
}

#[test]
fn brotli_bomb_stops_at_the_limit() {
    let input = brotli(&vec![0u8; 64 * MIB], 24);
    let start = Instant::now();
    let out = decode("br", &input);
    assert!(start.elapsed() < BOMB_TIME, "took {:?}", start.elapsed());
    assert!(
        matches!(out.status, Status::Truncated { .. }),
        "{:?}",
        out.status
    );
    let (allowed, _) = Limits::default().allowance(input.len());
    assert_eq!(out.data.len(), allowed);
    assert_zeros(&out.data);
}

#[test]
fn zstd_bomb_stops_at_the_limit() {
    let input = zstd(&vec![0u8; 64 * MIB]);
    let start = Instant::now();
    let out = decode("zstd", &input);
    assert!(start.elapsed() < BOMB_TIME, "took {:?}", start.elapsed());
    assert!(
        matches!(out.status, Status::Truncated { .. }),
        "{:?}",
        out.status
    );
    let (allowed, _) = Limits::default().allowance(input.len());
    assert_eq!(out.data.len(), allowed);
    assert_zeros(&out.data);
}

#[test]
fn zstd_frame_asking_for_a_large_window_is_refused() {
    let input = zstd_with_window(&text(1000), 27);
    let out = decode("zstd", &input);
    assert_eq!(
        out.status,
        Status::WindowTooLarge {
            coding: Coding::Zstd,
            requested: 1 << 27,
            max: 1 << 23,
        }
    );
    assert_eq!(out.data, Vec::<u8>::new());

    // A forged header asking for 3.75 GiB, with nothing behind it.
    let forged = [0x28, 0xB5, 0x2F, 0xFD, 0x00, 0xAF, 0, 0, 0];
    let out = decode("zstd", &forged);
    assert!(matches!(out.status, Status::WindowTooLarge { .. }));

    // An 8 MiB window is allowed.
    let ok = zstd_with_window(&text(1000), 23);
    assert_eq!(decode("zstd", &ok).status, Status::Complete);
}

#[test]
fn a_later_zstd_frame_over_the_window_is_stopped_by_the_library() {
    let mut input = zstd(b"first frame ");
    input.extend_from_slice(&zstd_with_window(&text(1000), 27));
    let out = decode("zstd", &input);
    assert!(out.data.starts_with(b"first frame "));
    assert_eq!(
        out.status,
        Status::Malformed {
            coding: Coding::Zstd,
            fault: Fault::Corrupt
        }
    );
}

#[test]
fn large_window_brotli_is_refused() {
    // WBITS marker 0x11 (large window), then WBITS 30.
    let forged = [0x11, 30, 0, 0, 0, 0];
    assert_eq!(br::requested_window(&forged), Some(1 << 30));
    let out = decode("br", &forged);
    assert_eq!(
        out.status,
        Status::WindowTooLarge {
            coding: Coding::Brotli,
            requested: 1 << 30,
            max: 1 << 24,
        }
    );
    // The format's own maximum window (WBITS 24) is accepted.
    let ok = brotli(&text(1000), 24);
    assert_eq!(br::requested_window(&ok), Some(1 << 24));
    assert_eq!(decode("br", &ok).status, Status::Complete);
}

// ---- corrupt and truncated ------------------------------------------------

#[test]
fn truncated_streams_return_the_prefix_and_unexpected_end() {
    // Long enough that zstd (128 KiB blocks) has whole blocks before the cut.
    let body = text(1_000_000);
    for coding in [Coding::Gzip, Coding::Deflate, Coding::Brotli, Coding::Zstd] {
        let input = encode(coding, &body);
        let cut = &input[..input.len() / 2];
        let Ok(out) = decode_chain(&[coding], cut, &Limits::default()) else {
            panic!("refused");
        };
        assert_eq!(
            out.status,
            Status::Malformed {
                coding,
                fault: Fault::UnexpectedEnd
            },
            "{coding:?}"
        );
        assert_ne!(out.data, Vec::<u8>::new(), "{coding:?}: no prefix");
        assert!(body.starts_with(&out.data), "{coding:?}: not a prefix");
    }
}

#[test]
fn corrupt_streams_are_typed() {
    let body = text(50_000);
    // gzip and zlib carry checksums, so corruption is always caught. Brotli
    // and zstd (without the optional checksum) can decode damaged data to
    // different bytes; for them only "no panic, within limits" holds, which
    // the property tests cover.
    for coding in [Coding::Gzip, Coding::Deflate] {
        let mut input = encode(coding, &body);
        let at = input.len() / 2;
        input[at] ^= 0x55;
        input[at + 1] ^= 0xaa;
        let Ok(out) = decode_chain(&[coding], &input, &Limits::default()) else {
            panic!("refused");
        };
        assert!(
            matches!(out.status, Status::Malformed { coding: c, .. } if c == coding),
            "{coding:?}: {:?}",
            out.status
        );
    }
    for (header, junk) in [
        ("gzip", &b"\x1f\x8bjunk"[..]),
        ("deflate", b"\x78\x9cjunk"),
        ("br", b"\xff\xff\xff\xff"),
        ("zstd", b"\x28\xb5\x2f\xfd\xff\xff"),
    ] {
        let out = decode(header, junk);
        assert!(
            matches!(out.status, Status::Malformed { .. }),
            "{header}: {:?}",
            out.status
        );
    }
}

#[test]
fn trailing_garbage_after_a_stream_is_corrupt_but_keeps_the_output() {
    let body = text(5000);
    for coding in [Coding::Gzip, Coding::Brotli, Coding::Zstd] {
        let mut input = encode(coding, &body);
        input.extend_from_slice(b"garbage after the end");
        let Ok(out) = decode_chain(&[coding], &input, &Limits::default()) else {
            panic!("refused");
        };
        assert_eq!(out.data, body, "{coding:?}");
        assert!(
            matches!(
                out.status,
                Status::Malformed {
                    fault: Fault::Corrupt,
                    ..
                }
            ),
            "{coding:?}: {:?}",
            out.status
        );
    }
}

// ---- properties -------------------------------------------------------------

fn small_limits() -> Limits {
    Limits {
        max_output: 4096,
        max_input: 2048,
        max_ratio: 8,
        ratio_floor: 256,
        max_depth: 3,
        zstd_window_log_max: 20,
    }
}

fn any_coding() -> impl Strategy<Value = Coding> {
    prop_oneof![
        Just(Coding::Gzip),
        Just(Coding::Deflate),
        Just(Coding::Brotli),
        Just(Coding::Zstd),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    #[test]
    fn arbitrary_bytes_never_panic_or_exceed_the_limit(
        codings in proptest::collection::vec(any_coding(), 0..=3),
        input in proptest::collection::vec(any::<u8>(), 0..3000),
    ) {
        let limits = small_limits();
        let out = decode_chain(&codings, &input, &limits);
        prop_assert!(out.is_ok());
        if let Ok(out) = out {
            let used = input.len().min(limits.max_input);
            let (allowed, _) = limits.allowance(used);
            prop_assert!(out.data.len() <= allowed.max(limits.max_output.min(used)));
            prop_assert!(out.data.len() <= limits.max_output);
        }
    }

    #[test]
    fn mutated_streams_never_panic_or_exceed_the_limit(
        coding in any_coding(),
        body in proptest::collection::vec(any::<u8>(), 0..2000),
        flips in proptest::collection::vec((any::<usize>(), any::<u8>()), 0..8),
        cut in any::<usize>(),
    ) {
        let mut input = encode(coding, &body);
        for (at, x) in flips {
            if !input.is_empty() {
                let at = at % input.len();
                input[at] ^= x;
            }
        }
        input.truncate(cut % (input.len() + 1));
        let limits = small_limits();
        let out = decode_chain(&[coding], &input, &limits);
        prop_assert!(out.is_ok());
        if let Ok(out) = out {
            prop_assert!(out.data.len() <= limits.max_output);
        }
    }

    #[test]
    fn headers_never_panic(header in "[ -~]{0,200}") {
        let _ = decode_content_encoding(&header, b"\x1f\x8b", &small_limits());
    }

    #[test]
    fn round_trip_any_body(coding in any_coding(), body in proptest::collection::vec(any::<u8>(), 0..5000)) {
        let input = encode(coding, &body);
        let out = decode_chain(&[coding], &input, &Limits::default());
        prop_assert_eq!(out.ok().map(|d| (d.data, d.status)), Some((body, Status::Complete)));
    }
}
