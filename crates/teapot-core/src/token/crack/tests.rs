use std::io::Read;

use proptest::prelude::*;
use ring::hmac;

use super::*;
use crate::codec_text::b64;
use crate::token::decode;

fn e(bytes: &[u8]) -> String {
    b64::encode(bytes, true, 1 << 20).expect("small")
}

/// A token of `header`, signed by ring itself (not by the code under test)
/// with `secret`.
fn signed_with(header: &str, alg: hmac::Algorithm, secret: &[u8]) -> String {
    let input = format!("{}.{}", e(header.as_bytes()), e(br#"{"sub":"alice"}"#));
    let tag = hmac::sign(&hmac::Key::new(alg, secret), input.as_bytes());
    format!("{input}.{}", e(tag.as_ref()))
}

const ALGS: [(&str, hmac::Algorithm); 3] = [
    ("HS256", hmac::HMAC_SHA256),
    ("HS384", hmac::HMAC_SHA384),
    ("HS512", hmac::HMAC_SHA512),
];

fn target(text: &str) -> Result<Target, CrackError> {
    Target::new(text, &decode(text).expect("a token"))
}

fn hs(name: &str, alg: hmac::Algorithm, secret: &[u8]) -> Target {
    target(&signed_with(&format!(r#"{{"alg":"{name}"}}"#), alg, secret)).expect("crackable")
}

fn never() -> impl FnMut() -> Option<Stop> {
    || None
}

fn run(t: &Target, list: &[u8], limits: Limits) -> Report {
    crack(t, list, limits, &mut never()).expect("reads")
}

fn found(r: &Report) -> Option<(u64, &[u8])> {
    match &r.outcome {
        Outcome::Found { line, secret } => Some((*line, secret.as_slice())),
        _ => None,
    }
}

#[test]
fn each_hs_algorithm_is_found_at_the_first_a_middle_and_the_last_line() {
    for (name, alg) in ALGS {
        let t = hs(name, alg, b"PUBLIC-TEST-hunter2");
        assert_eq!(t.alg().name(), name);
        let other = |n: usize| format!("wrong-{n}\n");
        for (at, words) in [(1, 5), (3, 5), (5, 5)] {
            let mut list = String::new();
            for n in 1..=words {
                if n == at {
                    list.push_str("PUBLIC-TEST-hunter2\n");
                } else {
                    list.push_str(&other(n));
                }
            }
            let r = run(&t, list.as_bytes(), Limits::default());
            assert_eq!(
                found(&r),
                Some((at as u64, &b"PUBLIC-TEST-hunter2"[..])),
                "{name} {at}"
            );
            assert_eq!(r.words_tried, at as u64);
            assert_eq!(r.lines, at as u64);
            // The last line, without a newline.
            let r = run(&t, list.trim_end().as_bytes(), Limits::default());
            assert_eq!(found(&r).map(|f| f.0), Some(at as u64), "{name} {at}");
        }
    }
}

#[test]
fn the_whole_list_without_a_match_is_not_found_with_its_counts() {
    let t = hs("HS256", hmac::HMAC_SHA256, b"PUBLIC-TEST-absent");
    let list = b"a\nb\n\nc\r\nd";
    let r = run(&t, list, Limits::default());
    assert!(matches!(r.outcome, Outcome::NotFound), "{:?}", r.outcome);
    assert_eq!(r.words_tried, 4);
    assert_eq!(r.lines, 5);
    assert_eq!(r.blank_lines, 1);
    assert_eq!(r.bytes_read, list.len() as u64);
    // An empty list: nothing tried.
    let r = run(&t, b"", Limits::default());
    assert!(matches!(r.outcome, Outcome::NotFound));
    assert_eq!((r.words_tried, r.lines, r.bytes_read), (0, 0, 0));
}

#[test]
fn line_ends_drop_one_newline_and_one_carriage_return_only() {
    let secret = b"PUBLIC-TEST-crlf";
    let t = hs("HS256", hmac::HMAC_SHA256, secret);
    let r = run(&t, b"x\r\nPUBLIC-TEST-crlf\r\ny\r\n", Limits::default());
    assert_eq!(found(&r), Some((2, &secret[..])));
    // Nothing else is trimmed: a space, a tab, two `\r` or a lone `\r` at
    // the end of the file keep the word from matching.
    for list in [
        &b" PUBLIC-TEST-crlf\n"[..],
        b"PUBLIC-TEST-crlf \n",
        b"PUBLIC-TEST-crlf\t\n",
        b"PUBLIC-TEST-crlf\r\r\n",
        b"\tPUBLIC-TEST-crlf",
    ] {
        let r = run(&t, list, Limits::default());
        assert!(matches!(r.outcome, Outcome::NotFound), "{list:?}");
    }
    // A last line ending in `\r` alone is the word without it.
    let r = run(&t, b"PUBLIC-TEST-crlf\r", Limits::default());
    assert_eq!(found(&r).map(|f| f.0), Some(1));
    // A word holding `\r` inside it is tried as it is.
    let mid = b"PUBLIC\rTEST";
    let t = hs("HS256", hmac::HMAC_SHA256, mid);
    let r = run(&t, b"PUBLIC\rTEST\r\n", Limits::default());
    assert_eq!(found(&r), Some((1, &mid[..])));
}

#[test]
fn a_word_that_is_not_utf8_is_tried_as_bytes() {
    let secret = b"\xff\xfePUBLIC-TEST\x00\x80";
    let t = hs("HS384", hmac::HMAC_SHA384, secret);
    let mut list = b"first\n".to_vec();
    list.extend_from_slice(secret);
    list.extend_from_slice(b"\nlast\n");
    let r = run(&t, &list, Limits::default());
    assert_eq!(found(&r), Some((2, &secret[..])));
}

#[test]
fn blank_lines_are_skipped_counted_and_keep_their_numbers() {
    let t = hs("HS256", hmac::HMAC_SHA256, b"PUBLIC-TEST-after-blanks");
    let r = run(
        &t,
        b"\n\r\n\nPUBLIC-TEST-after-blanks\n",
        Limits {
            max_words: 1,
            ..Limits::default()
        },
    );
    assert_eq!(found(&r).map(|f| f.0), Some(4));
    assert_eq!(r.blank_lines, 3);
    assert_eq!(r.words_tried, 1);
    // The empty secret is not tried: a blank line is not a word.
    let t = hs("HS256", hmac::HMAC_SHA256, b"");
    let r = run(&t, b"\n\r\nx\n", Limits::default());
    assert!(matches!(r.outcome, Outcome::NotFound));
    assert_eq!((r.words_tried, r.blank_lines), (1, 2));
}

#[test]
fn a_line_over_the_cap_is_skipped_and_counted_never_cut() {
    let fits = vec![b'f'; MAX_WORD];
    let t = hs("HS512", hmac::HMAC_SHA512, &fits);
    // Exactly the cap fits, with `\n` or `\r\n` after it.
    for end in [&b"\n"[..], b"\r\n", b""] {
        let list = [&b"x\n"[..], &fits, end].concat();
        let r = run(&t, &list, Limits::default());
        assert_eq!(found(&r).map(|f| f.0), Some(2), "{end:?}");
        assert_eq!(r.long_lines, 0);
    }
    // One byte more is skipped, and so is a line that is its cut prefix's
    // only way to match: the cut word is never tried.
    let long = [&fits[..], b"g"].concat();
    let t_long = hs("HS512", hmac::HMAC_SHA512, &long);
    for end in [&b"\n"[..], b"\r\n", b""] {
        let list = [&b"x\n"[..], &long, end, b"y\n"].concat();
        let r = run(&t, &list, Limits::default());
        assert!(matches!(r.outcome, Outcome::NotFound), "{end:?}");
        let r = run(&t_long, &list, Limits::default());
        assert!(matches!(r.outcome, Outcome::NotFound), "{end:?}");
        assert_eq!(r.long_lines, 1);
        assert_eq!(r.first_long_line, Some(2));
        assert_eq!(r.words_tried, if end.is_empty() { 1 } else { 2 });
    }
    // A huge line spread over many reads, then a word that matches.
    let mut list = vec![b'z'; 300_000];
    list.extend_from_slice(b"\n");
    list.extend_from_slice(&fits);
    let r = run(&t, &list, Limits::default());
    assert_eq!(found(&r).map(|f| f.0), Some(2));
    assert_eq!((r.long_lines, r.first_long_line), (1, Some(1)));
}

#[test]
fn the_word_cap_stops_before_the_next_word_only_when_one_remains() {
    let t = hs("HS256", hmac::HMAC_SHA256, b"PUBLIC-TEST-third");
    let list = b"a\nb\nPUBLIC-TEST-third\n";
    let cap = |max_words| Limits {
        max_words,
        ..Limits::default()
    };
    let r = run(&t, list, cap(2));
    assert!(
        matches!(
            r.outcome,
            Outcome::Stopped {
                by: Stop::Words,
                line: 3
            }
        ),
        "{:?}",
        r.outcome
    );
    assert_eq!(r.words_tried, 2);
    assert_eq!(found(&run(&t, list, cap(3))).map(|f| f.0), Some(3));
    // Exactly the cap and nothing left: the list was read whole.
    let r = run(&t, b"a\nb\n\n", cap(2));
    assert!(matches!(r.outcome, Outcome::NotFound), "{:?}", r.outcome);
    let r = run(&t, b"a\nb\nc", cap(0));
    assert!(matches!(
        r.outcome,
        Outcome::Stopped {
            by: Stop::Words,
            line: 1
        }
    ));
    assert_eq!(r.words_tried, 0);
}

#[test]
fn the_byte_cap_is_charged_as_read_and_a_cut_line_is_not_tried() {
    let t = hs("HS256", hmac::HMAC_SHA256, b"PUBLIC-TEST-bytes");
    let list = b"aa\nPUBLIC-TEST-bytes\n";
    let cap = |max_bytes| Limits {
        max_bytes,
        ..Limits::default()
    };
    // The whole list fits exactly.
    let r = run(&t, list, cap(list.len() as u64));
    assert_eq!(found(&r).map(|f| f.0), Some(2));
    // One byte short: the second line is cut by the cap, not tried.
    let r = run(&t, list, cap(list.len() as u64 - 1));
    assert!(
        matches!(
            r.outcome,
            Outcome::Stopped {
                by: Stop::Bytes,
                line: 2
            }
        ),
        "{:?}",
        r.outcome
    );
    assert_eq!(r.words_tried, 1);
    assert_eq!(r.bytes_read, list.len() as u64 - 1);
    // Even its `\n` alone left over is more: stopped.
    let list = b"PUBLIC-TEST-bytes\n";
    let r = run(&t, list, cap(list.len() as u64 - 1));
    assert!(matches!(
        r.outcome,
        Outcome::Stopped {
            by: Stop::Bytes,
            line: 1
        }
    ));
    // An endless reader stops at the cap: the list is never loaded whole.
    let endless = std::io::repeat(b'x');
    let r = crack(&t, endless, cap(1 << 20), &mut never()).expect("reads");
    assert!(matches!(
        r.outcome,
        Outcome::Stopped {
            by: Stop::Bytes,
            line: 1
        }
    ));
    assert_eq!(r.bytes_read, 1 << 20);
    let endless = std::io::repeat(b'\n').take(u64::MAX);
    let r = crack(&t, endless, cap(4096), &mut never()).expect("reads");
    assert_eq!((r.bytes_read, r.blank_lines), (4096, 4096));
}

#[test]
fn the_deadline_and_a_cancel_stop_at_the_line_they_reach() {
    let t = hs("HS256", hmac::HMAC_SHA256, b"PUBLIC-TEST-late");
    let list = b"a\nb\nc\nPUBLIC-TEST-late\n";
    // A clock that passes the deadline after three words were allowed.
    for by in [Stop::Time, Stop::Cancelled] {
        let mut asked = 0;
        let mut stop = || {
            asked += 1;
            (asked > 4).then_some(by)
        };
        let r = crack(&t, &list[..], Limits::default(), &mut stop).expect("reads");
        match r.outcome {
            Outcome::Stopped { by: got, line } => {
                assert_eq!(got, by);
                assert!(line <= 4, "{line}");
                assert_eq!(r.words_tried, line - 1);
            }
            other => panic!("{other:?}"),
        }
    }
    // A deadline already passed: nothing is read.
    let r = crack(&t, &list[..], Limits::default(), &mut || Some(Stop::Time)).expect("reads");
    assert!(matches!(
        r.outcome,
        Outcome::Stopped {
            by: Stop::Time,
            line: 1
        }
    ));
    assert_eq!((r.words_tried, r.bytes_read), (0, 0));
}

#[test]
fn a_read_error_gives_its_kind_only() {
    struct Failing;
    impl Read for Failing {
        fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
            Err(std::io::Error::other("PUBLIC-TEST-word"))
        }
    }
    let t = hs("HS256", hmac::HMAC_SHA256, b"x");
    let e = crack(&t, Failing, Limits::default(), &mut never()).expect_err("fails");
    assert_eq!(e, std::io::ErrorKind::Other);
}

#[test]
fn only_hs_tokens_with_a_signature_of_their_size_are_targets() {
    let sig = e(&[7; 32]);
    let make = |header: &str| format!("{}.{}.{sig}", e(header.as_bytes()), e(b"{}"));
    let cases: &[(&str, CrackError)] = &[
        (r#"{"typ":"JWT"}"#, CrackError::NoAlg),
        (r#"{"alg":5}"#, CrackError::NoAlg),
        (r#"{"alg":"none"}"#, CrackError::None),
        (r#"{"alg":"RS256"}"#, CrackError::NotHmac { alg: "RS256" }),
        (r#"{"alg":"PS512"}"#, CrackError::NotHmac { alg: "PS512" }),
        (r#"{"alg":"ES256"}"#, CrackError::NotHmac { alg: "ES256" }),
        (r#"{"alg":"ES512"}"#, CrackError::NotHmac { alg: "ES512" }),
        (r#"{"alg":"EdDSA"}"#, CrackError::NotHmac { alg: "EdDSA" }),
        (r#"{"alg":"hs256"}"#, CrackError::Unknown),
        (r#"{"alg":"PUBLIC-TEST-marker"}"#, CrackError::Unknown),
        (
            r#"{"alg":"HS384"}"#,
            CrackError::SignatureSize {
                alg: "HS384",
                len: 32,
                want: 48,
            },
        ),
    ];
    for (header, want) in cases {
        let got = target(&make(header)).expect_err(header);
        assert_eq!(&got, want, "{header}");
        assert!(!got.to_string().contains("PUBLIC-TEST"), "{got}");
    }
    // `none` with an empty signature, as such tokens come.
    let none = format!("{}.{}.", e(br#"{"alg":"none"}"#), e(b"{}"));
    assert_eq!(target(&none).expect_err("none"), CrackError::None);
    // Surrounding white space is the decoder's to drop, here too.
    let text = signed_with(r#"{"alg":"HS256"}"#, hmac::HMAC_SHA256, b"k");
    let t = target(&format!("  {text}\n")).expect("trimmed");
    assert!(t.matches(b"k"));
}

#[test]
fn no_debug_shows_a_word_or_the_secret() {
    let t = hs("HS256", hmac::HMAC_SHA256, b"PUBLIC-TEST-dbg");
    let r = run(
        &t,
        b"PUBLIC-TEST-other\nPUBLIC-TEST-dbg\n",
        Limits::default(),
    );
    let shown = format!("{t:?} {r:?}");
    assert!(!shown.contains("PUBLIC-TEST"), "{shown}");
    assert!(shown.contains("line 2"), "{shown}");
}

proptest! {
    #[test]
    fn never_panics(list in proptest::collection::vec(any::<u8>(), 0..2048), words in 0u64..8, bytes in 0u64..4096) {
        let t = hs("HS256", hmac::HMAC_SHA256, b"k");
        let _ = run(&t, &list, Limits { max_words: words, max_bytes: bytes });
    }

    /// A word planted among random words, with random line ends, is found
    /// at its line, and the first of two copies wins.
    #[test]
    fn the_first_planted_word_is_found_at_its_line(
        before in proptest::collection::vec("[^\n\r]{1,12}", 0..20),
        after in proptest::collection::vec("[^\n\r]{1,12}", 0..20),
        secret in proptest::collection::vec(any::<u8>().prop_filter("no line end", |b| *b != b'\n' && *b != b'\r'), 1..40),
        crlf in any::<bool>(),
    ) {
        let t = hs("HS512", hmac::HMAC_SHA512, &secret);
        let end: &[u8] = if crlf { b"\r\n" } else { b"\n" };
        let mut list = Vec::new();
        let mut planted = None;
        for (n, w) in before.iter().enumerate() {
            list.extend_from_slice(w.as_bytes());
            list.extend_from_slice(end);
            if planted.is_none() && w.as_bytes() == secret.as_slice() {
                planted = Some(n as u64 + 1);
            }
        }
        for _ in 0..2 {
            list.extend_from_slice(&secret);
            list.extend_from_slice(end);
        }
        let at = planted.unwrap_or(before.len() as u64 + 1);
        for w in &after {
            list.extend_from_slice(w.as_bytes());
            list.extend_from_slice(end);
        }
        let r = run(&t, &list, Limits::default());
        prop_assert_eq!(found(&r), Some((at, secret.as_slice())));
    }
}

// Review cr-1glg09 (th-291ljv, th-2n7rdx).

/// A reader that fills what it is asked for with `pattern`, at most `chunk`
/// bytes a call, up to `len` bytes in all, and counts what was asked for,
/// what it gave, and how far into the list any request could reach.
struct Counting {
    pattern: &'static [u8],
    len: u64,
    chunk: usize,
    given: u64,
    asked: u64,
    reach: u64,
}

impl Counting {
    const fn new(pattern: &'static [u8], len: u64, chunk: usize) -> Self {
        Self {
            pattern,
            len,
            chunk,
            given: 0,
            asked: 0,
            reach: 0,
        }
    }
}

impl Read for &mut Counting {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.asked += buf.len() as u64;
        self.reach = self.reach.max(self.given + buf.len() as u64);
        let left = usize::try_from(self.len - self.given).unwrap_or(usize::MAX);
        let n = buf.len().min(self.chunk).min(left);
        for (i, b) in buf[..n].iter_mut().enumerate() {
            let at = usize::try_from(self.given).expect("small") + i;
            *b = self.pattern[at % self.pattern.len()];
        }
        self.given += n as u64;
        Ok(n)
    }
}

#[test]
fn a_byte_cap_of_one_asks_the_reader_for_one_byte() {
    let t = hs("HS256", hmac::HMAC_SHA256, b"x");
    let mut reader = Counting::new(b"x\n", u64::MAX, usize::MAX);
    let limits = Limits {
        max_bytes: 1,
        max_words: 1,
    };
    let r = crack(&t, &mut reader, limits, &mut never()).expect("reads");
    assert_eq!(
        reader.asked, 1,
        "the reader was asked for more than the cap"
    );
    assert_eq!((reader.reach, r.bytes_read), (1, 1));
    assert!(
        matches!(
            r.outcome,
            Outcome::Stopped {
                by: Stop::Bytes,
                line: 1
            }
        ),
        "{:?}",
        r.outcome
    );
    // The cut word `x` is not tried, though it is the secret.
    assert_eq!(r.words_tried, 0);
}

#[test]
fn a_match_on_the_first_line_reads_one_buffer_not_the_file() {
    let t = hs("HS256", hmac::HMAC_SHA256, b"x");
    let mut reader = Counting::new(b"x\n", 1 << 30, usize::MAX);
    let r = crack(&t, &mut reader, Limits::default(), &mut never()).expect("reads");
    assert_eq!(found(&r).map(|f| f.0), Some(1));
    assert_eq!(reader.given, BUFFER as u64);
    assert_eq!(r.bytes_read, reader.given);
    // The word cap ends it after one buffer too.
    let limits = Limits {
        max_words: 3,
        ..Limits::default()
    };
    let t = hs("HS256", hmac::HMAC_SHA256, b"absent");
    let mut reader = Counting::new(b"x\n", 1 << 30, usize::MAX);
    let r = crack(&t, &mut reader, limits, &mut never()).expect("reads");
    assert!(matches!(
        r.outcome,
        Outcome::Stopped {
            by: Stop::Words,
            line: 4
        }
    ));
    assert_eq!((reader.given, r.bytes_read), (BUFFER as u64, BUFFER as u64));
}

#[test]
fn a_list_exactly_the_cap_long_is_stopped_not_read_whole() {
    let t = hs("HS256", hmac::HMAC_SHA256, b"absent");
    let list = b"a\nb\n";
    let cap = Limits {
        max_bytes: list.len() as u64,
        ..Limits::default()
    };
    let r = run(&t, list, cap);
    assert!(
        matches!(
            r.outcome,
            Outcome::Stopped {
                by: Stop::Bytes,
                line: 3
            }
        ),
        "{:?}",
        r.outcome
    );
    assert_eq!((r.words_tried, r.bytes_read), (2, 4));
    // One byte more of cap: the end of the list is seen.
    let r = run(
        &t,
        list,
        Limits {
            max_bytes: list.len() as u64 + 1,
            ..Limits::default()
        },
    );
    assert!(matches!(r.outcome, Outcome::NotFound), "{:?}", r.outcome);
}

/// A reader that gives one word, then fails.
struct ThenFail(bool);
impl Read for ThenFail {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if std::mem::replace(&mut self.0, true) {
            return Err(std::io::ErrorKind::Other.into());
        }
        let w = b"PUBLIC-TEST-partial";
        buf[..w.len()].copy_from_slice(w);
        Ok(w.len())
    }
}

/// A reader that gives one word, then panics.
struct Panics(bool);
impl Read for Panics {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        assert!(!std::mem::replace(&mut self.0, true), "second read");
        let w = b"PUBLIC-TEST-unwind";
        buf[..w.len()].copy_from_slice(w);
        Ok(w.len())
    }
}

/// Both buffers are all zeros after a run, whichever way it ended.
#[test]
fn the_buffers_are_wiped_on_every_way_out() {
    let secret = b"PUBLIC-TEST-wipe";
    let t = hs("HS256", hmac::HMAC_SHA256, secret);
    let list = b"PUBLIC-TEST-a\nPUBLIC-TEST-wipe\nPUBLIC-TEST-after\nPUBLIC-TEST-cut";
    let wiped = |b: &Buffers| {
        assert_eq!(
            (b.chunks.buffer_len(), b.word.len()),
            (BUFFER, MAX_WORD + 1)
        );
        assert!(b.chunks.buffer().iter().chain(&b.word).all(|&x| x == 0));
    };
    let absent = hs("HS256", hmac::HMAC_SHA256, b"PUBLIC-TEST-absent");
    let words = |max_words| Limits {
        max_words,
        ..Limits::default()
    };
    let bytes = Limits {
        max_bytes: list.len() as u64 - 2,
        ..Limits::default()
    };
    // Each way out, and what it must have been.
    let cases: [(&Target, Limits, Option<Stop>, &str); 4] = [
        (&t, Limits::default(), None, "Found(line 2"),
        (&absent, words(1), None, "Stopped(Words, line 2)"),
        (&absent, bytes, None, "Stopped(Bytes, line 4)"),
        (
            &absent,
            Limits::default(),
            Some(Stop::Time),
            "Stopped(Time, line 2)",
        ),
    ];
    for (target, limits, by, want) in cases {
        let mut buffers = Buffers::new();
        let mut asked = 0;
        let mut stop = || {
            asked += 1;
            by.filter(|_| asked > 2)
        };
        let r = scan(target, &list[..], limits, &mut stop, &mut buffers).expect("reads");
        let got = format!("{:?}", r.outcome);
        assert!(got.starts_with(want), "{got}");
        wiped(&buffers);
    }
    // A read error after a word was read.
    let mut buffers = Buffers::new();
    let e = scan(
        &t,
        ThenFail(false),
        Limits::default(),
        &mut never(),
        &mut buffers,
    );
    assert_eq!(e.expect_err("fails"), std::io::ErrorKind::Other);
    wiped(&buffers);
    // A panic unwinding through the run.
    let mut buffers = Buffers::new();
    let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _ = scan(
            &t,
            Panics(false),
            Limits::default(),
            &mut never(),
            &mut buffers,
        );
    }));
    assert!(unwound.is_err());
    wiped(&buffers);
}

proptest! {
    /// Whatever the caps and however the reader splits its answers, no
    /// request reaches past the byte cap, `bytes_read` is
    /// what it gave, and the outcome is the one a whole read finds.
    #[test]
    fn the_reader_is_never_asked_past_the_byte_cap(
        max_bytes in 1u64..400,
        max_words in 1u64..40,
        chunk in 1usize..64,
        len in 0u64..300,
    ) {
        let t = hs("HS256", hmac::HMAC_SHA256, b"ab");
        let mut reader = Counting::new(b"xy\n\r\nab\nzz", len, chunk);
        let limits = Limits { max_words, max_bytes };
        let r = crack(&t, &mut reader, limits, &mut never()).expect("reads");
        prop_assert!(reader.reach <= max_bytes, "reached {} of {}", reader.reach, max_bytes);
        prop_assert_eq!(r.bytes_read, reader.given);
        let whole: Vec<u8> = (0..len)
            .map(|i| b"xy\n\r\nab\nzz"[usize::try_from(i).expect("small") % 10])
            .collect();
        let once = run(&t, &whole, limits);
        prop_assert_eq!(format!("{:?}", r.outcome), format!("{:?}", once.outcome));
        prop_assert_eq!(r.words_tried, once.words_tried);
    }
}
