#![allow(clippy::unwrap_used, reason = "tests")]

use std::io::{self, Cursor};

use super::*;

/// A reader that gives at most `1` bytes per call.
struct Chunked(Vec<u8>, usize);

impl Read for Chunked {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        let n = self.1.min(self.0.len()).min(out.len());
        out[..n].copy_from_slice(&self.0[..n]);
        self.0.drain(..n);
        Ok(n)
    }
}

/// A file opener over one in-memory reader.
struct OneFile(Vec<u8>);

impl FileOpener for OneFile {
    fn open<'a>(&'a self, _path: &Path) -> io::Result<FileInput<'a>> {
        Ok(FileInput {
            reader: Box::new(Cursor::new(self.0.clone())),
            len: Some(self.0.len() as u64),
        })
    }
}

/// An opener that fails the way a missing file does.
struct Missing;

impl FileOpener for Missing {
    fn open<'a>(&'a self, _path: &Path) -> io::Result<FileInput<'a>> {
        Err(io::Error::new(
            io::ErrorKind::NotFound,
            "SECRET-CONTENT-NEVER-SHOWN",
        ))
    }
}

/// An endless reader that repeats `unit` and counts how much was read.
struct Endless {
    unit: Vec<u8>,
    at: usize,
}

impl Read for Endless {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        for b in out.iter_mut() {
            *b = self.unit[self.at];
            self.at = (self.at + 1) % self.unit.len();
        }
        Ok(out.len())
    }
}

fn strings(p: Payloads<'_>) -> Vec<String> {
    p.map(|b| String::from_utf8_lossy(&b).into_owned())
        .collect()
}

fn from_bytes(bytes: &[u8]) -> Payloads<'static> {
    Payloads::from_reader(
        Box::new(Cursor::new(bytes.to_vec())),
        Some(bytes.len() as u64),
    )
}

fn open(spec: &str) -> Result<Payloads<'static>, PayloadError> {
    // A leaked opener keeps the helper simple: these are tests.
    let files: &'static OneFile = Box::leak(Box::new(OneFile(b"a\nb\nc\n".to_vec())));
    PayloadSpec::parse(spec)?.open(files, None)
}

#[test]
fn payloads_file_source_gives_one_payload_per_line() {
    let got = strings(open("words.txt").unwrap());
    assert_eq!(got, ["a", "b", "c"]);
}

#[test]
fn payloads_file_lines_drop_crlf_and_empty_lines_and_keep_the_last_unterminated_line() {
    let got = strings(from_bytes(b"one\r\n\r\n\ntwo\nthree"));
    assert_eq!(got, ["one", "two", "three"]);
}

#[test]
fn payloads_file_bytes_are_kept_nul_and_invalid_utf8_included() {
    let got: Vec<Payload> = from_bytes(b"a\0b\n\xff\xfe\xc3\x28\nok\n").collect();
    assert_eq!(
        got,
        [
            b"a\0b".to_vec(),
            b"\xff\xfe\xc3\x28".to_vec(),
            b"ok".to_vec()
        ]
    );
}

#[test]
fn payloads_file_line_over_the_cap_is_skipped_with_a_note_and_the_rest_survive() {
    let mut data = b"short\n".to_vec();
    data.extend(vec![b'x'; MAX_LINE_BYTES + 1]);
    data.extend(b"\nexact\n");
    data.extend(vec![b'y'; MAX_LINE_BYTES]);
    data.extend(b"\n");
    // A long last line without a newline is skipped too.
    data.extend(vec![b'z'; MAX_LINE_BYTES * 3]);
    let mut p = from_bytes(&data);
    let got: Vec<Payload> = p.by_ref().collect();
    assert_eq!(got.len(), 3);
    assert_eq!(got[0], b"short");
    assert_eq!(got[2].len(), MAX_LINE_BYTES);
    let notes = p.notes();
    assert_eq!(notes.len(), 1, "{notes:?}");
    assert!(
        notes[0].contains("skipped 2 line(s) longer than"),
        "{notes:?}"
    );
}

#[test]
fn payloads_file_is_read_lazily_a_huge_file_costs_only_what_the_cap_needs() {
    // An endless "1 GB file": it is never read whole, so this ends.
    let reader = Endless {
        unit: b"word\n".to_vec(),
        at: 0,
    };
    let mut p = Payloads::from_reader(Box::new(reader), Some(1 << 30)).with_cap(1000);
    assert_eq!(
        p.expected(),
        Count {
            n: 1000,
            exact: false
        }
    );
    let n = p.by_ref().count();
    assert_eq!(n, 1000);
    // 1000 lines of 5 bytes plus the look-ahead: a few buffers, not a gigabyte.
    assert!(
        p.bytes_read() <= 2 * READ_BUFFER as u64,
        "{}",
        p.bytes_read()
    );
    assert_eq!(p.notes(), ["stopped at 1000 payloads; the source has more"]);
}

#[test]
fn payloads_file_with_one_endless_line_stops_at_the_scan_limit() {
    let reader = Endless {
        unit: vec![b'q'],
        at: 0,
    };
    let mut p = Payloads::from_reader(Box::new(reader), None);
    assert_eq!(p.by_ref().count(), 0);
    assert!(p.bytes_read() <= MAX_SCAN_BYTES + READ_BUFFER as u64);
    let notes = p.notes();
    assert!(
        notes.iter().any(|n| n.contains("stopped reading after")),
        "{notes:?}"
    );
}

#[test]
fn payloads_file_read_error_stops_with_a_note_and_no_content() {
    struct Bad(bool);
    impl Read for Bad {
        fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
            if self.0 {
                return Err(io::Error::other("SECRET-CONTENT-NEVER-SHOWN"));
            }
            self.0 = true;
            out[..6].copy_from_slice(b"ok\npar");
            Ok(6)
        }
    }
    let mut p = Payloads::from_reader(Box::new(Bad(false)), None);
    let got: Vec<Payload> = p.by_ref().collect();
    assert_eq!(got, [b"ok".to_vec()]);
    let notes = p.notes();
    assert!(notes[0].contains("read failed"), "{notes:?}");
    assert!(!notes[0].contains("SECRET"));
}

#[test]
fn payloads_file_count_is_an_upper_bound_from_the_size() {
    let p = from_bytes(b"a\nb\nc\n");
    let c = p.expected();
    assert!(!c.exact);
    assert_eq!(c.n, 3);
    assert!(strings(p).len() <= c.n);
    // Unknown size: the bound is the cap.
    let q = Payloads::from_reader(Box::new(Cursor::new(Vec::new())), None);
    assert_eq!(q.expected().n, MAX_PAYLOADS);
}

#[test]
fn payloads_file_in_the_project_dir_is_refused_without_reading() {
    for text in [
        ".teapot/secrets.db",
        "/home/x/proj/.teapot/session",
        "a/../.teapot/x",
        "./.teapot",
    ] {
        let e = PayloadSpec::parse(text).unwrap_err();
        assert!(matches!(e, PayloadError::SecretPath { .. }), "{text}: {e}");
    }
    // The name alone is not enough: a file called `x.teapot` is fine.
    assert!(PayloadSpec::parse("x.teapot").is_ok());
    assert!(PayloadSpec::parse("teapot/words").is_ok());
    // Opening re-checks, for a spec built by hand.
    let e = PayloadSpec::File(PathBuf::from("p/.teapot/x"))
        .open(&Missing, None)
        .unwrap_err();
    assert!(matches!(e, PayloadError::SecretPath { .. }));
}

#[test]
fn payloads_file_open_error_names_the_path_and_kind_never_content() {
    let e = PayloadSpec::parse("nope.txt")
        .unwrap()
        .open(&Missing, None)
        .unwrap_err();
    let text = e.to_string();
    assert!(
        text.contains("nope.txt") && text.contains("entity not found"),
        "{text}"
    );
    assert!(!text.contains("SECRET"), "{text}");
}

#[test]
fn payloads_range_gives_every_number_inclusive() {
    assert_eq!(
        strings(open("range:1-5").unwrap()),
        ["1", "2", "3", "4", "5"]
    );
    assert_eq!(strings(open("range:7-7").unwrap()), ["7"]);
    assert_eq!(strings(open("range:0-0").unwrap()), ["0"]);
}

#[test]
fn payloads_range_with_a_step() {
    assert_eq!(strings(open("range:0-10:5").unwrap()), ["0", "5", "10"]);
    assert_eq!(strings(open("range:1-10:4").unwrap()), ["1", "5", "9"]);
    assert_eq!(strings(open("range:3-4:100").unwrap()), ["3"]);
    let p = open("range:1-1000:3").unwrap();
    assert_eq!(
        p.expected(),
        Count {
            n: 334,
            exact: true
        }
    );
    assert_eq!(
        p.expected().n,
        strings(open("range:1-1000:3").unwrap()).len()
    );
}

#[test]
fn payloads_range_at_the_top_of_u64_does_not_overflow() {
    let max = u64::MAX;
    let p = open(&format!("range:{}-{max}:1", max - 2)).unwrap();
    assert_eq!(strings(p).len(), 3);
    let p = open(&format!("range:0-{max}")).unwrap();
    assert_eq!(
        p.expected(),
        Count {
            n: MAX_PAYLOADS,
            exact: true
        }
    );
    assert_eq!(p.take(2).count(), 2);
}

#[test]
fn payloads_range_over_the_cap_stops_with_a_note() {
    let mut p = open("range:1-1000000").unwrap();
    assert_eq!(
        p.notes(),
        ["the source has 1000000 payloads; only the first 100000 are used"]
    );
    assert_eq!(p.by_ref().count(), MAX_PAYLOADS);
}

#[test]
fn payloads_range_bad_forms_are_errors() {
    for bad in [
        "range:",
        "range:5",
        "range:a-b",
        "range:1-",
        "range:-5",
        "range:5-1",
        "range:1-5:0",
        "range:1-5:x",
        "range:1-5:",
        "range:1-5:2:3",
        "range:+1-5",
        "range:1-99999999999999999999999",
    ] {
        let e = PayloadSpec::parse(bad).unwrap_err();
        assert!(matches!(e, PayloadError::BadRange { .. }), "{bad}: {e}");
    }
}

#[test]
fn payloads_list_gives_the_bundled_strings() {
    let got = strings(open("list:numbers").unwrap());
    assert!(got.contains(&"2147483647".to_owned()));
    assert!(got.iter().all(|l| !l.starts_with('#')), "header leaked");
    let p = open("list:xss").unwrap();
    assert_eq!(
        p.expected(),
        Count {
            n: bundled("xss").unwrap().len(),
            exact: true
        }
    );
}

#[test]
fn payloads_list_unknown_name_gives_the_nearest() {
    let e = open("list:xs").unwrap_err();
    match &e {
        PayloadError::UnknownList { nearest, known, .. } => {
            assert_eq!(nearest.as_deref(), Some("xss"));
            assert_eq!(known.len(), bundled_lists().len());
        }
        other => panic!("{other:?}"),
    }
    assert!(e.to_string().contains("did you mean \"xss\"?"), "{e}");
    let e = open("list:traversl").unwrap_err();
    assert!(e.to_string().contains("did you mean \"traversal\"?"), "{e}");
    let e = open("list:common-path").unwrap_err();
    assert!(
        e.to_string().contains("did you mean \"common-paths\"?"),
        "{e}"
    );
    // Nothing close: no suggestion, the full list.
    let e = open("list:zzzzzzzzzz").unwrap_err();
    assert!(!e.to_string().contains("did you mean"), "{e}");
    assert!(
        e.to_string()
            .contains("common-paths, numbers, sqli, traversal, xss"),
        "{e}"
    );
}

#[test]
fn payloads_names_are_checked() {
    for bad in ["list:", "cmd:", "cmd:a b", "list:../x", "cmd:a/b", "cmd:é"] {
        let e = PayloadSpec::parse(bad).unwrap_err();
        assert!(matches!(e, PayloadError::BadName { .. }), "{bad}: {e}");
    }
    assert_eq!(PayloadSpec::parse(""), Err(PayloadError::Empty));
}

#[test]
fn payloads_parse_picks_the_form_and_displays_it_back() {
    for (text, want) in [
        ("words.txt", PayloadSpec::File("words.txt".into())),
        ("./list:x", PayloadSpec::File("./list:x".into())),
        (
            "range:1-9",
            PayloadSpec::Range(RangeSpec {
                start: 1,
                end: 9,
                step: 1,
            }),
        ),
        (
            "range:1-9:2",
            PayloadSpec::Range(RangeSpec {
                start: 1,
                end: 9,
                step: 2,
            }),
        ),
        ("list:sqli", PayloadSpec::List("sqli".into())),
        ("cmd:my.gen_1", PayloadSpec::Cmd("my.gen_1".into())),
    ] {
        let got = PayloadSpec::parse(text).unwrap();
        assert_eq!(got, want, "{text}");
        assert_eq!(got.to_string(), text);
    }
}

#[test]
fn payloads_cmd_runs_the_generator_with_the_name() {
    let producer = |name: &str| -> Result<Vec<Payload>, String> {
        Ok(vec![name.as_bytes().to_vec(), b"two".to_vec()])
    };
    let spec = PayloadSpec::parse("cmd:mine").unwrap();
    let p = spec.open(&Missing, Some(&producer)).unwrap();
    assert_eq!(p.expected(), Count { n: 2, exact: true });
    assert_eq!(strings(p), ["mine", "two"]);
}

#[test]
fn payloads_cmd_stops_at_100000_with_a_note_when_the_generator_returns_200000() {
    let producer = |_: &str| -> Result<Vec<Payload>, String> {
        Ok((0..200_000)
            .map(|n: u32| n.to_string().into_bytes())
            .collect())
    };
    let spec = PayloadSpec::parse("cmd:big").unwrap();
    let mut p = spec.open(&Missing, Some(&producer)).unwrap();
    assert_eq!(
        p.expected(),
        Count {
            n: MAX_PAYLOADS,
            exact: true
        }
    );
    let got: Vec<Payload> = p.by_ref().collect();
    assert_eq!(got.len(), 100_000);
    assert_eq!(got[99_999], b"99999");
    assert_eq!(p.next(), None);
    assert_eq!(p.yielded(), 100_000);
    assert!(
        p.notes().iter().any(|n| n.contains("100000")),
        "{:?}",
        p.notes()
    );
}

#[test]
fn payloads_cmd_lazy_generator_is_not_run_past_the_cap() {
    struct Lazy;
    impl PayloadGenerator for Lazy {
        fn generate(
            &self,
            _: &str,
        ) -> Result<Box<dyn Iterator<Item = Payload> + Send + '_>, String> {
            Ok(Box::new((0u64..).map(|n| n.to_string().into_bytes())))
        }
    }
    let spec = PayloadSpec::parse("cmd:forever").unwrap();
    let mut p = spec.open(&Missing, Some(&Lazy)).unwrap();
    assert_eq!(
        p.expected(),
        Count {
            n: MAX_PAYLOADS,
            exact: false
        }
    );
    assert_eq!(p.by_ref().count(), MAX_PAYLOADS);
    assert_eq!(
        p.notes(),
        ["stopped at 100000 payloads; the source has more"]
    );
    // Asking again does not run it further.
    assert_eq!(p.next(), None);
}

#[test]
fn payloads_cmd_without_a_generator_or_with_a_failing_one_is_an_error() {
    let spec = PayloadSpec::parse("cmd:x").unwrap();
    let e = spec.open(&Missing, None).unwrap_err();
    assert!(matches!(e, PayloadError::NoGenerator { .. }), "{e}");
    let producer = |_: &str| -> Result<Vec<Payload>, String> { Err("no command named x".into()) };
    let e = spec.open(&Missing, Some(&producer)).unwrap_err();
    assert_eq!(e.to_string(), "cmd:x failed: no command named x");
}

#[test]
fn payloads_every_source_obeys_a_lower_cap() {
    let p = open("list:xss").unwrap().with_cap(3);
    assert_eq!(p.expected().n, 3);
    assert_eq!(p.notes().len(), 1);
    assert_eq!(p.expected(), Count { n: 3, exact: true });
    assert_eq!(strings(p).len(), 3);
    assert_eq!(
        open("range:1-9").unwrap().with_cap(MAX_PAYLOADS * 2).cap(),
        MAX_PAYLOADS
    );
}

#[test]
fn payloads_bundled_lists_are_small_purposeful_and_safe() {
    let names: Vec<&str> = bundled_lists().iter().map(|l| l.name).collect();
    let mut sorted = names.clone();
    sorted.sort_unstable();
    assert_eq!(names, sorted, "keep the lists in name order");
    assert_eq!(
        names,
        ["common-paths", "numbers", "sqli", "traversal", "xss"]
    );
    for l in bundled_lists() {
        assert!(l.header().count() >= 2, "{}: no header", l.name);
        assert!(
            l.purpose().starts_with(l.name),
            "{}: {}",
            l.name,
            l.purpose()
        );
        assert!(
            l.header().any(|h| h.contains("Written for teapot")),
            "{}: the header must say where the strings came from",
            l.name
        );
        assert!(!l.is_empty());
        assert!(l.len() <= 200, "{}: {} is not small", l.name, l.len());
        let mut seen = std::collections::BTreeSet::new();
        for line in l.lines() {
            assert!(seen.insert(line), "{}: {line} twice", l.name);
            assert!(line.len() <= 200, "{}: a long line", l.name);
            let low = line.to_ascii_lowercase();
            for bad in [
                "drop ",
                "delete from",
                "truncate",
                "rm -",
                "shutdown",
                "format c",
                "http://",
                "https://",
                "password",
                "token",
                "secret",
                "bearer",
                "insert into",
                "update ",
            ] {
                assert!(!low.contains(bad), "{}: {line} has {bad}", l.name);
            }
            // A time payload sleeps a few seconds at most.
            for key in ["sleep(", "pg_sleep(", "delay '0:0:"] {
                if let Some(at) = low.find(key) {
                    let digits: String = low[at + key.len()..]
                        .chars()
                        .skip_while(|c| !c.is_ascii_digit())
                        .take_while(char::is_ascii_digit)
                        .collect();
                    assert!(digits.parse::<u32>().unwrap() <= 5, "{}: {line}", l.name);
                }
            }
        }
    }
}

#[test]
fn payloads_bundled_text_ends_the_header_at_the_first_other_line() {
    let l = BundledList {
        name: "t",
        text: "# t: x\n# more\n\n#not header\nreal\r\n\nlast",
    };
    assert_eq!(l.header().collect::<Vec<_>>(), ["t: x", "more"]);
    // The blank line ends the header; `#not header` is then a payload.
    assert_eq!(
        l.lines().collect::<Vec<_>>(),
        ["#not header", "real", "last"]
    );
}

#[test]
fn payloads_tricky_input_never_panics() {
    // Every split of a nasty buffer across reads gives the same payloads.
    let data = b"a\r\n\0\n\xff\n\n\r\nlast\r";
    let whole: Vec<Payload> = from_bytes(data).collect();
    for chunk in 1..=data.len() {
        let p = Payloads::from_reader(Box::new(Chunked(data.to_vec(), chunk)), None);
        assert_eq!(p.collect::<Vec<_>>(), whole, "chunk {chunk}");
    }
    assert_eq!(
        whole,
        [
            b"a".to_vec(),
            b"\0".to_vec(),
            b"\xff".to_vec(),
            b"last".to_vec()
        ]
    );
}
