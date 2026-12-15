use super::*;

fn shown(text: &str) -> String {
    String::from_utf8(replace(text.as_bytes(), b"#").into_owned()).expect("utf8")
}

fn secrets_masked(text: &str) -> String {
    let secrets = read(text.as_bytes()).secrets();
    let out = replace_ranges(text.as_bytes(), secrets, b"[REDACTED]");
    String::from_utf8(out.into_owned()).expect("utf8")
}

/// The log's reading (round 4): the user information of a word runs from the
/// word start (after a written `scheme://`) to the word's last marker, and all
/// of it is replaced.
#[test]
fn user_information_runs_from_the_word_start_to_its_last_marker() {
    for (text, want) in [
        ("https://alice:pw@h/x", "https://#@h/x"),
        ("alice:p@ss:w@rd@h", "#@h"),
        ("a%40b@c", "#@c"),
        ("a@b%40c", "#%40c"),
        ("@h", "#@h"),
        // A path before it is part of the word.
        ("/relay////alice:pw@h/x", "#@h/x"),
        ("/relay/@h/x", "#@h/x"),
        // A `/`, `?` or `#` in the password is no way out.
        ("http://alice:hunter2/ss@host", "http://#@host"),
        ("http://alice:hunter2/ss/tt@host", "http://#@host"),
        ("http://alice:hunter2?x@host", "http://#@host"),
        ("http://alice:hunter2#x@host", "http://#@host"),
        // Two URLs in one word are one span, to the last marker.
        (
            "/a/http://u:p@one.test/b/ftp://v:q@two.test/c",
            "#@two.test/c",
        ),
        // Written white space ends a word.
        ("see //alice:pw/x@h now", "see #@h now"),
        (
            "url:http://a.test/\u{2003}url:http://u:p@b.test/",
            "url:http://a.test/\u{2003}#@b.test/",
        ),
        (
            "see http://h/x then note: bob@x.com",
            "see http://h/x then note: #@x.com",
        ),
        // No marker: as it came.
        (
            "https://example.test/a/b?c=d#e",
            "https://example.test/a/b?c=d#e",
        ),
        ("", ""),
        ("h:8080", "h:8080"),
        ("100%25 sure", "100%25 sure"),
        ("100% sure", "100% sure"),
        ("https:%2F%2Fh%3A8080%2Fx", "https:%2F%2Fh%3A8080%2Fx"),
        ("/a//b/c", "/a//b/c"),
    ] {
        assert_eq!(shown(text), want, "{text}");
    }
}

/// th-2j54c8, th-1s37qh: every spelling the rules do not decode is a bypass.
#[test]
fn an_encoded_marker_colon_or_delimiter_is_read_as_what_it_says() {
    for (text, want) in [
        ("https:%2F%2Falice:pw%40h/", "#%40h/"),
        ("https:%2f%2falice%3apw%40h/", "#%40h/"),
        ("/relay/https:%2F%2Falice%3Ahunter2%40host/x", "#%40host/x"),
        // Twice and three times encoded.
        ("https:%252F%252Falice:pw%2540h/", "#%2540h/"),
        ("alice%253Apw%252540h", "#%252540h"),
        // Backslash forms, raw and encoded.
        ("http:\\\\alice:hunter2\\ss@host", "http:\\\\#@host"),
        ("http:%5C%5Calice:hunter2%5Css%40host", "#%40host"),
        ("a%5Cb:pw@h", "#@h"),
        // A delimiter before the marker.
        ("http://alice:hunter2%2Fss%40host", "http://#%40host"),
        ("http://alice:hunter2/ss%40host", "http://#%40host"),
        ("http://alice:hunter2%3Fx%40host", "http://#%40host"),
        ("a%3Fb:pw@h%23c:d@e", "#@e"),
        // The reviewer's round-4 string: an encoded colon in the scheme.
        ("/relay/http%3A//alice:hunter2/ss%40host", "#%40host"),
        // Mixed-case escapes.
        ("alice:hunter2%4Ah%40Host", "#%40Host"),
        // A lone `%` or a bad escape stays a byte.
        ("alice:pw%4@h", "#@h"),
        ("alice:pw%zz@h", "#@h"),
    ] {
        assert_eq!(shown(text), want, "{text}");
    }
}

/// Written white space ends a word; nothing else does, and a decoded byte
/// never does.
#[test]
fn only_written_white_space_ends_a_word() {
    for (text, want) in [
        // Written white space: the password is cut from its marker.
        ("alice:pa ss@h", "alice:pa #@h"),
        ("a\tb:c@h", "a\t#@h"),
        ("a\u{2003}b:c@h", "a\u{2003}#@h"),
        // A written quote, bracket, `=` or sub-delimiter is inside the word:
        // the word is read from its start (over-masking, fail closed).
        ("alice:\"pw\"@h", "#@h"),
        ("x=a:b@h", "#@h"),
        ("(a:b@h)", "#@h)"),
        ("<a:b@h>", "#@h>"),
        ("alice:pa=ss@h", "#@h"),
        ("alice:pa(ss@h", "#@h"),
        ("{\"url\":\"http://a:b@h\"}", "#@h\"}"),
        // Decoded: one word.
        ("alice:pa%20ss%40h", "#%40h"),
        ("alice:pa%2520ss%2540h", "#%2540h"),
        ("alice:pa%22ss%40h", "#%40h"),
        ("alice:pa%3Dss%40h", "#%40h"),
        ("alice:pa%28ss%40h", "#%40h"),
        ("alice:pa%3Css%40h", "#%40h"),
        ("alice:pa%E2%80%83ss%40h", "#%40h"),
    ] {
        assert_eq!(shown(text), want, "{text}");
    }
}

#[test]
fn a_text_still_changing_after_the_rounds_is_withheld_whole() {
    // Three escapes deep is read; a fifth round would still change this.
    assert_eq!(shown("alice:hunter2%252540host"), "#%252540host");
    for text in [
        "alice:hunter2%2525252540host",
        "x%25252525252525252540y",
        "no user information here %25252525252525",
    ] {
        let reading = read(text.as_bytes());
        assert!(reading.runaway(), "{text}");
        assert_eq!(shown(text), "#", "{text}");
        assert_eq!(reading.secrets(), whole(text.len()), "{text}");
    }
    assert!(!read(b"%252540").runaway());
    // A text over the byte limit that holds an escape is withheld; one with
    // no escape is read as it is.
    let long = format!("{}%41", "a".repeat(MAX_BYTES));
    assert!(read(long.as_bytes()).runaway());
    let plain = "a".repeat(MAX_BYTES + 1);
    assert!(!read(plain.as_bytes()).runaway());
}

#[test]
fn a_host_loses_what_stands_before_its_last_marker() {
    assert_eq!(after_last_marker(b"user:pass@host"), b"host");
    assert_eq!(after_last_marker(b"user:pa%40ss%40host"), b"host");
    assert_eq!(after_last_marker(b"user%2540host"), b"host");
    assert_eq!(after_last_marker(b"host"), b"host");
    assert_eq!(after_last_marker(b"a%2525252540host"), b"");
}

#[test]
fn the_original_bytes_of_a_decoded_range_are_whole_escapes() {
    let text = b"a%2540b%3Ac";
    let reading = read(text);
    assert_eq!(reading.decoded(), b"a@b:c");
    assert_eq!(reading.original(0..1), 0..1);
    assert_eq!(reading.original(1..2), 1..6);
    assert_eq!(reading.original(1..4), 1..10);
    assert_eq!(reading.original(2..2), 6..6);
    assert_eq!(reading.original(5..5), text.len()..text.len());
}

/// What the recorder masks (round 4): the secret after the first `:` of the
/// user information of a word, the user name kept.
#[test]
fn the_recorder_masks_what_follows_the_first_colon_before_a_marker() {
    for (text, want) in [
        ("https://alice:pw@h/x", "https://alice:[REDACTED]@h/x"),
        ("alice:p@ss:w@rd@h", "alice:[REDACTED]@h"),
        (
            "http://alice:hunter2/ss@host",
            "http://alice:[REDACTED]@host",
        ),
        (
            "http://alice:hunter2?x@host",
            "http://alice:[REDACTED]@host",
        ),
        ("see //alice:pw/x@h now", "see //alice:[REDACTED]@h now"),
        (
            "http:\\\\alice:hunter2\\ss@host",
            "http:\\\\alice:[REDACTED]@host",
        ),
        // Encoded colon, marker and delimiters.
        (
            "https:%2F%2Falice:hunter2%40host/",
            "https:[REDACTED]%40host/",
        ),
        ("alice%253Apw%252540h", "alice%253A[REDACTED]%252540h"),
        (
            "http://alice:hunter2/ss%40host",
            "http://alice:[REDACTED]%40host",
        ),
        (
            "http://alice:hunter2%2Fss%40host",
            "http://alice:[REDACTED]%40host",
        ),
        // A `scheme://` that is not written is no scheme: the first colon is
        // the scheme's, and the secret reaches back to it.
        (
            "/relay/https:%2F%2Falice%3Ahunter2%40host/x",
            "/relay/https:[REDACTED]%40host/x",
        ),
        // The reviewer's round-4 string.
        (
            "/relay/http%3A//alice:hunter2/ss%40host",
            "/relay/http%3A[REDACTED]%40host",
        ),
        // A second URL in the word: the secret reaches back to the first colon
        // that is not a written scheme's.
        (
            "https://shop.test/r/http://alice:hunter2/ss%40host",
            "https://shop.test/r/http:[REDACTED]%40host",
        ),
        // Written white space ends the word, a URL stands in its own.
        (
            "url:http://a.test/\u{2003}url:http://u:p@b.test/",
            "url:http://a.test/\u{2003}url:[REDACTED]@b.test/",
        ),
        // One word: its first colon is the scheme's, which no `scheme://` at
        // the word start keeps.
        ("x?next=http://alice:pw@h/p", "x?next=http:[REDACTED]@h/p"),
        // Over-read, on purpose: a colon before a marker in one word.
        (
            "http://localhost:3000/@user",
            "http://localhost:[REDACTED]@user",
        ),
        (
            "http://localhost:3000/%40user",
            "http://localhost:[REDACTED]%40user",
        ),
        ("at 12:30%40 the meeting", "at 12:[REDACTED]%40 the meeting"),
        // `=` is not a break: a port's colon before an e-mail in a query.
        (
            "https://app:8443/login?email=a@b.c",
            "https://app:[REDACTED]@b.c",
        ),
        // No colon before a marker: nothing to mask.
        (
            "https://app/login?email=a@b.c",
            "https://app/login?email=a@b.c",
        ),
        (
            "see http://h/x then note: bob@x.com",
            "see http://h/x then note: bob@x.com",
        ),
        (
            "/users/alice%40example.test/x",
            "/users/alice%40example.test/x",
        ),
        ("alice%40example.com", "alice%40example.com"),
        ("a%40b@c", "a%40b@c"),
        ("@h", "@h"),
        ("", ""),
        // Quotes are inside the word: JSON over-masks from its first colon.
        (
            "{\"email\":\"a@b.c\",\"n\":\"x:y@z\"}",
            "{\"email\":[REDACTED]@z\"}",
        ),
    ] {
        assert_eq!(secrets_masked(text), want, "{text}");
        // A second pass changes nothing.
        assert_eq!(secrets_masked(want), want, "{want}");
    }
}

/// A byte decoded from an escape is data: it never ends a word nor the secret.
#[test]
fn a_decoded_delimiter_or_space_in_the_secret_does_not_hide_it() {
    for (text, want) in [
        (
            "/relay/https:%2F%2Falice%3Ahunter2%253Fx%40host/x",
            "/relay/https:[REDACTED]%40host/x",
        ),
        (
            "/relay/alice%3Ahunter2%253Fx%40host/x",
            "/relay/alice%3A[REDACTED]%40host/x",
        ),
        (
            "/relay/alice%3Ahunter2%2523x%40host/x",
            "/relay/alice%3A[REDACTED]%40host/x",
        ),
        (
            "/relay/alice%3A123%252Fhunter2%40host/x",
            "/relay/alice%3A[REDACTED]%40host/x",
        ),
        (
            "/relay/alice%3Ahunter2%2520x%40host/x",
            "/relay/alice%3A[REDACTED]%40host/x",
        ),
        (
            "/relay/alice%3Ahunter2%2522x%40host/x",
            "/relay/alice%3A[REDACTED]%40host/x",
        ),
        (
            "/relay/alice%3Ahunter2%2560x%40host/x",
            "/relay/alice%3A[REDACTED]%40host/x",
        ),
        (
            "/relay/alice%3Ahunter2%253Cx%40host/x",
            "/relay/alice%3A[REDACTED]%40host/x",
        ),
        ("alice%3Ahunter2%2520x%40host", "alice%3A[REDACTED]%40host"),
        (
            "alice%3Ahunter2%20x%40host/x",
            "alice%3A[REDACTED]%40host/x",
        ),
    ] {
        assert_eq!(secrets_masked(text), want, "{text}");
        assert_eq!(secrets_masked(want), want, "{want}");
    }
}

/// RFC 3986 lets a password hold the sub-delimiters `!$&'()*+,;=`; a quote or
/// a bracket, written, is inside the word as well (th-2j54c8, round 5).
#[test]
fn a_written_sub_delimiter_or_quote_in_the_secret_does_not_hide_it() {
    for sub in [
        "=", "(", ")", "'", "!", "$", "&", "*", "+", ",", ";", "\"", "`", "<", ">",
    ] {
        for marker in ["@", "%40", "%2540"] {
            for text in [
                format!("alice:pa{sub}ss{marker}host"),
                format!("http://alice:pa{sub}ss{marker}host"),
                format!("see http://alice:pa{sub}ss{marker}host/x then"),
                format!("alice%3Apa{sub}ss{marker}host"),
            ] {
                let got = secrets_masked(&text);
                assert!(!got.contains("pa"), "{text} -> {got}");
                assert!(!shown(&text).contains("pa"), "{text}");
            }
        }
    }
}

/// The one limit of the word rule: written white space inside a secret. No
/// URL holds it, and the text before it is a word of its own.
#[test]
fn written_white_space_is_the_limit_of_a_word() {
    for (text, want) in [
        ("alice:pa ss@h", "alice:pa ss@h"),
        ("alice:pa\tss@h", "alice:pa\tss@h"),
        ("a\u{2003}b:c@h", "a\u{2003}b:[REDACTED]@h"),
        ("alice:pa%20ss%40h", "alice:[REDACTED]%40h"),
    ] {
        assert_eq!(secrets_masked(text), want, "{text}");
    }
}

/// th-1hu33k: nothing is built per word, and what is built is counted first.
#[test]
fn words_are_read_one_at_a_time_and_counted_before_they_are_kept() {
    // Two million markers in one word: one span, nothing built per marker.
    let text = b"@/".repeat(2_000_000);
    let reading = read(&text);
    assert!(!reading.runaway());
    assert_eq!(reading.withheld(), vec![0..text.len() - 2]);
    let mut cursor = Cursor::secrets();
    assert_eq!(cursor.next(&reading), None);
    // Two million words with a marker each: more ranges than fit the memory
    // of the text, so the whole text is withheld without building the rest.
    let words = b"a@h ".repeat(1_000_000);
    let reading = read(&words);
    assert_eq!(reading.withheld(), whole(words.len()));
    assert_eq!(replace(&words, b"#").as_ref(), b"#");
    // A text with few enough of them is as it was.
    let few = b"a@h ".repeat(1000);
    assert_eq!(withheld(&few).len(), 1000);
    // The recorder reads the same words and keeps none of them.
    let secrets = b"a:b@h ".repeat(1_000_000);
    let reading = read(&secrets);
    let mut cursor = Cursor::secrets();
    let mut found = 0;
    while cursor.next(&reading).is_some() {
        found += 1;
    }
    assert_eq!(found, 1_000_000);
    // A map past its budget is not allocated: the text is runaway.
    let escapes = b"%41".repeat(1000);
    // (the bits of the decoded bytes are kept too: one a byte)
    let bits = escapes.len().div_ceil(8);
    assert!(read_within(&escapes, 4 * 999 + bits).runaway());
    assert!(!read_within(&escapes, 4 * 1000 + bits).runaway());
    assert_eq!(read_within(&escapes, 4 * 1000 + bits).escape_count(), 1000);
    // Rounds share the room: 1000 in the first, 1000 in the second.
    let twice = b"%2541".repeat(1000);
    let bits = twice.len().div_ceil(8);
    assert!(read_within(&twice, 4 * 1999 + bits).runaway());
    assert!(!read_within(&twice, 4 * 2000 + bits).runaway());
}

/// A text of many words with no marker is read in time linear in it.
#[test]
fn many_words_with_no_marker_are_read_in_linear_time() {
    for text in [
        "// ".repeat(500_000),
        "//a:b ".repeat(300_000),
        "x://".repeat(500_000),
        "a:b".repeat(500_000),
    ] {
        assert_eq!(withheld(text.as_bytes()).len(), 0);
    }
    let text = format!("{}//u:p@h", "// ".repeat(500_000));
    assert_eq!(withheld(text.as_bytes()).len(), 1);
}

/// th-1hu33k: the reader's memory is never past its budget for a text of
/// markers, whether the reading keeps a map (`%40/`) or not (`@/`), and a
/// recorder that reads it as it goes keeps none of the spans.
#[test]
fn the_reader_holds_no_more_than_its_budget_for_a_text_of_markers() {
    use crate::redact::scan::{Reader, memory_budget};
    for text in [
        b"@/".repeat(2_000_000),
        b"%40/".repeat(1_000_000),
        b"a:b@/".repeat(800_000),
        b"//a:b%40".repeat(500_000),
        b"a:b@h ".repeat(600_000),
    ] {
        let reader = Reader::new(&text);
        let found = reader.userinfo_secrets().count();
        assert!(
            reader.held() <= memory_budget(text.len()),
            "{} held {}",
            text.len(),
            reader.held()
        );
        // Nothing but the reading's map is held: no list of spans.
        assert!(reader.held() <= text.len() + 4 * text.len() / 3, "{found}");
        let masked = crate::redact::mask_userinfo(&text);
        assert!(masked.len() <= text.len() * 16);
        // The log's reading collects, and is capped.
        let reading = read(&text);
        assert!(reading.withheld().len() <= reading.most_ranges().max(1));
        assert!(
            reading.most_ranges() * std::mem::size_of::<Range<usize>>()
                <= memory_budget(text.len()) / 4
        );
    }
}

/// `byte` as an escape `depth` times over: `%XX`, `%25XX`, `%2525XX`, ...;
/// as the byte itself at depth 0.
fn escaped(byte: u8, depth: usize) -> String {
    if depth == 0 {
        return char::from(byte).to_string();
    }
    format!("%{}{byte:02X}", "25".repeat(depth - 1))
}

/// The recorder's three entry points and the log's reading: what each
/// leaves of `text`.
fn shown_everywhere(text: &str) -> [(&'static str, String); 4] {
    use crate::redact::{Redactor, mask_userinfo, url_for_record};
    let rules = Redactor::standard();
    [
        (
            "mask_userinfo",
            String::from_utf8_lossy(&mask_userinfo(text.as_bytes())).into_owned(),
        ),
        (
            "scrub",
            String::from_utf8_lossy(&rules.scrub(text.as_bytes())).into_owned(),
        ),
        ("url_for_record", url_for_record(text)),
        ("log", shown(text)),
    ]
}

/// th-2j54c8 (rounds 3 and 4): in a word, no structural byte between the
/// colon and the marker, written (`/`, `\`, `?`, `#`, `:`, quotes, brackets
/// and the sub-delimiters `!$&'()*+,;=`) or encoded at any depth (white space
/// too, which written would end the word), hides the password, under a written scheme, an encoded scheme, an
/// encoded colon of the scheme and no scheme, with every spelling of the
/// marker, through every entry point.
#[test]
fn no_separator_between_the_colon_and_the_marker_hides_the_password() {
    // Written: every byte but white space (`!$&'()*+,;=` are the RFC 3986
    // sub-delimiters, a password may hold them). Encoded, white space too.
    let written = *b"/\\?#:@\"'`<>(=!$&*+,;";
    let data = *b"/\\?#: \t\n\r\"'`<>(=!$&*+,;@";
    let markers = ["@", "%40", "%2540", "%252540"];
    let places: [fn(&str) -> String; 12] = [
        |pw| pw.to_owned(),
        |pw| format!("/a/b/{pw}/c"),
        |pw| format!("https://{pw}/c"),
        |pw| format!("https%3A//{pw}/c"),
        |pw| format!("https:%2F%2F{pw}/c"),
        |pw| format!("https%3A%2F%2F{pw}/c"),
        |pw| format!("/relay/https://{pw}/x"),
        |pw| format!("/relay/http%3A//{pw}/x"),
        |pw| format!("/relay/https:%2F%2F{pw}/x"),
        |pw| format!("/relay?u=https%3A%2F%2F{pw}"),
        |pw| format!("http://a.test/p?next=https://{pw}"),
        |pw| format!("see \"{pw}\" and //{pw} and x={pw}"),
    ];
    let mut leaks = Vec::new();
    let mut cases = 0;
    let separators = written
        .iter()
        .map(|&b| escaped(b, 0))
        .chain(
            data.iter()
                .flat_map(|&b| (1..=4).map(move |depth| escaped(b, depth))),
        )
        .collect::<Vec<_>>();
    for sep in &separators {
        for marker in markers {
            for colon in [":", "%3A", "%253A"] {
                let pw = format!("alice{colon}hunter2{sep}x{marker}host");
                for place in places {
                    let text = place(&pw);
                    cases += 1;
                    for (how, got) in shown_everywhere(&text) {
                        if got.contains("hunter2") {
                            leaks.push(format!("{how}: {text} -> {got}"));
                        }
                    }
                }
            }
        }
    }
    assert!(
        leaks.is_empty(),
        "{} leaks in {cases} cases, first:\n{}",
        leaks.len(),
        leaks
            .iter()
            .take(25)
            .cloned()
            .collect::<Vec<_>>()
            .join("\n")
    );
}

/// splitmix64 from `seed`: the draws of the generated words below.
fn draws(seed: u64) -> impl FnMut(usize) -> usize {
    let mut state = seed;
    move |below| {
        state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        usize::try_from((z ^ (z >> 31)) % below as u64).unwrap_or(0)
    }
}

/// One piece of a generated word: bytes the text writes (none of them white
/// space) or any byte encoded at depth 1 to 3.
fn piece(draw: &mut impl FnMut(usize) -> usize) -> String {
    const WRITTEN: [&str; 26] = [
        "a", "b1", "x.y", "-", "~", "_", "/", "//", "\\", "?", "#", ":", "%", ",", "=", "(", ")",
        "'", "\"", "`", "<", ">", "!", "$", "&", ";",
    ];
    // Every byte that is structure, white space or a sub-delimiter, and a
    // marker, encoded.
    const ENCODED: &[u8] = b"/\\?#: \t\n\r\"'`<>(=!$&*+,;@:.%a";
    if draw(2) == 0 {
        WRITTEN[draw(WRITTEN.len())].to_owned()
    } else {
        escaped(ENCODED[draw(ENCODED.len())], 1 + draw(3))
    }
}

/// Any word built from written and encoded bytes that holds
/// `<anything>:<secret><anything>@<host>` with no written white space in it
/// never shows `<secret>`: the secret's alphabet (capitals) cannot occur in
/// the template.
#[test]
fn a_generated_word_never_shows_the_secret_before_its_marker() {
    const SECRET: &[u8] = b"QZKJVWXY";
    const COLONS: [&str; 3] = [":", "%3A", "%253A"];
    const MARKERS: [&str; 4] = ["@", "%40", "%2540", "%252540"];
    let mut draw = draws(0x5eed_2026_1215);
    let mut leaks = Vec::new();
    for case in 0..6000 {
        let mut word = String::new();
        for _ in 0..draw(4) {
            word.push_str(&piece(&mut draw));
        }
        word.push_str(COLONS[draw(COLONS.len())]);
        let secret: String = (0..4 + draw(5))
            .map(|_| char::from(SECRET[draw(SECRET.len())]))
            .collect();
        word.push_str(&secret);
        for _ in 0..draw(5) {
            word.push_str(&piece(&mut draw));
        }
        word.push_str(MARKERS[draw(MARKERS.len())]);
        word.push_str("host");
        for _ in 0..draw(3) {
            word.push_str(&piece(&mut draw));
        }
        // Alone, and in a sentence.
        for text in [
            word.clone(),
            format!("see {word} then"),
            format!("u={word}&k=1"),
        ] {
            for (how, got) in shown_everywhere(&text) {
                if got.contains(&secret) {
                    leaks.push(format!("{case} {how}: {text} -> {got}"));
                }
            }
        }
    }
    assert!(
        leaks.is_empty(),
        "{} leaks, first:\n{}",
        leaks.len(),
        leaks
            .iter()
            .take(25)
            .cloned()
            .collect::<Vec<_>>()
            .join("\n")
    );
}

/// What holds no colon before a marker stays readable in the recorder.
#[test]
fn urls_that_hold_no_colon_before_a_marker_stay_readable() {
    for text in [
        "https://app/login?email=a@b.c",
        "https://app.test/a%3Fb?email=a@b.c",
        "see http://h/x then note: bob@x.com",
        "/users/alice%40example.test/x",
        "alice%40example.com",
        "a=1&email=bob%40x.com&t=2",
    ] {
        assert_eq!(secrets_masked(text), text, "{text}");
    }
}
