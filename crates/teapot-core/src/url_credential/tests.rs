use super::*;
use crate::redact::{MASK, Redactor, mask_userinfo};

/// `text` with its passwords masked.
fn passwords_masked(text: &str) -> String {
    String::from_utf8(replace(text.as_bytes(), passwords(text.as_bytes()), MASK)).expect("utf8")
}

/// `text` with its user information masked.
fn userinfos_masked(text: &str) -> String {
    String::from_utf8(replace(text.as_bytes(), userinfos(text.as_bytes()), MASK)).expect("utf8")
}

/// Harmless text that masking over-masks: a parser reads no user
/// information in it. th-oq5er3 (a port and an address in the query),
/// th-3rtq9u (an encoded URL with an address in its path), the over-masking
/// the bn-14k3 review accepted (`host:8443/@user`, `12:30@ the meeting`,
/// `url:` before a URL), and the lead's list (bn-2i78q).
const HARMLESS: &[&str] = &[
    // th-dyzz6c: a scheme-relative URL with no user information.
    "//host.test/u/@handle",
    "//host.test:8443/cart?email=a@b.c",
    "https://shop.test//u/@handle",
    // th-oq5er3.
    "https://shop.test:8443/cart?email=a@b.c",
    // th-3rtq9u.
    "https://shop.test/r/https:%2F%2Fhost%2Fusers%2Falice%40example.test",
    // bn-14k3's accepted over-masking.
    "https://shop.test:8443/@user",
    "host:8443/@user",
    "localhost:3000/@user",
    "http://localhost:3000/@user",
    "12:30@ the meeting",
    "12:30@meeting",
    "url:https://shop.test/@me",
    "upstream:http://proxy.test:3128/x@y",
    // An address, written or encoded, in a path, a query or a fragment.
    "https://shop.test/users/alice%40example.test/cart",
    "https://shop.test/users/alice@example.test/cart",
    "https://shop.test/u/@handle",
    "https://shop.test/u/%40handle?x=1",
    "https://shop.test:8443/u/%40handle",
    "https://shop.test/cart?email=a%40b.c&t=12:30",
    "https://shop.test/cart#to=a@b.c",
    "https://[::1]:8443/@user",
    "https://[::1]/a:b@c",
    "mailto:a@b.c",
    "https://shop.test/contact?to=mailto:a@b.c",
    "https://shop.test/contact?to=mailto%3Aa%40b.c",
    "bob@x.com",
    "a=1&email=bob%40x.com&t=12:30",
    // JSON and prose round a URL with a port, an address beside it.
    r#"{"cb":"https://shop.test:8443","email":"a@b.c","t":"12:30"}"#,
    r#"{"cb":"https://shop.test","email":"a@b.c"}"#,
    "see https://shop.test:8443 then write to a@b.c",
    // A port written as a reference's mask.
    "https://shop.test:[REDACTED]/users/@me",
];

#[test]
fn harmless_text_holds_no_password() {
    for text in HARMLESS {
        assert_eq!(passwords_masked(text), *text, "{text}");
    }
}

/// What a URL parser reads as user information with a password, as written
/// or decoded once: the password is masked, the user name and the host kept.
#[test]
fn a_password_a_parser_reads_is_found() {
    for (text, want) in [
        ("https://u:p@h", "https://u:[REDACTED]@h"),
        (
            "https://alice:hunter2@shop.test/cart",
            "https://alice:[REDACTED]@shop.test/cart",
        ),
        // A port after the host.
        (
            "https://u:p@shop.test:8443/x",
            "https://u:[REDACTED]@shop.test:8443/x",
        ),
        // An IPv6 host, with and without a port.
        (
            "https://u:p@[::1]:8443/x",
            "https://u:[REDACTED]@[::1]:8443/x",
        ),
        (
            "https://u:p@[2001:db8::1]/x",
            "https://u:[REDACTED]@[2001:db8::1]/x",
        ),
        // Any scheme with `//`; a special one with any slashes.
        ("postgres://u:p@db/x", "postgres://u:[REDACTED]@db/x"),
        ("https:u:p@h/x", "https:u:[REDACTED]@h/x"),
        ("https:\\\\u:p@h/x", "https:\\\\u:[REDACTED]@h/x"),
        ("HTTP:/u:p@h", "HTTP:/u:[REDACTED]@h"),
        // In JSON, a query, prose.
        (
            r#"{"dsn":"postgres://u:p@db/x"}"#,
            r#"{"dsn":"postgres://u:[REDACTED]@db/x"}"#,
        ),
        (
            "https://a.test/?next=https://u:p@h/x",
            "https://a.test/?next=https://u:[REDACTED]@h/x",
        ),
        ("see https://u:p@h then", "see https://u:[REDACTED]@h then"),
        // The last `@` of the authority ends it.
        ("https://u:p@ss@h/x", "https://u:[REDACTED]@h/x"),
        // Decoded once: the parts a server decodes.
        (
            "https://shop.test/r/https:%2F%2Falice%3Ahunter2%40host/x",
            "https://shop.test/r/https:%2F%2Falice%3A[REDACTED]%40host/x",
        ),
        (
            "https://shop.test/r/https%3A%2F%2Falice%3Ahunter2%40host",
            "https://shop.test/r/https%3A%2F%2Falice%3A[REDACTED]%40host",
        ),
        (
            "https://shop.test/r?u=https%3A%2F%2Falice%3Ahunter2%40host",
            "https://shop.test/r?u=https%3A%2F%2Falice%3A[REDACTED]%40host",
        ),
        (
            "https://alice%3Ahunter2%40shop.test/",
            "https://alice%3A[REDACTED]%40shop.test/",
        ),
        // A password that holds an escape after one round.
        (
            "https://shop.test/r/https:%2F%2Falice%3Ahunter2%253Fx%40host/x",
            "https://shop.test/r/https:%2F%2Falice%3A[REDACTED]%40host/x",
        ),
        // A password with a `/`: the port is no number (module docs).
        (
            "http://alice:hunter2/ss@host",
            "http://alice:[REDACTED]@host",
        ),
        (
            "https://shop.test/r/http://alice:hunter2/ss%40host",
            "https://shop.test/r/http://alice:[REDACTED]%40host",
        ),
        (r#"https://alice:p"w@host"#, "https://alice:[REDACTED]@host"),
    ] {
        assert_eq!(passwords_masked(text), want, "{text}");
        assert!(holds_password(text.as_bytes()), "{text}");
    }
}

/// th-dyzz6c: two or more `/` or `\\` start an authority with no scheme
/// before them (a scheme-relative URL a browser or server reads against its
/// page), raw and encoded once, in JSON, a header value, a query or form
/// value, an extract expression and markup text.
#[test]
fn a_scheme_relative_password_is_found() {
    for (text, want) in [
        (
            "//alice:hunter2@host.test/path",
            "//alice:[REDACTED]@host.test/path",
        ),
        (
            r#"{"item":7,"qty":1,"csrf":"{{csrf}}","callback":"//alice:hunter2@host.test/path"}"#,
            r#"{"item":7,"qty":1,"csrf":"{{csrf}}","callback":"//alice:[REDACTED]@host.test/path"}"#,
        ),
        (
            r#"{"callback":"%2F%2Falice%3Ahunter2%40host.test"}"#,
            r#"{"callback":"%2F%2Falice%3A[REDACTED]%40host.test"}"#,
        ),
        (
            "%2F%2Falice%3Ahunter2%40host.test",
            "%2F%2Falice%3A[REDACTED]%40host.test",
        ),
        (
            "%5C%5Calice%3Ahunter2%40host.test",
            "%5C%5Calice%3A[REDACTED]%40host.test",
        ),
        (
            "\\\\alice:hunter2@host.test",
            "\\\\alice:[REDACTED]@host.test",
        ),
        (
            "/\\alice:hunter2@host.test",
            "/\\alice:[REDACTED]@host.test",
        ),
        (
            "///alice:hunter2@host.test",
            "///alice:[REDACTED]@host.test",
        ),
        (
            "cb=//alice:hunter2@host.test&x=1",
            "cb=//alice:[REDACTED]@host.test&x=1",
        ),
        (
            "cb=%2F%2Falice%3Ahunter2%40host.test&x=1",
            "cb=%2F%2Falice%3A[REDACTED]%40host.test&x=1",
        ),
        (
            "see //alice:hunter2@host.test then",
            "see //alice:[REDACTED]@host.test then",
        ),
        (
            "<a>//alice:hunter2@host.test</a>",
            "<a>//alice:[REDACTED]@host.test</a>",
        ),
        (
            "//alice:hunter2@[::1]:8443/x",
            "//alice:[REDACTED]@[::1]:8443/x",
        ),
        (
            "//alice:hunter2@host.test:8443/x",
            "//alice:[REDACTED]@host.test:8443/x",
        ),
        // Fails closed: two slashes in a word start an authority.
        ("a//b:pw@d", "a//b:[REDACTED]@d"),
    ] {
        assert_eq!(passwords_masked(text), want, "{text}");
        assert!(holds_password(text.as_bytes()), "{text}");
    }
}

/// A user name alone is user information, not a password: [`userinfos`]
/// finds it, [`passwords`] does not.
#[test]
fn a_user_name_alone_is_user_information_and_no_password() {
    for (text, want) in [
        (
            "https://alice@shop.test/x",
            "https://[REDACTED]@shop.test/x",
        ),
        ("https://u:p@h/x", "https://[REDACTED]@h/x"),
        (
            "https://alice:@shop.test/x",
            "https://[REDACTED]@shop.test/x",
        ),
        (
            "?next=https%3A%2F%2Falice%40h",
            "?next=https%3A%2F%2F[REDACTED]%40h",
        ),
    ] {
        assert_eq!(userinfos_masked(text), want, "{text}");
    }
    for text in ["https://alice@shop.test/x", "https://alice:@shop.test/x"] {
        assert!(!holds_password(text.as_bytes()), "{text}");
    }
    for text in HARMLESS {
        assert_eq!(userinfos_masked(text), *text, "{text}");
    }
}

/// The policy redactor refuses by this reading; the display redactor still
/// masks by the word rule. Masking is unchanged: what it over-masks, it still
/// masks.
#[test]
fn masking_keeps_the_word_rule_and_a_refusal_reads_the_parser() {
    let shown = Redactor::standard();
    let refused = Redactor::standard().for_refusal();
    for text in [
        "https://shop.test:8443/cart?email=a@b.c",
        "https://shop.test:8443/@user",
        "url:https://shop.test/@me",
        r#"{"cb":"https://shop.test:8443","email":"a@b.c","t":"12:30"}"#,
    ] {
        let t = text.as_bytes();
        assert_ne!(mask_userinfo(t), t, "masking over-masks {text}");
        assert_ne!(shown.scrub(t), t, "scrub over-masks {text}");
        assert_eq!(refused.scrub(t), t, "{text}");
        if !text.starts_with('{') {
            assert_ne!(shown.url(t), t, "url over-masks {text}");
            assert_eq!(refused.url(t), t, "{text}");
        }
    }
    for text in [
        "https://alice:hunter2@shop.test/cart",
        "https://shop.test/r/https:%2F%2Falice%3Ahunter2%40host/x",
    ] {
        let t = text.as_bytes();
        assert_ne!(refused.url(t), t, "{text}");
        assert_ne!(refused.scrub(t), t, "{text}");
    }
}

/// Text that would make a reader go back over what it read: it is read once.
#[test]
fn many_authorities_are_read_in_linear_time() {
    for unit in [
        "https:",
        "https:x:",
        "x://a:b/",
        "http://a:b/x@",
        "https://h:p/https:",
        "%3A%2F%2F",
    ] {
        let text = unit.repeat(400_000 / unit.len());
        let started = std::time::Instant::now();
        let _ = passwords(text.as_bytes()).count();
        let _ = userinfos(text.as_bytes()).count();
        assert!(
            started.elapsed() < std::time::Duration::from_secs(5),
            "{unit}"
        );
    }
}

/// The pieces of a generated word: written bytes (white space too) and
/// encoded ones, schemes, ports, markers and colons.
const PIECES: &[&str] = &[
    "a",
    "b1",
    "x.y",
    "-",
    "~",
    "_",
    "/",
    "//",
    "\\",
    "?",
    "#",
    ":",
    "%",
    ",",
    "=",
    "(",
    ")",
    "'",
    "\"",
    "`",
    "<",
    ">",
    "!",
    "$",
    "&",
    ";",
    "[",
    "]",
    "{",
    "|",
    " ",
    "\t",
    "\u{a0}",
    "@",
    "%40",
    "%2540",
    "%3A",
    "%253A",
    "%2F",
    "%252F",
    "%20",
    "%3F",
    "%23",
    "%5C",
    "https:",
    "http://",
    "https://",
    "x-y://",
    "https:%2F%2F",
    "https%3A%2F%2F",
    "ftp:/",
    "mailto:",
    ":8443",
    ":443/",
    "[::1]",
    "[::1]:80",
    "[REDACTED]",
    "alice",
    "pw",
    "host",
];

fn word() -> impl proptest::strategy::Strategy<Value = String> {
    proptest::collection::vec(proptest::sample::select(PIECES), 0..14).prop_map(|p| p.concat())
}

use proptest::prelude::*;

/// Whether every byte of `inner` lies in one of `outer` (each in order and
/// apart).
fn covered(inner: &[Range<usize>], outer: &[Range<usize>]) -> bool {
    inner
        .iter()
        .all(|r| outer.iter().any(|o| o.start <= r.start && r.end <= o.end))
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(4000))]

    /// What a refusal reads is a part of what masking masks: every password
    /// lies in the recorder's secrets, every user information in the log's
    /// (bn-2i78q). Masking keeps its word rule; it never reads less.
    #[test]
    fn a_refusal_reads_a_part_of_what_masking_masks(text in word()) {
        let t = text.as_bytes();
        let masked = userinfo::read(t);
        let found: Vec<_> = passwords(t).collect();
        prop_assert!(covered(&found, &masked.secrets()), "passwords {found:?} of {text:?}");
        let found: Vec<_> = userinfos(t).collect();
        prop_assert!(covered(&found, &masked.withheld()), "user information {found:?} of {text:?}");
    }

    /// The ranges are in order and apart, and inside the text.
    #[test]
    fn ranges_are_in_order_and_apart(text in word()) {
        for ranges in [passwords(text.as_bytes()).collect::<Vec<_>>(), userinfos(text.as_bytes()).collect()] {
            prop_assert!(ranges.windows(2).all(|w| w[0].end < w[1].start), "{ranges:?}");
            prop_assert!(ranges.iter().all(|r| r.start < r.end && r.end <= text.len()), "{ranges:?}");
        }
    }
}
