//! bn-20fp: the URL grammar matrix. Each case is a URL and what the
//! recorder ([`url_for_record`]) makes of it; every case is also checked
//! through [`Redactor::url`], for idempotence, and cut at every length
//! ([`RecordedUrl::record_cut`]).

use crate::redact::{RecordedUrl, Redactor, url_for_record};

const JWT: &str = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.c2lnbmF0dXJl";
const AWS: &str = "AKIAABCDEFGHIJKLMNOP";

/// What no recorded text may hold: a secret of the matrix, or the start of
/// one.
const LEAKS: &[&str] = &["SECR", "eyJhbGci", "AKIAABCD"];

/// `(input, recorded)`.
#[allow(clippy::too_many_lines)] // One table of cases.
fn matrix() -> Vec<(String, String)> {
    let cases: &[(&str, &str)] = &[
        // A path parameter, then the query, a fragment, more segments.
        (
            "http://h.test/app/traps/delete;jsessionid=SECRET1?id=32",
            "http://h.test/app/traps/delete;jsessionid=[REDACTED]?id=32",
        ),
        (
            "/delete;jsessionid=SECRET1?id=32",
            "/delete;jsessionid=[REDACTED]?id=32",
        ),
        ("/a;jsessionid=SECRET1#top", "/a;jsessionid=[REDACTED]#top"),
        (
            "/a;jsessionid=SECRET1/b/c?id=1",
            "/a;jsessionid=[REDACTED]/b/c?id=1",
        ),
        // Several parameters in one segment, and across segments.
        (
            "/a;x=1;jsessionid=SECRET1;y=2/b",
            "/a;x=1;jsessionid=[REDACTED];y=2/b",
        ),
        (
            "/a;session=SECRET1/b;token=SECRET2/c;k=v?id=3#f",
            "/a;session=[REDACTED]/b;token=[REDACTED]/c;k=v?id=3#f",
        ),
        (
            "/a;jsessionid=SECRET1?token=SECRET2&id=4#access_token=SECRET3&state=ok",
            "/a;jsessionid=[REDACTED]?token=[REDACTED]&id=4#access_token=[REDACTED]&state=ok",
        ),
        // A query value, then the fragment or the next pair.
        ("/p?token=SECRET1#frag", "/p?token=[REDACTED]#frag"),
        (
            "/p?id=1&api_key=SECRET1&page=2",
            "/p?id=1&api_key=[REDACTED]&page=2",
        ),
        // A `;` inside a query value stays in the value (as before).
        // A raw `;` in a query is ambiguous (bn-26rd th-34bbbf): the query is masked whole.
        ("/p?token=SECRET1;id=3", "/p?[REDACTED]"),
        ("/p?a=1;jsessionid=SECRET1&id=2", "/p?[REDACTED]"),
        (
            "/p#access_token=SECRET1&state=ok",
            "/p#access_token=[REDACTED]&state=ok",
        ),
        (
            "/p?q=1#a=1;session=SECRET1&b=2",
            "/p?q=1#a=1;session=[REDACTED]&b=2",
        ),
        // Percent-encoded delimiters are data.
        (
            "/a;jsessionid=SECRET1%3Fid%3D32?id=33",
            "/a;jsessionid=[REDACTED]?id=33",
        ),
        (
            "/a;jsessionid=SECRET1%2Fb%23c%3Bd/e",
            "/a;jsessionid=[REDACTED]/e",
        ),
        (
            "/p?token=SECRET1%26id%3D3%23x&id=4",
            "/p?token=[REDACTED]&id=4",
        ),
        (
            "/p#access_token=SECRET1%26x%3D1&state=ok",
            "/p#access_token=[REDACTED]&state=ok",
        ),
        (
            "/p?q=a%26token%3DSECRET1&id=4",
            "/p?q=a%26token%3D%5BREDACTED%5D&id=4",
        ),
        // A name percent-encoded is judged decoded.
        (
            "/p;js%65ssionid=SECRET1/q?%74oken=SECRET2&id=5",
            "/p;js%65ssionid=[REDACTED]/q?%74oken=[REDACTED]&id=5",
        ),
        // A sensitive name in a segment, as a parameter, after the user
        // information.
        (
            "http://h.test/token=SECRET1/next?id=1",
            "http://h.test/token=[REDACTED]/next?id=1",
        ),
        ("/p;password=SECRET1", "/p;password=[REDACTED]"),
        (
            "http://bob:SECRET1@h.test/a;jsessionid=SECRET2?id=9",
            "http://h.test/a;jsessionid=[REDACTED]?id=9",
        ),
        // Kept names: nothing changes.
        (
            "http://h.test:8080/a;v=1/b?q=hello&page=2#sec",
            "http://h.test:8080/a;v=1/b?q=hello&page=2#sec",
        ),
        (
            "/items;type=a/list?sort=asc&tags=x;y#top",
            "/items;type=a/list?[REDACTED]#top",
        ),
        ("/p?next=/a/b&x=1", "/p?next=/a/b&x=1"),
        // Text that is not a URL, and a relative reference: fail closed.
        ("password=abc/def ghi", "password=[REDACTED] ghi"),
        ("a=1&token=SECRET1/x", "a=1&token=[REDACTED]"),
    ];
    let mut out: Vec<(String, String)> = cases
        .iter()
        .map(|(i, o)| ((*i).to_owned(), (*o).to_owned()))
        .collect();
    // Secret formats under kept names, in every part.
    for (input, want) in [
        ("/p?x={JWT}&id=5", "/p?x=[REDACTED]&id=5"),
        ("/p;x={JWT}/q?id=5", "/p;x=[REDACTED]/q?id=5"),
        ("/p/{AWS}/q?id=5", "/p/[REDACTED]/q?id=5"),
        ("/p#k={AWS}&id=5", "/p#k=[REDACTED]&id=5"),
    ] {
        out.push((
            input.replace("{JWT}", JWT).replace("{AWS}", AWS),
            want.to_owned(),
        ));
    }
    out
}

/// Every case records to its form; the recorded form holds no secret and
/// records to itself.
#[test]
fn every_url_part_ends_its_value_at_its_own_delimiter() {
    let mut failed = Vec::new();
    let cases = matrix();
    for (input, want) in &cases {
        let got = url_for_record(input);
        if &got != want {
            failed.push(format!("record {input}\n   got  {got}\n   want {want}"));
        }
        if LEAKS.iter().any(|l| got.contains(l)) {
            failed.push(format!("leak {input}: {got}"));
        }
        let again = url_for_record(&got);
        if again != got {
            failed.push(format!("not idempotent {input}: {got} -> {again}"));
        }
        // Without user information, the redactor's URL rule is the
        // recorder's.
        if !input.contains('@') {
            let r = Redactor::standard();
            let url = String::from_utf8_lossy(&r.url(input.as_bytes())).into_owned();
            if &url != want {
                failed.push(format!("url {input}\n   got  {url}\n   want {want}"));
            }
            let again = String::from_utf8_lossy(&r.url(url.as_bytes())).into_owned();
            if again != url {
                failed.push(format!("url not idempotent {input}: {url} -> {again}"));
            }
        }
    }
    assert!(
        failed.is_empty(),
        "{} of {} cases failed:\n{}",
        failed.len(),
        cases.len(),
        failed.join("\n")
    );
}

/// `Redactor::url` keeps the user name and masks the password (or the whole
/// user part), and the rest of the URL is read as the grammar reads it.
#[test]
fn the_user_information_goes_and_the_rest_is_read_by_parts() {
    let r = Redactor::standard();
    let mut failed = Vec::new();
    for (input, want) in [
        (
            "http://bob:SECRET1@h.test/a;jsessionid=SECRET2?id=9#f",
            "http://bob:[REDACTED]@h.test/a;jsessionid=[REDACTED]?id=9#f",
        ),
        (
            "http://SECRET1@h.test/a?id=9",
            "http://[REDACTED]@h.test/a?id=9",
        ),
        (
            "//bob:SECRET1@h.test/a?token=SECRET2#x",
            "//bob:[REDACTED]@h.test/a?token=[REDACTED]#x",
        ),
    ] {
        let got = String::from_utf8_lossy(&r.url(input.as_bytes())).into_owned();
        if got != want {
            failed.push(format!("{input}\n   got  {got}\n   want {want}"));
        }
        let again = String::from_utf8_lossy(&r.url(got.as_bytes())).into_owned();
        if again != got {
            failed.push(format!("not idempotent {input}: {got} -> {again}"));
        }
    }
    assert!(failed.is_empty(), "{}", failed.join("\n"));
}

/// A recorded URL cut at any length is a prefix of the whole record and
/// holds no secret, nor the start of one.
#[test]
fn a_cut_record_is_a_prefix_of_the_whole_and_holds_no_secret() {
    let mut failed = 0usize;
    let mut first = None;
    for (input, _) in matrix() {
        let whole = RecordedUrl::record(&input);
        for max in 0..=input.len() + 4 {
            let kept = RecordedUrl::record_cut(&input, max);
            let end = whole.as_str().floor_char_boundary(max);
            let ok = kept.as_str() == &whole.as_str()[..end]
                && !LEAKS.iter().any(|l| kept.as_str().contains(l));
            if !ok {
                failed += 1;
                first.get_or_insert_with(|| format!("{input} at {max}: {}", kept.as_str()));
            }
        }
    }
    assert_eq!(failed, 0, "first: {first:?}");
}

/// Text that is not a URL keeps the free-text rule, where a value may take
/// what follows it (fail closed): no secret survives, whatever the shape.
#[test]
fn text_that_is_not_a_url_fails_closed() {
    for input in [
        "/go/http://u:SECRET1@h.test/x;jsessionid=SECRET2?id=1",
        "/go/https://SECRET1@h.test/x",
        "/p;jsessionid=SECRET1 ?id=1",
        "/p?token=\"SECRET1 SECRET2\"&id=1",
        "/p?a=1\u{3000}password=SECRET1/x",
        "/p\u{0}?token=SECRET1",
    ] {
        let r = Redactor::standard();
        let got = String::from_utf8_lossy(&r.url(input.as_bytes())).into_owned();
        assert!(!got.contains("SECR"), "{input:?}: {got}");
        let got = url_for_record(input);
        assert!(!got.contains("SECR"), "{input:?}: {got}");
    }
}

/// bn-1lfi8: a query whose pairs cannot all be paid for is masked whole at
/// once, before any pair's pipeline runs; the URL grammar once read pairs
/// until the meter ran out, and masked whole then.
#[test]
fn a_query_past_the_meter_is_masked_before_its_pairs_are_read() {
    let r = Redactor::standard();
    let url = format!("https://h.test/x?{}token=SECRET1", "a=x&".repeat(256 << 10));
    let _ = crate::redact::work::take_charges();
    let out = r.url(url.as_bytes());
    let charges = crate::redact::work::take_charges();
    assert_eq!(out, b"[REDACTED]");
    assert!(charges < 100, "{charges} charges");
}

/// bn-1lfi8: the pre-pass masks exactly what the pairs' loop masks. For
/// each shape of pair, the largest query kept is the same with the pre-pass
/// and without it, and so is every output around it.
#[test]
fn the_query_pre_pass_masks_what_the_loop_masks() {
    let r = Redactor::standard();
    let url = |unit: &str, n: usize| format!("https://h.test/x?{}token=SECRET1", unit.repeat(n));
    let read = |text: &str, pre: bool| {
        super::PRE_PASS.with(|p| p.set(pre));
        let out = r.url(text.as_bytes());
        super::PRE_PASS.with(|p| p.set(true));
        out
    };
    // Shapes whose pairs cost more than the meter gives their bytes, so a
    // long enough query is masked: plain, encoded, bare names, longer
    // pairs, and sensitive pairs (no pipeline) among them.
    for unit in ["a=x&", "a=%41&", "a&", "ab=xy&", "a=x&a=x&a=x&pin=y&"] {
        // The largest count kept without the pre-pass.
        const MOST: usize = 12_000;
        let (mut lo, mut hi) = (0_usize, MOST);
        while lo < hi {
            let mid = (lo + hi).div_ceil(2);
            if read(&url(unit, mid), false) == b"[REDACTED]" {
                hi = mid - 1;
            } else {
                lo = mid;
            }
        }
        assert!(lo < MOST, "{unit}: never masked, no boundary");
        for n in lo.saturating_sub(2)..=lo + 2 {
            let text = url(unit, n);
            assert_eq!(read(&text, true), read(&text, false), "{unit} x {n}");
        }
    }
}
