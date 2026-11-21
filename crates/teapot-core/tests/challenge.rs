//! Fixture and property tests for the challenge classifier (bn-p1a5).
//!
//! Positive fixtures are under `tests/challenge/positive/`, reduced to the
//! few lines that carry the marker (written for teapot, no third-party page
//! bodies). Clean fixtures are under `tests/challenge/clean/`: ordinary
//! pages, and pages that only talk about a vendor or a marker.

use proptest::prelude::*;
use teapot_core::challenge::{
    Challenge, MAX_BODY_PREFIX, Matcher, Signature, bundled_signatures, classify,
};
use teapot_core::flow::Headers;

fn fixture(dir: &str, name: &str) -> Vec<u8> {
    let path = format!(
        "{}/tests/challenge/{dir}/{name}",
        env!("CARGO_MANIFEST_DIR")
    );
    std::fs::read(&path).unwrap_or_else(|e| panic!("{path}: {e}"))
}

fn headers(pairs: &[(&str, &str)]) -> Headers {
    pairs.iter().copied().collect()
}

struct Case {
    file: &'static str,
    status: u16,
    headers: &'static [(&'static str, &'static str)],
    vendor: &'static str,
    id: &'static str,
}

const POSITIVE: &[Case] = &[
    Case {
        file: "cloudflare_mitigated.html",
        status: 403,
        headers: &[("Server", "cloudflare"), ("CF-Mitigated", "challenge")],
        vendor: "cloudflare",
        id: "cloudflare-mitigated",
    },
    Case {
        file: "cloudflare_interstitial.html",
        status: 503,
        headers: &[("Server", "cloudflare")],
        vendor: "cloudflare",
        id: "cloudflare-interstitial",
    },
    Case {
        file: "cloudflare_script.html",
        status: 403,
        headers: &[],
        vendor: "cloudflare",
        id: "cloudflare-interstitial",
    },
    Case {
        file: "akamai_denied.html",
        status: 403,
        headers: &[("Server", "AkamaiGHost")],
        vendor: "akamai",
        id: "akamai-reference",
    },
    Case {
        file: "datadome_block.html",
        status: 403,
        headers: &[],
        vendor: "datadome",
        id: "datadome-captcha",
    },
    Case {
        file: "perimeterx_block.html",
        status: 403,
        headers: &[],
        vendor: "perimeterx",
        id: "perimeterx-captcha",
    },
    Case {
        file: "imperva_incident.html",
        status: 403,
        headers: &[("X-Iinfo", "1-2-3")],
        vendor: "imperva",
        id: "imperva-incident",
    },
    Case {
        file: "imperva_resource.html",
        status: 403,
        headers: &[],
        vendor: "imperva",
        id: "imperva-incident",
    },
];

#[test]
fn every_bundled_signature_has_a_positive_fixture() {
    for s in bundled_signatures() {
        assert!(
            POSITIVE.iter().any(|c| c.id == s.id),
            "no fixture for {}",
            s.id
        );
    }
}

#[test]
fn positive_fixtures_are_classified() {
    for c in POSITIVE {
        let body = fixture("positive", c.file);
        let got = classify(c.status, &headers(c.headers), &body);
        assert_eq!(
            got,
            Some(Challenge {
                vendor: c.vendor.into(),
                signature_id: c.id.into()
            }),
            "{}",
            c.file
        );
    }
}

#[test]
fn positive_fixtures_need_their_status() {
    // The same page served 200 is content (a site may show these words).
    for c in POSITIVE {
        let body = fixture("positive", c.file);
        assert_eq!(
            classify(200, &headers(c.headers), &body),
            None,
            "{}",
            c.file
        );
        assert_eq!(
            classify(404, &headers(c.headers), &body),
            None,
            "{}",
            c.file
        );
    }
}

#[test]
fn clean_pages_are_not_challenges() {
    let names = [
        "ordinary_403.html",
        "login.html",
        "article_just_a_moment.html",
        "mentions_cloudflare.html",
        "mentions_akamai.html",
        "mentions_datadome.html",
        "mentions_perimeterx.html",
        "mentions_imperva.html",
        "not_found.html",
        "beacon_only.html",
    ];
    assert_eq!(names.len(), 10);
    for n in names {
        let body = fixture("clean", n);
        // beacon_only holds the markers of sensor scripts that ordinary
        // pages carry; it is only ever served 200.
        let statuses: &[u16] = if n == "beacon_only.html" {
            &[200]
        } else {
            &[200, 401, 403, 404, 429, 503]
        };
        for &st in statuses {
            assert_eq!(
                classify(st, &Headers::default(), &body),
                None,
                "{n} at {st}"
            );
        }
    }
}

#[test]
fn datadome_header_alone_is_not_a_challenge() {
    // A protected site sends x-datadome on ordinary responses too.
    let body = fixture("clean", "datadome_header_ordinary.html");
    let h = headers(&[("X-DataDome", "protected")]);
    for st in [403, 200] {
        assert_eq!(classify(st, &h, &body), None, "status {st}");
    }
}

#[test]
fn ordinary_error_headers_are_not_challenges() {
    let h = headers(&[
        ("Server", "cloudflare"),
        ("CF-Ray", "8a1b2c3d4e5f-AMS"),
        ("Set-Cookie", "ak_bmsc=abc; Path=/"),
        ("X-Iinfo", "1-2-3"),
    ]);
    assert_eq!(classify(403, &h, b"<h1>Forbidden</h1>"), None);
    // cf-mitigated with another value is not the challenge marker.
    let h = headers(&[("cf-mitigated", "block")]);
    assert_eq!(classify(403, &h, b""), None);
}

#[test]
fn marker_deep_in_the_body_is_not_a_challenge() {
    // Deep in the page, past every signature's window, at 403 and 503.
    for marker in [
        "<title>Just a moment...</title>",
        "__cf_chl",
        "Access Denied Reference #18.2f6a1b02.1760000000.1c3d4e5f",
        "captcha-delivery.com",
        "id=\"px-captcha\"",
        "Incapsula incident ID: 1",
    ] {
        let mut body = vec![b' '; 5000];
        body.extend_from_slice(marker.as_bytes());
        for st in [403, 503] {
            assert_eq!(classify(st, &Headers::default(), &body), None, "{marker}");
        }
    }
}

#[test]
fn bounded_work_reads_only_the_prefix() {
    // A marker just past the 16 KiB cut is invisible whatever the length
    // of what follows; one inside it is found. The 20 MB body gives the
    // same answer as its first 16 KiB, because the slice is cut before
    // any matching.
    let wide = Matcher::compile(&[Signature {
        id: "wide".into(),
        vendor: "test".into(),
        status: None,
        header: None,
        body_prefix: Some("needle".into()),
        prefix_bytes: MAX_BODY_PREFIX,
    }])
    .expect("compiles");
    let mut big = vec![b'x'; 20 * 1024 * 1024];
    big[MAX_BODY_PREFIX..MAX_BODY_PREFIX + 6].copy_from_slice(b"needle");
    let h = Headers::default();
    assert_eq!(wide.classify(200, &h, &big), None);
    assert_eq!(wide.classify(200, &h, &big[..MAX_BODY_PREFIX]), None);
    big[MAX_BODY_PREFIX - 6..MAX_BODY_PREFIX].copy_from_slice(b"needle");
    assert!(wide.classify(200, &h, &big).is_some());
    assert_eq!(
        wide.classify(200, &h, &big),
        wide.classify(200, &h, &big[..MAX_BODY_PREFIX])
    );
}

#[test]
fn hostile_patterns_stay_linear() {
    // A pattern that backtracks exponentially in a backtracking engine.
    let evil = Matcher::compile(&[Signature {
        id: "evil".into(),
        vendor: "test".into(),
        status: None,
        header: None,
        body_prefix: Some("(a+)+$".into()),
        prefix_bytes: MAX_BODY_PREFIX,
    }])
    .expect("compiles");
    let mut body = vec![b'a'; MAX_BODY_PREFIX - 1];
    body.push(b'!');
    // Finishes at once (no match at end of input); a backtracker would not.
    assert_eq!(evil.classify(200, &Headers::default(), &body), None);
}

proptest! {
    #[test]
    fn never_panics_on_hostile_input(
        status in any::<u16>(),
        body in proptest::collection::vec(any::<u8>(), 0..4096),
        names in proptest::collection::vec((".{0,12}", ".{0,40}"), 0..8),
    ) {
        let h: Headers = names.iter().map(|(n, v)| (n.as_bytes().to_vec(), v.as_bytes().to_vec())).collect();
        let _ = classify(status, &h, &body);
    }

    #[test]
    fn a_prefix_gives_the_same_answer_as_the_whole(
        body in proptest::collection::vec(any::<u8>(), MAX_BODY_PREFIX..MAX_BODY_PREFIX + 512),
        status in prop::sample::select(vec![200u16, 403, 503]),
    ) {
        let h = Headers::default();
        prop_assert_eq!(classify(status, &h, &body), classify(status, &h, &body[..MAX_BODY_PREFIX]));
    }
}
