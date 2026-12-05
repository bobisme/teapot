//! Table tests of discovery (every location, the testbed's carriers),
//! substitution (every location), the state's rules, and hostile input.

#![allow(clippy::assert_is_empty, reason = "tests: empty is what is asserted")]

use std::fmt::Write as _;

use proptest::prelude::*;
use time::macros::datetime;

use super::*;
use crate::flow::{HttpVersion, RequestLine, Timing, WireBytes};

const T0: OffsetDateTime = datetime!(2026-11-21 12:00 UTC);

fn url(text: &str) -> Url {
    Url::parse(text).expect("url")
}

fn headers(lines: &[(&str, &str)]) -> Headers {
    let mut h = Headers::default();
    for (n, v) in lines {
        h.push(*n, *v);
    }
    h
}

/// `(name, key, location, value)` of one token found.
type Found = (String, String, TokenLocation, String);

/// Every token found.
fn found(headers: &Headers, body: &str) -> Vec<Found> {
    discover(
        &url("http://app.example.test/app/profile"),
        headers,
        body.as_bytes(),
    )
    .tokens
    .into_iter()
    .map(|t| {
        (
            t.name,
            t.key,
            t.location,
            t.value.expose_secret().to_owned(),
        )
    })
    .collect()
}

fn one(name: &str, key: &str, location: TokenLocation, value: &str) -> Vec<Found> {
    vec![(name.to_owned(), key.to_owned(), location, value.to_owned())]
}

const HTML: (&str, &str) = ("Content-Type", "text/html; charset=utf-8");
const JSON: (&str, &str) = ("Content-Type", "application/json");

#[test]
fn names_and_keys() {
    for good in [
        "csrf_token",
        "csrf-token",
        "X-CSRF-Token",
        "X-XSRF-TOKEN",
        "XSRF-TOKEN",
        "_token",
        "authenticity_token",
        "__RequestVerificationToken",
        "csrfmiddlewaretoken",
        "_csrf",
    ] {
        assert!(is_token_name(good), "{good}");
    }
    for bad in [
        "csrf-param",
        "_csrf_header",
        "csrf_name",
        "token",
        "session",
        "",
        &"csrf".repeat(100),
    ] {
        assert!(!is_token_name(bad), "{bad}");
    }
    // One token, whatever carries it.
    for name in ["csrf_token", "csrf-token", "X-CSRF-Token", "CSRF_TOKEN"] {
        assert_eq!(token_key(name), "csrftoken", "{name}");
    }
    assert_eq!(token_key("XSRF-TOKEN"), token_key("X-XSRF-TOKEN"));
    assert_eq!(
        token_key("__RequestVerificationToken"),
        "requestverificationtoken"
    );
}

#[test]
fn discovery_finds_every_location() {
    use TokenLocation::{Cookie, Form, Header, Json, Meta};
    let cases: Vec<(&str, Headers, &str, Vec<Found>)> = vec![
        (
            "hidden input",
            headers(&[HTML]),
            r#"<form><input type="hidden" name="csrf_token" value="csrf-0001"></form>"#,
            one("csrf_token", "csrftoken", Form, "csrf-0001"),
        ),
        (
            "authenticity_token (Rails)",
            headers(&[HTML]),
            r#"<input name="authenticity_token" value="r+a/ils=">"#,
            one("authenticity_token", "authenticitytoken", Form, "r+a/ils="),
        ),
        (
            "_token (Laravel)",
            headers(&[HTML]),
            r"<input type=hidden name=_token value=lv1>",
            one("_token", "token", Form, "lv1"),
        ),
        (
            "__RequestVerificationToken (ASP.NET)",
            headers(&[HTML]),
            r#"<input name="__RequestVerificationToken" type="hidden" value="CfDJ8">"#,
            one(
                "__RequestVerificationToken",
                "requestverificationtoken",
                Form,
                "CfDJ8",
            ),
        ),
        (
            "meta",
            headers(&[HTML]),
            r#"<html><head><meta name="csrf-token" content="m-1"></head></html>"#,
            one("csrf-token", "csrftoken", Meta, "m-1"),
        ),
        (
            "csrf-param names the field and is not a token",
            headers(&[HTML]),
            r#"<meta name="csrf-param" content="authenticity_token"><meta name="csrf-token" content="t">"#,
            one("csrf-token", "csrftoken", Meta, "t"),
        ),
        (
            "the testbed's response header",
            headers(&[HTML, ("X-CSRF-Token", "csrf-0007")]),
            "",
            one("X-CSRF-Token", "csrftoken", Header, "csrf-0007"),
        ),
        (
            "XSRF-TOKEN cookie (to be echoed as X-XSRF-TOKEN)",
            headers(&[
                ("Set-Cookie", "XSRF-TOKEN=ax%3D1; Path=/"),
                ("Set-Cookie", "sid=s1; HttpOnly"),
            ]),
            "",
            one("XSRF-TOKEN", "xsrftoken", Cookie, "ax%3D1"),
        ),
        (
            "JSON leaf, nested",
            headers(&[JSON]),
            r#"{"data":{"items":[{"csrf_token":"j-9"}]},"note":"csrf"}"#,
            one("csrf_token", "csrftoken", Json, "j-9"),
        ),
        (
            "a JSON number named csrf is not a token",
            headers(&[JSON]),
            r#"{"csrf":12}"#,
            Vec::new(),
        ),
        (
            "HTML with no content type",
            Headers::default(),
            r#"  <input name="xsrf" value="x1">"#,
            one("xsrf", "xsrf", Form, "x1"),
        ),
        (
            "a text body is not parsed",
            headers(&[("Content-Type", "text/plain")]),
            r#"<input name="csrf_token" value="v">"#,
            Vec::new(),
        ),
    ];
    for (what, h, body, want) in cases {
        assert_eq!(found(&h, body), want, "{what}");
    }
}

#[test]
fn the_testbed_page_gives_one_token_from_three_carriers() {
    // As `auth.rs` renders an authenticated form: the header first, then
    // the meta tag and the hidden field, all one key.
    let page = "<!doctype html><html><head><meta name=\"csrf-token\" content=\"csrf-0002\">\n</head><body>\
        <form method=\"post\" action=\"/app/profile\">\n<input type=\"hidden\" name=\"csrf_token\" value=\"csrf-0002\">\n\
        <label>Display name <input type=\"text\" name=\"display_name\" value=\"alice\"></label></form></body></html>";
    let d = discover(
        &url("http://app.example.test/app/profile"),
        &headers(&[HTML, ("X-CSRF-Token", "csrf-0002")]),
        page.as_bytes(),
    );
    assert_eq!(d.tokens.len(), 1, "{d:?}");
    assert_eq!(d.tokens[0].source(), "header:X-CSRF-Token");
    let mut state = CsrfState::new();
    let report = state.learn(&d, &url("http://app.example.test/app/profile#x"), T0);
    assert_eq!(report.stored, 1);
    assert_eq!(
        state.fresh("csrftoken").map(Secret::expose_secret),
        Some("csrf-0002")
    );
    assert_eq!(
        state.source_page("csrftoken"),
        Some("http://app.example.test/app/profile"),
        "no fragment"
    );
}

fn request(method: &str, target: &str, lines: &[(&str, &str)]) -> Request {
    Request {
        line: Some(RequestLine {
            method: WireBytes::from(method),
            target: WireBytes::from(target),
            version: HttpVersion::Http11,
        }),
        headers: headers(lines),
        body: None,
        trailers: None,
        raw_head: WireBytes(Vec::new()),
        anomalies: Vec::new(),
        timing: Timing::starting(T0),
    }
}

const FORM: (&str, &str) = ("Content-Type", "application/x-www-form-urlencoded");

/// Substitutes `fresh` for every token and returns the target, the
/// header values named `header`, the body, and the tags.
fn swap(mut req: Request, body: &str, fresh: &str) -> (String, Vec<String>, String, Vec<String>) {
    let mut body = (!body.is_empty()).then(|| body.as_bytes().to_vec());
    let replaced = substitute(&mut req, &mut body, |_, _| Some(Secret::new(fresh)));
    let target = String::from_utf8(req.line.expect("line").target.0).expect("utf-8");
    let values = req
        .headers
        .iter()
        .map(|h| {
            format!(
                "{}: {}",
                String::from_utf8_lossy(h.name()),
                String::from_utf8_lossy(h.value())
            )
        })
        .collect();
    let body = body.map_or_default(|b| String::from_utf8(b).expect("utf-8"));
    (
        target,
        values,
        body,
        replaced.iter().map(Replaced::tag).collect(),
    )
}

#[test]
fn substitution_replaces_each_location_and_keeps_the_rest() {
    // Form field: only the value's bytes change, encoded.
    let (_, _, body, tags) = swap(
        request("POST", "/app/profile", &[FORM]),
        "display_name=Al+ice&csrf_token=csrf-0001&x=%41",
        "n+w/=",
    );
    assert_eq!(body, "display_name=Al+ice&csrf_token=n%2Bw%2F%3D&x=%41");
    assert_eq!(tags, ["csrf:form:csrf_token"]);

    // Header.
    let (_, heads, _, tags) = swap(
        request(
            "POST",
            "/app/api/basket",
            &[("X-CSRF-Token", "csrf-0001"), ("Accept", "*/*")],
        ),
        "",
        "csrf-0009",
    );
    assert_eq!(heads, ["X-CSRF-Token: csrf-0009", "Accept: */*"]);
    assert_eq!(tags, ["csrf:header:X-CSRF-Token"]);

    // JSON leaf: spliced in, the rest byte for byte.
    let (_, _, body, tags) = swap(
        request("POST", "/api", &[JSON]),
        "{ \"a\" : [1, 2],\n  \"meta\": {\"csrf\": \"old\"}, \"q\": \"csrf\" }",
        "n\"ew",
    );
    assert_eq!(
        body,
        "{ \"a\" : [1, 2],\n  \"meta\": {\"csrf\": \"n\\\"ew\"}, \"q\": \"csrf\" }"
    );
    assert_eq!(tags, ["csrf:json:csrf"]);

    // Query, origin-form and absolute-form.
    for (target, want) in [
        ("/app/act?id=7&_csrf=old&z", "/app/act?id=7&_csrf=t~1&z"),
        (
            "http://app.example.test/a?xsrf=1",
            "http://app.example.test/a?xsrf=t~1",
        ),
    ] {
        let (got, _, _, tags) = swap(request("GET", target, &[]), "", "t~1");
        assert_eq!(got, want);
        assert_eq!(tags.len(), 1);
    }
}

#[test]
fn substitution_never_adds_and_leaves_what_it_should() {
    // No token: nothing changes, nothing is reported.
    let (target, heads, body, tags) = swap(
        request("POST", "/p?id=1", &[FORM, ("X-Other", "1")]),
        "a=1&b=2",
        "new",
    );
    assert_eq!((target.as_str(), body.as_str()), ("/p?id=1", "a=1&b=2"));
    assert_eq!(heads.len(), 2);
    assert!(tags.is_empty());

    // A cookie named like a token is the jar's, not ours.
    let (_, heads, _, tags) = swap(
        request("GET", "/", &[("Cookie", "XSRF-TOKEN=old")]),
        "",
        "new",
    );
    assert_eq!(heads, ["Cookie: XSRF-TOKEN=old"]);
    assert!(tags.is_empty());

    // The same value: no edit.
    let mut req = request("POST", "/p", &[FORM]);
    let mut body = Some(b"csrf_token=same".to_vec());
    assert!(substitute(&mut req, &mut body, |_, _| Some(Secret::new("same"))).is_empty());

    // The current value is handed to `value_for` (how the engine puts a
    // value back on a hop outside the session's origins).
    let mut req = request("POST", "/p", &[FORM]);
    let mut body = Some(b"csrf_token=ours&csrf_x=theirs".to_vec());
    let replaced = substitute(&mut req, &mut body, |_, current| {
        (current.expose_secret() == "ours").then(|| Secret::new("orig"))
    });
    assert_eq!(replaced.len(), 1);
    assert_eq!(body.as_deref(), Some(&b"csrf_token=orig&csrf_x=theirs"[..]));

    // A form body that is not urlencoded is not read as one.
    let (_, _, body, tags) = swap(
        request("POST", "/p", &[("Content-Type", "text/plain")]),
        "csrf_token=x",
        "y",
    );
    assert_eq!((body.as_str(), tags.len()), ("csrf_token=x", 0));

    // `value_for` decides per occurrence: `None` leaves it.
    let mut req = request("POST", "/p", &[FORM, ("X-CSRF-Token", "h")]);
    let mut body = Some(b"csrf_token=f".to_vec());
    let replaced = substitute(&mut req, &mut body, |c, _| {
        (c.location == TokenLocation::Header).then(|| Secret::new("H2"))
    });
    assert_eq!(replaced.len(), 1);
    assert_eq!(body.as_deref(), Some(&b"csrf_token=f"[..]));
}

#[test]
fn carried_lists_names_keys_and_locations() {
    let req = request(
        "POST",
        "/x?authenticity_token=q",
        &[("Content-Type", "application/json"), ("X-XSRF-TOKEN", "h")],
    );
    let list = carried(&req, Some(br#"{"csrf_token":"j","n":1}"#));
    let got: Vec<(&str, &str, TokenLocation)> = list
        .iter()
        .map(|c| (c.name.as_str(), c.key.as_str(), c.location))
        .collect();
    assert_eq!(
        got,
        [
            ("X-XSRF-TOKEN", "xsrftoken", TokenLocation::Header),
            (
                "authenticity_token",
                "authenticitytoken",
                TokenLocation::Query
            ),
            ("csrf_token", "csrftoken", TokenLocation::Json),
        ]
    );
    assert_eq!(keys(&list).len(), 3);
}

#[test]
fn a_value_is_handed_once_and_learning_it_again_makes_it_fresh() {
    let page = url("http://app.example.test/app/account");
    let d = found_one("X-CSRF-Token", "csrf-0003");
    let mut state = CsrfState::new();
    state.learn(&d, &page, T0);
    assert_eq!(
        state
            .take("csrftoken")
            .map(|s| s.expose_secret().to_owned())
            .as_deref(),
        Some("csrf-0003")
    );
    assert!(state.take("csrftoken").is_none(), "spent");
    assert!(state.fresh("csrftoken").is_none());
    assert_eq!(
        state.source_page("csrftoken"),
        Some(page.as_str()),
        "the source stays"
    );
    state.learn(&d, &page, T0);
    assert!(state.fresh("csrftoken").is_some(), "seen again: fresh");
}

fn found_one(name: &str, value: &str) -> Discovered {
    let h = headers(&[(name, value)]);
    discover(&url("http://h.test/"), &h, b"")
}

#[test]
fn a_full_session_evicts_the_oldest_token() {
    let mut state = CsrfState::new();
    let page = url("http://h.test/");
    for i in 0..MAX_CSRF_TOKENS {
        let at = T0 + time::Duration::seconds(i64::try_from(i).expect("small"));
        state.learn(&found_one(&format!("x-csrf-{i}"), "v"), &page, at);
    }
    assert_eq!(state.len(), MAX_CSRF_TOKENS);
    let report = state.learn(
        &found_one("x-csrf-new", "v"),
        &page,
        T0 + time::Duration::hours(1),
    );
    assert_eq!((report.stored, report.evicted), (1, 1));
    assert_eq!(state.len(), MAX_CSRF_TOKENS);
    assert!(state.get("csrf0").is_none(), "the oldest went");
    assert!(state.get("csrfnew").is_some());
}

#[test]
fn hostile_pages_are_bounded() {
    // 10,000 hidden inputs named like tokens: one bounded parse, at most
    // MAX_PER_RESPONSE tokens kept, and the result says it was cut.
    let mut page = String::from("<html><body><form>");
    for i in 0..10_000 {
        let _ = write!(page, "<input type=hidden name=\"csrf_{i}\" value=\"v{i}\">");
    }
    page.push_str("</form></body></html>");
    let d = discover(&url("http://h.test/"), &headers(&[HTML]), page.as_bytes());
    assert_eq!(d.tokens.len(), MAX_PER_RESPONSE);
    assert!(d.truncated);

    // A token after 10,000 other inputs is still found.
    let mut page = String::from("<form>");
    for i in 0..10_000 {
        let _ = write!(page, "<input name=\"f{i}\" value=\"{i}\">");
    }
    page.push_str("<input name=\"csrf_token\" value=\"late\"></form>");
    assert_eq!(
        found(&headers(&[HTML]), &page),
        one("csrf_token", "csrftoken", TokenLocation::Form, "late")
    );

    // Values that are not tokens: too long, control bytes, empty.
    let long = "a".repeat(MAX_TOKEN_LEN + 1);
    let body = format!(
        r#"<input name="csrf_a" value="{long}"><input name="csrf_b" value="x&#10;y"><input name="csrf_c" value="">"#
    );
    let d = discover(&url("http://h.test/"), &headers(&[HTML]), body.as_bytes());
    assert!(d.tokens.is_empty());
    assert_eq!(d.ignored, 3);

    // A long name is not a token name.
    let name = format!("csrf{}", "n".repeat(MAX_TOKEN_NAME_LEN));
    assert!(found(&headers(&[(name.as_str(), "v")]), "").is_empty());

    // Deep JSON: bounded, no panic.
    let deep = format!("{}{}", "[".repeat(5_000), "]".repeat(5_000));
    let d = discover(&url("http://h.test/"), &headers(&[JSON]), deep.as_bytes());
    assert!(d.tokens.is_empty());
    let nested = format!(
        "{}{{\"csrf\":\"deep\"}}{}",
        "{\"a\":".repeat(MAX_JSON_DEPTH + 2),
        "}".repeat(MAX_JSON_DEPTH + 2)
    );
    let d = discover(&url("http://h.test/"), &headers(&[JSON]), nested.as_bytes());
    assert!(d.tokens.is_empty());
    assert!(d.truncated);

    // A body past MAX_SCAN_BYTES is read up to it.
    let mut big = String::from("<input name=csrf value=early>");
    big.push_str(&" ".repeat(MAX_SCAN_BYTES));
    big.push_str("<input name=xsrf value=late>");
    let d = discover(&url("http://h.test/"), &headers(&[HTML]), big.as_bytes());
    assert_eq!(d.tokens.len(), 1);
    assert!(d.truncated);

    // Many headers: at most MAX_LINES looked at.
    let mut h = Headers::default();
    for i in 0..(MAX_LINES * 2) {
        h.push(format!("X-Csrf-{i}"), "v");
    }
    let d = discover(&url("http://h.test/"), &h, b"");
    assert_eq!(d.tokens.len(), MAX_PER_RESPONSE);
}

#[test]
fn values_never_print() {
    let marker = "MARKER-csrf-9d1e";
    let d = found_one("X-CSRF-Token", marker);
    let shown = format!("{d:?}");
    assert!(!shown.contains(marker), "{shown}");
    let mut req = request("POST", "/p", &[FORM]);
    let mut body = Some(b"csrf_token=old".to_vec());
    let replaced = substitute(&mut req, &mut body, |_, _| Some(Secret::new(marker)));
    let shown = format!("{replaced:?} {}", replaced[0].tag());
    assert!(!shown.contains(marker), "{shown}");
    assert!(String::from_utf8_lossy(body.as_deref().unwrap_or_default()).contains(marker));
}

#[test]
fn tags_fit_the_tag_alphabet() {
    let r = Replaced {
        name: format!("csrf token<{}>", "x".repeat(100)),
        location: TokenLocation::Form,
    };
    let tag = r.tag();
    assert!(tag.len() <= 64);
    assert!(tag.starts_with("csrf:form:csrf_token_"));
}

proptest! {
    #[test]
    fn discovery_and_substitution_never_panic(
        body in proptest::collection::vec(any::<u8>(), 0..2048),
        name in "[a-zA-Z_\\-]{0,12}",
        value in "[ -~]{0,40}",
        kind in prop_oneof![Just("text/html"), Just("application/json"), Just("application/x-www-form-urlencoded"), Just("")],
    ) {
        let h = headers(&[("Content-Type", kind), (name.as_str(), value.as_str())]);
        let d = discover(&url("http://h.test/"), &h, &body);
        prop_assert!(d.tokens.len() <= MAX_PER_RESPONSE);
        let mut req = request("POST", "/p?csrf=1", &[("Content-Type", kind)]);
        let mut b = Some(body.clone());
        let replaced = substitute(&mut req, &mut b, |_, _| Some(Secret::new(value.clone())));
        prop_assert!(replaced.len() <= MAX_PER_REQUEST);
        if replaced.is_empty() && !good_value(&value) {
            prop_assert_eq!(b.as_deref(), Some(&body[..]));
        }
    }
}

/// bn-26rd (review th-1m2n94, round 12): the exact media type of the one
/// field decides; anything near it, doubtful or doubled finds nothing.
#[test]
fn only_exact_types_pick_a_reader_and_a_doubtful_type_finds_nothing() {
    let page = r#"<form><input type="hidden" name="csrf_token" value="tok-abcdef123456"></form>"#;
    let json = r#"{"csrf_token":"tok-abcdef123456"}"#;
    let ok = |lines: &[(&str, &str)], body: &str| !found(&headers(lines), body).is_empty();
    // The exact types still work.
    assert!(ok(&[HTML], page));
    assert!(ok(&[("Content-Type", "text/html")], page));
    assert!(ok(&[JSON], json));
    assert!(ok(&[("Content-Type", "application/vnd.api+json")], json));
    // Near misses, other types, duplicates and lists find nothing.
    for (what, lines) in [
        ("text/notjson", vec![("Content-Type", "text/notjson")]),
        ("a longer html type", vec![("Content-Type", "text/htmlx")]),
        (
            "json with an html twin",
            vec![JSON, ("Content-Type", "text/html")],
        ),
        (
            "a list",
            vec![("Content-Type", "text/plain, application/json")],
        ),
        (
            "a comma in a parameter",
            vec![("Content-Type", "application/json; note=\"a,b\"")],
        ),
        (
            "a cut or malformed type",
            vec![("Content-Type", "application/json; a=\"b")],
        ),
        (
            "a charset the scanners cannot read",
            vec![("Content-Type", "application/json; charset=utf-16")],
        ),
    ] {
        assert!(!ok(&lines, json), "{what}");
        assert!(!ok(&lines, page), "{what}");
    }
}

#[test]
fn substitution_reads_a_body_only_by_the_exact_type() {
    let form = "csrf_token=old-token-123456&a=1";
    let json = r#"{"csrf_token":"old-token-123456"}"#;
    let swapped = |lines: &[(&str, &str)], body: &str| {
        let (_, _, body, tags) = swap(request("POST", "/p", lines), body, "new-token-654321");
        (body, tags)
    };
    // The exact types still substitute.
    assert_eq!(swapped(&[FORM], form).1.len(), 1);
    assert_eq!(swapped(&[JSON], json).1.len(), 1);
    assert_eq!(
        swapped(&[("Content-Type", "application/hal+json")], json)
            .1
            .len(),
        1
    );
    // Near misses, duplicates, lists and doubtful types leave the body alone.
    for (what, lines, body) in [
        (
            "urlencoded-evil",
            vec![("Content-Type", "application/x-www-form-urlencoded-evil")],
            form,
        ),
        ("text/notjson", vec![("Content-Type", "text/notjson")], json),
        ("duplicates", vec![FORM, FORM], form),
        (
            "form and json",
            vec![FORM, ("Content-Type", "application/json")],
            form,
        ),
        (
            "a comma list",
            vec![(
                "Content-Type",
                "text/plain, application/x-www-form-urlencoded",
            )],
            form,
        ),
        (
            "a comma in a parameter",
            vec![(
                "Content-Type",
                "application/x-www-form-urlencoded; a=\"b,c\"",
            )],
            form,
        ),
        (
            "a malformed parameter",
            vec![("Content-Type", "application/json; a=\"b")],
            json,
        ),
        (
            "a charset the scanners cannot read",
            vec![(
                "Content-Type",
                "application/x-www-form-urlencoded; charset=utf-16",
            )],
            form,
        ),
    ] {
        let (out, tags) = swapped(&lines, body);
        assert!(tags.is_empty(), "{what}");
        assert_eq!(out, body, "{what}");
    }
}
