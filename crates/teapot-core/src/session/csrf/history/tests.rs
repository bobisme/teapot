//! Tokens recognised from history: a field that changes between two
//! responses of one page is a token, whatever its name; a field that does
//! not change is a control.

use super::*;
use crate::flow::{HttpVersion, RequestLine, Timing, WireBytes};
use crate::session::csrf::CallerSet;
use time::macros::datetime;

fn url() -> Url {
    Url::parse("http://app.example.test/app/checkout").expect("url")
}

fn html() -> Headers {
    let mut h = Headers::default();
    h.push("Content-Type", "text/html");
    h
}

/// A page: an unlisted rotating token, a control, a listed token.
fn page(rotating: &str, listed: &str) -> Vec<PageField> {
    let body = format!(
        "<form><input type=hidden name=checkout_token value=\"{rotating}\">\
         <input type=hidden name=next value=\"/app/account-page-1\">\
         <input type=hidden name=csrf_token value=\"{listed}\">\
         <input type=text name=qty value=\"1\"></form>"
    );
    page_fields(&url(), &html(), body.as_bytes())
}

fn form_post(body: &str) -> (Request, Option<Vec<u8>>) {
    let mut headers = Headers::default();
    headers.push("Content-Type", "application/x-www-form-urlencoded");
    let request = Request {
        line: Some(RequestLine {
            method: WireBytes::from("POST"),
            target: WireBytes::from("/app/api/basket"),
            version: HttpVersion::Http11,
        }),
        headers,
        body: None,
        trailers: None,
        raw_head: WireBytes(Vec::new()),
        anomalies: Vec::new(),
        timing: Timing::starting(datetime!(2026-12-01 12:00 UTC)),
    };
    (request, Some(body.as_bytes().to_vec()))
}

const POST: &str = "checkout_token=chk-0001&next=%2Fapp%2Faccount-page-1&csrf_token=csrf-0001&qty=1&item=teapot-large";

#[test]
fn shapes_that_look_like_tokens() {
    for good in ["chk-0001", "csrf-0001", "a1b2c3d4e5f6", "AbC123_-.~+=xyz"] {
        assert!(looks_like_token(good), "{good}");
    }
    for bad in [
        "",
        "1",
        "teapot",
        "descending",
        "/app/account-page-1",
        "12345",
        "2026-12-01 10:00",
        "has space 12345",
        "no-digits-here",
    ] {
        assert!(!looks_like_token(bad), "{bad}");
    }
}

#[test]
fn page_fields_hold_hidden_inputs_of_any_name_and_not_visible_ones() {
    let fields = page("chk-0001", "csrf-0001");
    let names: Vec<&str> = fields.iter().map(|f| f.name.as_str()).collect();
    assert!(names.contains(&"checkout_token"));
    assert!(names.contains(&"next"));
    assert!(names.contains(&"csrf_token"));
    assert!(
        !names.contains(&"qty"),
        "a visible field is not a candidate"
    );
}

#[test]
fn request_fields_list_only_values_shaped_like_tokens() {
    let (request, body) = form_post(POST);
    let names: Vec<String> = request_fields(&request, body.as_deref())
        .into_iter()
        .map(|f| f.carried.name)
        .collect();
    assert_eq!(names, ["checkout_token", "csrf_token"], "{names:?}");
}

#[test]
fn an_unlisted_name_that_changes_is_recognised_and_the_control_is_not() {
    let (request, body) = form_post(POST);
    let wanted = request_fields(&request, body.as_deref());
    let recorded = page("chk-0001", "csrf-0001");
    // The page, fetched again: both tokens rotated, `next` the same.
    let fresh = page("chk-0002", "csrf-0002");
    let rotations = rotated(&wanted, &recorded, &fresh);
    let got: Vec<(&str, &str, bool)> = rotations
        .iter()
        .map(|r| (r.name.as_str(), r.value.expose_secret(), r.by_name))
        .collect();
    assert_eq!(
        got,
        [
            ("checkout_token", "chk-0002", false),
            ("csrf_token", "csrf-0002", true)
        ]
    );
}

#[test]
fn a_field_that_does_not_change_is_never_a_token() {
    // `session_ref` looks like a token and is echoed from the page, but the
    // page gives it again unchanged: a control.
    let body = |token: &str| {
        format!(
            "<input type=hidden name=session_ref value=\"ref-99887766\">\
             <input type=hidden name=checkout_token value=\"{token}\">"
        )
    };
    let recorded = page_fields(&url(), &html(), body("chk-0001").as_bytes());
    let fresh = page_fields(&url(), &html(), body("chk-0002").as_bytes());
    let (request, form) = form_post("session_ref=ref-99887766&checkout_token=chk-0001");
    let wanted = request_fields(&request, form.as_deref());
    let names: Vec<String> = rotated(&wanted, &recorded, &fresh)
        .into_iter()
        .map(|r| r.name)
        .collect();
    assert_eq!(names, ["checkout_token"]);
}

#[test]
fn a_value_the_page_never_held_is_not_followed() {
    // The operator tampered with the token: it is not the page's value.
    let (request, body) = form_post("checkout_token=chk-9999&csrf_token=csrf-0001");
    let wanted = request_fields(&request, body.as_deref());
    let recorded = page("chk-0001", "csrf-0001");
    let held: Vec<&str> = holds(&recorded, &wanted)
        .into_iter()
        .map(|f| f.carried.name.as_str())
        .collect();
    assert_eq!(held, ["csrf_token"]);
    let rotations = rotated(&wanted, &recorded, &page("chk-0002", "csrf-0002"));
    assert_eq!(rotations.len(), 1);
    assert_eq!(rotations[0].name, "csrf_token");
}

#[test]
fn a_meta_tag_is_the_header_with_the_same_key() {
    let mut headers = Headers::default();
    headers.push("X-CSRF-Token", "csrf-0001");
    let (mut request, _) = form_post("");
    request.headers.push("X-CSRF-Token", "csrf-0001");
    let wanted = request_fields(&request, None);
    let meta = |t: &str| {
        page_fields(
            &url(),
            &html(),
            format!("<meta name=\"csrf-token\" content=\"{t}\">").as_bytes(),
        )
    };
    let rotations = rotated(&wanted, &meta("csrf-0001"), &meta("csrf-0002"));
    assert_eq!(rotations.len(), 1);
    assert_eq!(rotations[0].location, TokenLocation::Header);
    assert_eq!(rotations[0].value.expose_secret(), "csrf-0002");
}

#[test]
fn substitution_changes_only_the_rotated_fields_in_place() {
    let (mut request, mut body) = form_post(POST);
    let wanted = request_fields(&request, body.as_deref());
    let rotations = rotated(
        &wanted,
        &page("chk-0001", "csrf-0001"),
        &page("chk-0002", "csrf-0002"),
    );
    let replaced = substitute_fields(&mut request, &mut body, &rotations, &CallerSet::default());
    assert_eq!(replaced.len(), 2);
    assert_eq!(
        String::from_utf8(body.expect("body")).expect("text"),
        "checkout_token=chk-0002&next=%2Fapp%2Faccount-page-1&csrf_token=csrf-0002&qty=1&item=teapot-large"
    );
    let tags: Vec<String> = replaced.iter().map(Replaced::tag).collect();
    assert_eq!(tags, ["csrf:form:checkout_token", "csrf:form:csrf_token"]);
}

#[test]
fn a_skipped_name_is_left_alone() {
    let (mut request, mut body) = form_post(POST);
    let wanted = request_fields(&request, body.as_deref());
    let rotations = rotated(
        &wanted,
        &page("chk-0001", "csrf-0001"),
        &page("chk-0002", "csrf-0002"),
    );
    let skip: CallerSet = std::iter::once("Checkout_Token").collect();
    let replaced = substitute_fields(&mut request, &mut body, &rotations, &skip);
    assert_eq!(replaced.len(), 1);
    assert!(
        String::from_utf8(body.expect("body"))
            .expect("text")
            .starts_with("checkout_token=chk-0001&")
    );
}

#[test]
fn json_leaves_and_hostile_pages_are_bounded() {
    let json = br#"{"checkout_token":"chk-0001","qty":"1","deep":{"nonce":"n-123456789"}}"#;
    let mut headers = Headers::default();
    headers.push("Content-Type", "application/json");
    let (mut request, _) = form_post("");
    request.headers = headers;
    let names: Vec<String> = request_fields(&request, Some(json))
        .into_iter()
        .map(|f| f.carried.name)
        .collect();
    assert_eq!(names, ["checkout_token", "nonce"]);
    // 5,000 hidden inputs: bounded, and it returns.
    let mut page_html = String::new();
    for i in 0..5000 {
        let _ = write!(
            page_html,
            "<input type=hidden name=f{i} value=\"v-{i:08}\">"
        );
    }
    let fields = page_fields(&url(), &html(), page_html.as_bytes());
    assert!(fields.len() <= MAX_ELEMENTS + super::super::MAX_PER_RESPONSE);
}

fn json_headers() -> Headers {
    let mut h = Headers::default();
    h.push("Content-Type", "application/json");
    h
}

/// The replay field `checkout_token` is sourced from a JSON response (at
/// depth) and from a response header; the control that does not change is
/// not a token.
#[test]
fn a_json_string_or_a_response_header_can_source_the_field() {
    let (request, body) = form_post("checkout_token=chk-0001&ref_code=ref-12345678");
    let wanted = request_fields(&request, body.as_deref());
    let json = |token: &str| {
        let text = format!(
            r#"{{"data":{{"basket":[{{"checkout_token":"{token}","ref_code":"ref-12345678"}}]}}}}"#
        );
        page_fields_for(&url(), &json_headers(), text.as_bytes(), &wanted)
    };
    let rotations = rotated(&wanted, &json("chk-0001"), &json("chk-0002"));
    let names: Vec<(&str, &str)> = rotations
        .iter()
        .map(|r| (r.name.as_str(), r.value.expose_secret()))
        .collect();
    assert_eq!(names, [("checkout_token", "chk-0002")]);

    let header = |token: &str| {
        let mut h = html();
        h.push("X-Checkout-Token", token);
        page_fields_for(&url(), &h, b"<p>x</p>", &wanted)
    };
    let rotations = rotated(&wanted, &header("chk-0001"), &header("chk-0002"));
    assert_eq!(rotations.len(), 1);
    assert_eq!(rotations[0].value.expose_secret(), "chk-0002");
}

#[test]
fn json_sources_are_bounded() {
    let (request, body) = form_post("checkout_token=chk-0001");
    let wanted = request_fields(&request, body.as_deref());
    // Nested past the depth bound: not found.
    let deep = format!(
        "{}{{\"checkout_token\":\"chk-0001\"}}{}",
        r#"{"a":"#.repeat(MAX_SOURCE_JSON_DEPTH + 2),
        "}".repeat(MAX_SOURCE_JSON_DEPTH + 2)
    );
    let fields = page_fields_for(&url(), &json_headers(), deep.as_bytes(), &wanted);
    assert_eq!(fields, []);
    // A value over the bound, and a wide body: bounded, no panic.
    let long = format!(
        r#"{{"checkout_token":"{}"}}"#,
        "a1".repeat(MAX_SOURCE_VALUE)
    );
    assert_eq!(
        page_fields_for(&url(), &json_headers(), long.as_bytes(), &wanted),
        []
    );
    let wide = format!(
        "[{}]",
        r#"{"x":1},"#.repeat(5000) + r#"{"checkout_token":"chk-0001"}"#
    );
    assert_eq!(
        page_fields_for(&url(), &json_headers(), wide.as_bytes(), &wanted),
        []
    );
}

use std::fmt::Write as _;

fn page_with(fields: &[(&str, &str)]) -> Vec<PageField> {
    let mut html_text = String::new();
    for (name, value) in fields {
        let _ = write!(
            html_text,
            "<input type=hidden name=\"{name}\" value=\"{value}\">"
        );
    }
    page_fields(&url(), &html(), html_text.as_bytes())
}

/// Runs the plan and substitution for `request`; the new target, headers
/// named `csrf_token`/`X-Check-Token`, and body.
fn run(
    mut request: Request,
    mut body: Option<Vec<u8>>,
    recorded: &[(&str, &str)],
    fresh: &[(&str, &str)],
) -> (String, String, Plan) {
    let wanted = request_fields(&request, body.as_deref());
    let plan = plan(&wanted, &page_with(recorded), &page_with(fresh));
    substitute_fields(
        &mut request,
        &mut body,
        &plan.rotations,
        &CallerSet::default(),
    );
    let target = request.line.as_ref().map_or_else(String::new, |l| {
        String::from_utf8_lossy(l.target.as_bytes()).into_owned()
    });
    let headers: Vec<String> = request
        .headers
        .iter()
        .filter(|h| h.name().eq_ignore_ascii_case(b"x-check-token"))
        .map(|h| String::from_utf8_lossy(h.value()).into_owned())
        .collect();
    (
        target,
        format!(
            "{}|{}",
            headers.join(","),
            String::from_utf8_lossy(body.as_deref().unwrap_or_default())
        ),
        plan,
    )
}

/// One occurrence has the value the page held, one is unrelated: only the
/// first changes, in a form, a query and a header.
#[test]
fn only_the_occurrence_the_page_held_is_replaced() {
    let recorded = [("csrf_token", "old12345")];
    let fresh = [("csrf_token", "fresh6789")];
    // Form.
    let (request, body) = form_post("csrf_token=old12345&csrf_token=control9999&qty=1");
    let (_, text, _) = run(request, body, &recorded, &fresh);
    assert_eq!(text, "|csrf_token=fresh6789&csrf_token=control9999&qty=1");
    // The unrelated one first, the matching one second.
    let (request, body) = form_post("csrf_token=control9999&csrf_token=old12345");
    let (_, text, _) = run(request, body, &recorded, &fresh);
    assert_eq!(text, "|csrf_token=control9999&csrf_token=fresh6789");
    // Query.
    let (request, _) = form_post("");
    let mut request = request;
    if let Some(line) = request.line.as_mut() {
        line.target = WireBytes::from("/p?csrf_token=control9999&csrf_token=old12345&a=1");
    }
    let (target, _, _) = run(request, None, &recorded, &fresh);
    assert_eq!(target, "/p?csrf_token=control9999&csrf_token=fresh6789&a=1");
    // Header.
    let (mut request, _) = form_post("");
    request.headers.push("X-Check-Token", "control9999");
    request.headers.push("X-Check-Token", "old12345");
    let (_, text, _) = run(
        request,
        None,
        &[("x-check-token", "old12345")],
        &[("x-check-token", "fresh6789")],
    );
    assert_eq!(text, "control9999,fresh6789|");
}

/// Duplicate source slots are paired by order; unequal counts rotate nothing.
#[test]
fn duplicate_source_slots_pair_by_order_or_fail_closed() {
    let (request, body) =
        form_post("checkout_token=old-0001a&checkout_token=old-0002b&checkout_token=other9999");
    let (_, text, plan) = run(
        request,
        body,
        &[
            ("checkout_token", "old-0001a"),
            ("checkout_token", "old-0002b"),
        ],
        &[
            ("checkout_token", "new-0001a"),
            ("checkout_token", "new-0002b"),
        ],
    );
    assert_eq!(
        text,
        "|checkout_token=new-0001a&checkout_token=new-0002b&checkout_token=other9999"
    );
    assert_eq!(plan.ambiguous, Vec::<String>::new());
    // Two recorded slots, one fresh: ambiguous, nothing changes.
    let (request, body) = form_post("checkout_token=old-0001a&checkout_token=old-0002b");
    let (_, text, plan) = run(
        request,
        body,
        &[
            ("checkout_token", "old-0001a"),
            ("checkout_token", "old-0002b"),
        ],
        &[("checkout_token", "new-0001a")],
    );
    assert_eq!(text, "|checkout_token=old-0001a&checkout_token=old-0002b");
    assert_eq!(plan.ambiguous, ["checkout_token"]);
    assert_eq!(plan.rotations, Vec::new());
}

/// bn-3nsj review th-rs2cdl: a field the recorded page held that the fresh
/// page lacks, or holds empty, is missing (nothing replaced); one it holds
/// with the same value is a control, neither missing nor replaced.
#[test]
fn a_field_the_fresh_page_lacks_or_empties_is_missing() {
    let recorded = [("csrf_token", "old12345"), ("form_build", "build-0001")];
    for fresh in [
        [("form_build", "build-0001"), ("other", "x")].as_slice(),
        &[("form_build", "build-0001"), ("csrf_token", "")],
    ] {
        let (request, body) = form_post("csrf_token=old12345&form_build=build-0001");
        let (_, text, plan) = run(request, body, &recorded, fresh);
        assert_eq!(text, "|csrf_token=old12345&form_build=build-0001");
        assert_eq!(plan.missing, ["csrf_token"], "{fresh:?}");
        assert_eq!(plan.rotations, Vec::new());
    }
    let (request, body) = form_post("csrf_token=old12345&form_build=build-0001");
    let (_, _, plan) = run(request, body, &recorded, &recorded);
    assert_eq!(plan, Plan::default(), "unchanged: controls");
}

/// Two forms hold `csrf_token` twice: the page keeps both values, so a
/// request carrying the second one is refreshed with the second fresh one.
#[test]
fn a_second_form_token_is_a_source_slot_too() {
    let two = |a: &str, b: &str| {
        format!(
            "<form><input type=hidden name=csrf_token value={a}></form>\
             <form><input type=hidden name=csrf_token value={b}></form>"
        )
    };
    let recorded = page_fields(&url(), &html(), two("old-form-1", "old-form-2").as_bytes());
    let fresh = page_fields(&url(), &html(), two("new-form-1", "new-form-2").as_bytes());
    let (request, body) = form_post("csrf_token=old-form-2&qty=1");
    let mut request = request;
    let mut body = body;
    let wanted = request_fields(&request, body.as_deref());
    let made = plan(&wanted, &recorded, &fresh);
    substitute_fields(
        &mut request,
        &mut body,
        &made.rotations,
        &CallerSet::default(),
    );
    assert_eq!(
        String::from_utf8_lossy(body.as_deref().unwrap_or_default()),
        "csrf_token=new-form-2&qty=1"
    );
    // Unequal cardinality: the fresh page has one form. Nothing rotates.
    let one = page_fields(&url(), &html(), two("new-form-1", "new-form-1").as_bytes());
    let (request, body) = form_post("csrf_token=old-form-2&qty=1");
    let wanted = request_fields(&request, body.as_deref());
    let made = plan(&wanted, &recorded, &one);
    assert_eq!(made.rotations, Vec::new());
    assert_eq!(made.ambiguous, ["csrf_token"]);
}

/// bn-2maao: a numbered edit (`form#2:csrf_token=...`) is the caller's for
/// that one field: the other field of the name is still refreshed. A name
/// written whole leaves every field of it alone.
#[test]
fn a_caller_occurrence_leaves_the_other_fields_of_its_name_refreshed() {
    let two = |a: &str, b: &str| {
        format!(
            "<form><input type=hidden name=csrf_token value={a}></form>\
             <form><input type=hidden name=csrf_token value={b}></form>"
        )
    };
    let recorded = page_fields(&url(), &html(), two("old-form-1", "old-form-2").as_bytes());
    let fresh = page_fields(&url(), &html(), two("new-form-1", "new-form-2").as_bytes());
    let sent = "csrf_token=old-form-1&csrf_token=caller-0009&qty=1";
    let edit = |text: &str| {
        let sets = [text.to_owned()];
        crate::edit::parse_edits(
            &crate::edit::EditArgs {
                sets: &sets,
                headers: &[],
                body: None,
            },
            &mut crate::edit::NoSources,
        )
        .expect("edit")
    };
    let refreshed = |skip: &CallerSet| {
        let (mut request, mut body) = form_post(sent);
        let wanted: Vec<RequestField> = request_fields(&request, body.as_deref())
            .into_iter()
            .filter(|f| !skip.skips(&f.carried, f.index))
            .collect();
        let made = plan(&wanted, &recorded, &fresh);
        substitute_fields(&mut request, &mut body, &made.rotations, skip);
        String::from_utf8_lossy(body.as_deref().unwrap_or_default()).into_owned()
    };
    let second = CallerSet::of_edits(&edit("form#2:csrf_token=caller-0009"));
    assert_eq!(
        refreshed(&second),
        "csrf_token=new-form-1&csrf_token=caller-0009&qty=1"
    );
    let whole = CallerSet::of_edits(&edit("form:csrf_token=caller-0009"));
    assert_eq!(
        refreshed(&whole),
        sent,
        "a name written whole is left alone"
    );
}
