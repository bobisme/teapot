//! Tests of correlation: the testbed's login and CSRF shapes, a basket id in
//! JSON, values made by script, encoded forms, the negative fixtures, the
//! scale test (work counted, not timed) and the properties.

use proptest::prelude::*;

use super::value::{Strength, strength};
use super::*;
use crate::flow::Headers;
use crate::macros::{Body, HeaderLine, Macro, Step, StepRequest, Template};

/// One recorded exchange, owned.
#[derive(Clone)]
struct Rec {
    method: &'static str,
    target: String,
    headers: Headers,
    body: Vec<u8>,
    response: Option<(Headers, Vec<u8>)>,
}

fn headers(pairs: &[(&str, &str)]) -> Headers {
    let mut h = Headers::new();
    for (n, v) in pairs {
        h.push(n.as_bytes().to_vec(), v.as_bytes().to_vec());
    }
    h
}

fn rec(method: &'static str, target: &str, req: &[(&str, &str)], body: &str) -> Rec {
    Rec {
        method,
        target: target.to_owned(),
        headers: headers(req),
        body: body.as_bytes().to_vec(),
        response: None,
    }
}

impl Rec {
    fn reply(mut self, resp: &[(&str, &str)], body: &str) -> Self {
        self.response = Some((headers(resp), body.as_bytes().to_vec()));
        self
    }
}

fn exchanges(recs: &[Rec]) -> Vec<Exchange<'_>> {
    recs.iter()
        .map(|r| Exchange {
            request: Input::new(
                r.method.as_bytes(),
                "http",
                "testbed.test",
                80,
                r.target.as_bytes(),
            )
            .with_headers(&r.headers)
            .with_body(&r.body),
            response: r.response.as_ref().map(|(h, b)| Reply {
                headers: h,
                body: b,
            }),
        })
        .collect()
}

fn run(recs: &[Rec]) -> Correlation {
    let ex = exchanges(recs);
    let c = correlate(&ex);
    check_invariants(&ex, &c);
    c
}

/// What every result must hold: each rule reads its value back from the
/// response it names, each substitution names a variable defined earlier,
/// and the whole passes the macro model's validation.
fn check_invariants(ex: &[Exchange<'_>], c: &Correlation) {
    assert_eq!(c.steps.len(), ex.len().min(MAX_EXCHANGES));
    let params: Vec<Vec<crate::shape::Param>> = ex
        .iter()
        .map(|e| {
            let mut all = crate::shape::params(&e.request);
            if let Some(h) = e.request.headers {
                all.extend(headers::params(h).0);
            }
            all
        })
        .collect();
    for e in &c.explained {
        assert!(e.source_step < e.step, "{e:?}");
        let rule = &c.steps[e.source_step].extract[e.rule];
        assert_eq!(rule.name, e.variable);
        let reply = ex[e.source_step].response.expect("a response");
        let got = extract_value(rule, &reply).expect("the rule reads something");
        let param = params[e.step]
            .iter()
            .find(|p| p.location == e.location && p.name == e.name && p.occurrence == e.occurrence)
            .expect("the parameter");
        assert!(
            param.value == got || param.value.ends_with(&format!(" {got}")),
            "rule {rule:?} reads another value"
        );
        assert_eq!(got.len(), e.len);
        let sub = &c.steps[e.step].substitute[e.substitute];
        assert!(
            sub.value
                .references()
                .any(|r| *r == crate::macros::Reference::Var(e.variable.clone())),
            "{sub:?}"
        );
    }
    let steps: Vec<Step> = c
        .steps
        .iter()
        .map(|s| Step {
            state_changing: false,
            compute: None,
            request: StepRequest {
                http_version: None,
                method: "GET".to_owned(),
                url: Template::literal("http://testbed.test/"),
                headers: vec![HeaderLine("X-Probe".to_owned(), Template::literal("1"))],
                body: Some(Body::Text(Template::literal(""))),
            },
            extract: s.extract.clone(),
            substitute: s.substitute.clone(),
        })
        .collect();
    if !steps.is_empty() && steps.len() <= crate::macros::MAX_STEPS {
        let m = Macro::new("probe", steps);
        m.validate().expect("the rules make a valid macro");
    }
}

const HTML: (&str, &str) = ("Content-Type", "text/html; charset=utf-8");
const JSON: (&str, &str) = ("Content-Type", "application/json");
const FORM: (&str, &str) = ("Content-Type", "application/x-www-form-urlencoded");

fn find<'c>(c: &'c Correlation, step: usize, name: &str) -> &'c Explained {
    c.explained
        .iter()
        .find(|e| e.step == step && e.name == name)
        .unwrap_or_else(|| panic!("step {step} {name} not explained: {c:?}"))
}

fn rule<'c>(c: &'c Correlation, e: &Explained) -> &'c Extract {
    &c.steps[e.source_step].extract[e.rule]
}

fn sub<'c>(c: &'c Correlation, e: &Explained) -> &'c Sub {
    &c.steps[e.step].substitute[e.substitute]
}

/// The testbed's login (bn-3gfk): GET /app/login with a single-use
/// `csrf_token` hidden field, POST /app/login setting `sid`, then an
/// authenticated page carrying the next token as a meta tag, a hidden field
/// and an `X-CSRF-Token` header, then an API call sending it.
fn login() -> Vec<Rec> {
    vec![
        rec("GET", "/app/login", &[], "").reply(
            &[HTML],
            r#"<html><body><form method="post" action="/app/login">
            <input type="hidden" name="csrf_token" value="csrf-0001">
            <input name="username"><input type="password" name="password">
            <input type="hidden" name="next" value="/app/">
            </form></body></html>"#,
        ),
        rec(
            "POST",
            "/app/login",
            &[FORM],
            "username=alice&password=alice-pass-1&csrf_token=csrf-0001&next=%2Fapp%2F",
        )
        .reply(
            &[
                ("Location", "/app/"),
                (
                    "Set-Cookie",
                    "sid=sess-0001; Path=/; HttpOnly; SameSite=Lax",
                ),
            ],
            "",
        ),
        rec("GET", "/app/", &[("Cookie", "sid=sess-0001")], "").reply(
            &[HTML, ("X-CSRF-Token", "csrf-0002")],
            r#"<html><head><meta name="csrf-token" content="csrf-0002"></head><body>
            <form method="post" action="/app/profile">
            <input type="hidden" name="csrf_token" value="csrf-0002">
            <input name="display_name"></form></body></html>"#,
        ),
        rec(
            "POST",
            "/app/api/profile",
            &[
                ("Cookie", "sid=sess-0001"),
                ("X-CSRF-Token", "csrf-0002"),
                JSON,
            ],
            r#"{"display_name":"Alice"}"#,
        )
        .reply(&[JSON], r#"{"ok":true}"#),
    ]
}

#[test]
fn login_csrf_field_is_read_from_the_hidden_field_of_the_page_before() {
    let c = run(&login());
    let e = find(&c, 1, "csrf_token");
    assert_eq!((e.source_step, e.from), (0, ExtractFrom::CssSelector));
    assert_eq!(rule(&c, e).expr, r#"input[name="csrf_token"]"#);
    assert_eq!(rule(&c, e).name, "csrf_token");
    assert_eq!(sub(&c, e).at.as_str(), "form:csrf_token");
    assert_eq!(sub(&c, e).value.as_str(), "{{csrf_token}}");
}

#[test]
fn session_cookie_is_read_from_set_cookie_and_marked_for_the_jar() {
    let c = run(&login());
    for step in [2, 3] {
        let e = find(&c, step, "sid");
        assert_eq!((e.source_step, e.from), (1, ExtractFrom::SetCookie));
        assert!(e.cookie_jar);
        assert_eq!(rule(&c, e).expr, "sid");
        assert_eq!(sub(&c, e).at.as_str(), "cookie:sid");
    }
    // One rule serves both requests.
    assert_eq!(c.steps[1].extract.len(), 1);
}

#[test]
fn csrf_header_prefers_the_response_header_over_the_meta_tag() {
    let c = run(&login());
    let e = find(&c, 3, "x-csrf-token");
    assert_eq!((e.source_step, e.from), (2, ExtractFrom::Header));
    assert_eq!(rule(&c, e).expr, "X-CSRF-Token");
    assert_eq!(sub(&c, e).at.as_str(), "header:x-csrf-token");
    assert!(
        e.alternatives
            .iter()
            .any(|a| a.step == 2 && a.from == ExtractFrom::CssSelector),
        "{e:?}"
    );
    assert!(!e.cookie_jar);
}

#[test]
fn csrf_header_without_a_response_header_is_read_from_the_meta_tag() {
    let mut recs = login();
    let (h, _) = recs[2].response.as_mut().expect("a response");
    h.remove_all(b"x-csrf-token");
    let c = run(&recs);
    let e = find(&c, 3, "x-csrf-token");
    assert_eq!(e.from, ExtractFrom::CssSelector);
    // Both names match as well; the meta tag ranks first.
    assert_eq!(rule(&c, e).expr, r#"meta[name="csrf-token"]"#);
}

#[test]
fn a_form_field_prefers_the_hidden_field_of_its_own_name_over_the_meta_tag() {
    let mut recs = login();
    recs.push(rec(
        "POST",
        "/app/profile",
        &[FORM],
        "csrf_token=csrf-0002&display_name=Al",
    ));
    let c = run(&recs);
    let e = find(&c, 4, "csrf_token");
    assert_eq!(e.source_step, 2);
    assert_eq!(rule(&c, e).expr, r#"input[name="csrf_token"]"#);
}

#[test]
fn the_typed_password_is_unexplained_and_marked_as_a_credential() {
    let c = run(&login());
    assert_eq!(c.unexplained.len(), 1, "{c:?}");
    let u = &c.unexplained[0];
    assert_eq!(
        (u.step, u.location, u.name.as_str()),
        (1, Location::Form, "password")
    );
    assert_eq!(u.why, Why::NotFound);
    assert!(u.credential_name);
    assert_eq!(u.value().expose_secret(), "alice-pass-1");
    assert_eq!(u.preview(), "<12 bytes>");
}

#[test]
fn a_short_password_is_still_reported() {
    let recs = vec![
        rec("GET", "/login", &[], "").reply(&[HTML], "<form></form>"),
        rec("POST", "/login", &[FORM], "user=bob&pass=hunter2"),
    ];
    let c = run(&recs);
    assert_eq!(c.unexplained.len(), 1, "{c:?}");
    assert_eq!(c.unexplained[0].name, "pass");
    assert!(c.unexplained[0].credential_name);
    assert!(c.explained.is_empty(), "{c:?}");
}

/// A shop: the basket is created, its id comes back in JSON, and the next
/// requests name it in the path and in a JSON body.
fn checkout() -> Vec<Rec> {
    vec![
        rec("POST", "/api/basket", &[JSON], "{}")
            .reply(&[JSON], r#"{"basket":{"id":"b-7f3a9c21e4","items":[]}}"#),
        rec(
            "POST",
            "/api/basket/b-7f3a9c21e4/items",
            &[JSON],
            r#"{"basket_id":"b-7f3a9c21e4","item":7,"qty":1}"#,
        )
        .reply(&[JSON], r#"{"ok":true}"#),
        rec("GET", "/api/basket/b-7f3a9c21e4", &[], "").reply(&[JSON], r#"{"total":12}"#),
    ]
}

#[test]
fn basket_id_in_json_explains_the_path_and_the_body() {
    let c = run(&checkout());
    assert!(c.unexplained.is_empty(), "{c:?}");
    let body = find(&c, 1, "$.basket_id");
    assert_eq!((body.source_step, body.from), (0, ExtractFrom::JsonPointer));
    assert_eq!(rule(&c, body).expr, "/basket/id");
    assert_eq!(rule(&c, body).name, "id");
    assert_eq!(sub(&c, body).at.as_str(), "json:basket_id");
    for step in [1, 2] {
        let path = c
            .explained
            .iter()
            .find(|e| e.step == step && e.location == Location::Path)
            .expect("the path segment");
        assert_eq!(path.variable, "id");
        assert_eq!(sub(&c, path).at.as_str(), "path:");
    }
    assert_eq!(
        c.steps[1].substitute[1].value.as_str(),
        "/api/basket/{{id}}/items"
    );
    assert_eq!(
        c.steps[2].substitute[0].value.as_str(),
        "/api/basket/{{id}}"
    );
    assert_eq!(c.steps[0].extract.len(), 1);
}

#[test]
fn a_value_made_by_script_is_unexplained_with_step_and_location() {
    let recs = vec![
        rec("GET", "/app/order", &[], "").reply(
            &[HTML],
            "<html><script>nonce = Math.random().toString(16)</script></html>",
        ),
        rec(
            "POST",
            "/app/order",
            &[FORM],
            "nonce=9f3a7c1e2b8d4a60&qty=1",
        ),
    ];
    let c = run(&recs);
    assert!(c.explained.is_empty(), "{c:?}");
    assert_eq!(c.unexplained.len(), 1);
    let u = &c.unexplained[0];
    assert_eq!(
        (u.step, u.location, u.name.as_str()),
        (1, Location::Form, "nonce")
    );
    assert_eq!(u.why, Why::NotFound);
    assert!(!u.credential_name);
    assert_eq!(u.preview(), "<16 bytes>");
    assert_eq!(u.len(), 16);
}

#[test]
fn a_value_sent_url_encoded_is_compared_decoded() {
    let token = "Ab+cD/9xYz12Qw==";
    let recs = vec![
        rec("GET", "/form", &[], "").reply(
            &[HTML],
            &format!(r#"<form><input type="hidden" name="t" value="{token}"></form>"#),
        ),
        rec("POST", "/form", &[FORM], "t=Ab%2BcD%2F9xYz12Qw%3D%3D"),
    ];
    let c = run(&recs);
    assert!(c.unexplained.is_empty(), "{c:?}");
    let e = find(&c, 1, "t");
    assert_eq!(e.from, ExtractFrom::CssSelector);
    assert_eq!(e.len, token.len());
}

#[test]
fn a_value_only_base64_encoded_in_a_response_is_reported_as_encoded() {
    use base64::Engine as _;
    let token = "tok-9Xk2Lm7Qp4Zr";
    let blob = base64::engine::general_purpose::STANDARD.encode(token);
    let recs = vec![
        rec("GET", "/start", &[], "").reply(&[JSON], &format!(r#"{{"blob":"{blob}"}}"#)),
        rec("GET", "/next", &[("X-Auth-Token", token)], ""),
    ];
    let c = run(&recs);
    assert!(c.explained.is_empty(), "{c:?}");
    assert_eq!(c.unexplained.len(), 1);
    assert_eq!(
        c.unexplained[0].why,
        Why::Encoded {
            step: 0,
            encoding: Encoding::Base64
        }
    );
    assert!(c.unexplained[0].credential_name);
}

#[test]
fn a_value_only_url_encoded_in_a_redirect_is_reported_as_encoded() {
    let recs = vec![
        rec("GET", "/start", &[], "").reply(&[("Location", "/next?t=Zq9%2BLm3%2FXa7Kp2Wd")], ""),
        rec("GET", "/next?t=Zq9%2BLm3%2FXa7Kp2Wd", &[], ""),
    ];
    let c = run(&recs);
    assert!(c.explained.is_empty(), "{c:?}");
    assert_eq!(
        c.unexplained[0].why,
        Why::Encoded {
            step: 0,
            encoding: Encoding::UrlEncoded
        }
    );
}

#[test]
fn a_value_inside_a_location_header_has_no_rule() {
    let recs = vec![
        rec("GET", "/start", &[], "").reply(&[("Location", "/next?t=Zq9xLm3wXa7Kp2Wd&x=1")], ""),
        rec("GET", "/next?t=Zq9xLm3wXa7Kp2Wd&x=1", &[], ""),
    ];
    let c = run(&recs);
    assert!(c.explained.is_empty(), "{c:?}");
    assert_eq!(c.unexplained[0].why, Why::NoRule { step: 0 });
}

#[test]
fn a_json_escaped_value_in_a_json_body_is_read_decoded() {
    let recs = vec![
        rec("GET", "/start", &[], "").reply(&[JSON], r#"{"t":"Zq9xLm3\/Xa7Kp2Wd"}"#),
        rec("GET", "/next?t=Zq9xLm3%2FXa7Kp2Wd", &[], ""),
    ];
    let c = run(&recs);
    assert!(c.unexplained.is_empty(), "{c:?}");
    assert_eq!(find(&c, 1, "t").from, ExtractFrom::JsonPointer);
}

#[test]
fn inline_script_data_is_read_by_a_regex_of_escaped_context() {
    let recs = vec![
        rec("GET", "/app", &[], "").reply(
            &[HTML],
            "<html><script>window.cfg = {apiKey: \"k9Xa2Bq7Lm4Zt8Rw\", n: 1};</script></html>",
        ),
        rec("GET", "/api/data", &[("X-Api-Key", "k9Xa2Bq7Lm4Zt8Rw")], ""),
    ];
    let c = run(&recs);
    let e = find(&c, 1, "x-api-key");
    assert_eq!(e.from, ExtractFrom::Regex);
    let expr = &rule(&c, e).expr;
    // Up to 32 bytes of the text before it, escaped, then the value's class.
    assert_eq!(expr, "><script>window\\.cfg = \\{apiKey: \"([A-Za-z0-9]+)");
    assert!(expr.len() < 100, "{expr}");
    assert_eq!(rule(&c, e).name, "x-api-key");
}

#[test]
fn a_structured_value_is_not_read_from_free_text() {
    // `csrf-0001` is strong enough for a hidden field, not for a regex.
    let recs = vec![
        rec("GET", "/app", &[], "").reply(&[HTML], "<script>var t = 'csrf-0001';</script>"),
        rec("POST", "/app", &[FORM], "csrf_token=csrf-0001"),
    ];
    let c = run(&recs);
    assert!(c.explained.is_empty(), "{c:?}");
    assert_eq!(c.unexplained[0].why, Why::NoRule { step: 0 });
}

#[test]
fn the_latest_response_is_used_and_the_earlier_one_is_an_alternative() {
    let page = r#"<input type="hidden" name="token" value="Lm3wXa7Kp2Wd9Zq1">"#;
    let recs = vec![
        rec("GET", "/a", &[], "").reply(&[HTML], page),
        rec("GET", "/b", &[], "").reply(&[HTML], "<p>nothing</p>"),
        rec("GET", "/c", &[], "").reply(&[HTML], page),
        rec("POST", "/d", &[FORM], "token=Lm3wXa7Kp2Wd9Zq1"),
    ];
    let c = run(&recs);
    let e = find(&c, 3, "token");
    assert_eq!(e.source_step, 2);
    assert_eq!(
        e.alternatives,
        vec![Alternative {
            step: 0,
            from: ExtractFrom::CssSelector
        }]
    );
}

#[test]
fn a_structured_source_beats_a_later_regex() {
    let recs = vec![
        rec("GET", "/a", &[], "").reply(&[("Set-Cookie", "auth=Lm3wXa7Kp2Wd9Zq1; Path=/")], ""),
        rec("GET", "/b", &[], "").reply(&[HTML], "<script>var a = \"Lm3wXa7Kp2Wd9Zq1\";</script>"),
        rec("GET", "/c", &[("Cookie", "auth=Lm3wXa7Kp2Wd9Zq1")], ""),
    ];
    let c = run(&recs);
    let e = find(&c, 2, "auth");
    assert_eq!((e.source_step, e.from), (0, ExtractFrom::SetCookie));
}

#[test]
fn a_value_the_client_sent_first_is_not_explained_by_its_echo() {
    let recs = vec![
        rec("POST", "/search", &[FORM], "ref=Zx81Qa92Lm3Kd7")
            .reply(&[JSON], r#"{"ref":"Zx81Qa92Lm3Kd7"}"#),
        rec("GET", "/results?ref=Zx81Qa92Lm3Kd7", &[], ""),
    ];
    let c = run(&recs);
    assert!(c.explained.is_empty(), "{c:?}");
    // Reported once, where it is first sent.
    assert_eq!(c.unexplained.len(), 1);
    assert_eq!(c.unexplained[0].step, 0);
    // bn-373o: and the resend is listed apart, with its place and why.
    assert_eq!(c.resent.len(), 1, "{c:?}");
    let r = &c.resent[0];
    assert_eq!(
        (r.step, r.location, r.name.as_str(), r.len()),
        (1, Location::Query, "ref", 14)
    );
    assert_eq!(r.value().expose_secret(), "Zx81Qa92Lm3Kd7");
}

#[test]
fn a_weak_credential_resent_is_listed_and_a_server_value_is_not() {
    // bn-373o: a weak credential-named value sent twice; a server's value
    // sent twice is explained twice, never resent.
    let recs = vec![
        rec("GET", "/a?otp=1234", &[], "")
            .reply(&[("Set-Cookie", "sid=Lm3wXa7Kp2Wd9Zq1; Path=/")], ""),
        rec(
            "GET",
            "/b?otp=1234",
            &[("Cookie", "sid=Lm3wXa7Kp2Wd9Zq1")],
            "",
        ),
        rec("GET", "/c", &[("Cookie", "sid=Lm3wXa7Kp2Wd9Zq1")], ""),
    ];
    let c = run(&recs);
    assert_eq!(c.unexplained.len(), 1, "{c:?}");
    assert_eq!(
        (c.unexplained[0].step, c.unexplained[0].why),
        (0, Why::NotFound)
    );
    assert_eq!(c.resent.len(), 1, "{c:?}");
    assert_eq!(
        (c.resent[0].step, c.resent[0].name.as_str(), c.resent[0].why),
        (1, "otp", Why::NotFound)
    );
    assert_eq!(c.explained.len(), 2, "{c:?}");
}

#[test]
fn a_bearer_token_from_json_keeps_its_scheme_literal() {
    let recs = vec![
        rec("POST", "/api/login", &[JSON], r#"{"user":"alice"}"#).reply(
            &[JSON],
            r#"{"access_token":"eyJhbGciOi.J9x2kLm4.Qp7Zr8Ws"}"#,
        ),
        rec(
            "GET",
            "/api/me",
            &[("Authorization", "Bearer eyJhbGciOi.J9x2kLm4.Qp7Zr8Ws")],
            "",
        ),
    ];
    let c = run(&recs);
    let e = find(&c, 1, "authorization");
    assert_eq!(e.from, ExtractFrom::JsonPointer);
    assert_eq!(rule(&c, e).expr, "/access_token");
    assert_eq!(sub(&c, e).value.as_str(), "Bearer {{access_token}}");
}

/// Values that must never be explained, whatever holds them.
const NEGATIVE: &[&str] = &[
    "1",
    "true",
    "false",
    "null",
    "en",
    "en-US",
    "12345",
    "123456789",
    "2024-01-01",
    "2024-01-01T10:00:00Z",
    "password",
    "checkout",
    "application/json",
    "XMLHttpRequest",
    "price_asc",
    "aaaa1111",
    "192.168.1.10",
    "HTTP/1.1",
    "windows10",
    "en_US.UTF-8",
    "hello world 2024",
];

#[test]
fn short_and_common_values_are_never_correlated() {
    for v in NEGATIVE {
        assert_eq!(strength(v), Strength::Weak, "{v}");
        let enc = crate::correlate::search::url_encode(v);
        let recs = vec![
            rec("GET", "/a", &[], "").reply(
                &[
                    HTML,
                    ("X-Thing", v),
                    ("Set-Cookie", &format!("thing={enc}")),
                ],
                &format!(
                    r#"<meta name="q" content="{v}"><input type="hidden" name="q" value="{v}">
                    <script>var q = "{v}";</script>"#
                ),
            ),
            rec("GET", "/b", &[], "").reply(&[JSON], &format!(r#"{{"q":"{v}"}}"#)),
            rec(
                "POST",
                &format!("/c?q={enc}"),
                &[("Cookie", &format!("thing={enc}")), JSON],
                &format!(r#"{{"q":"{v}"}}"#),
            ),
        ];
        let c = run(&recs);
        assert!(c.explained.is_empty(), "{v}: {c:?}");
        assert!(c.unexplained.is_empty(), "{v}: {c:?}");
    }
}

#[test]
fn the_tiers_of_some_values() {
    for (v, want) in [
        ("csrf-0001", Strength::Structured),
        ("sess-0001", Strength::Structured),
        ("b-7f3a9c21e4", Strength::Structured),
        ("1732190000", Strength::Structured),
        ("9f3a7c1e2b8d4a60", Strength::Text),
        ("123e4567-e89b-12d3-a456-426614174000", Strength::Text),
        ("dQw4w9WgXcQ1", Strength::Text),
        ("k9Xa2Bq7Lm4Zt8Rw", Strength::Text),
        ("release-notes-v10-2024", Strength::Structured),
    ] {
        assert_eq!(strength(v), want, "{v}");
    }
}

#[test]
fn no_debug_output_holds_a_value() {
    let c = run(&login());
    let text = format!("{c:?}");
    for secret in ["alice-pass-1", "csrf-0001", "csrf-0002", "sess-0001"] {
        assert!(!text.contains(secret), "{secret} in {text}");
    }
    let recs = login();
    let ex = exchanges(&recs);
    assert!(!format!("{:?}", ex[1]).contains("alice-pass-1"));
}

/// A marker value in every place a value can go (explained by a rule,
/// by a regex, and unexplained): no public `Debug` of the module, and no
/// `preview()`, shows any 4 bytes of it. (The module has no `Display`.)
#[test]
fn no_debug_or_preview_shows_any_part_of_a_marker_value() {
    const MARK: &str = "Mk7Rq2Zx9Wp4Lt8Vb3";
    let recs = vec![
        rec("GET", "/a", &[], "").reply(
            &[HTML, ("Set-Cookie", &format!("sid={MARK}; Path=/"))],
            &format!(r#"<script>var t = "{MARK}";</script>"#),
        ),
        rec("GET", "/b", &[("Cookie", &format!("sid={MARK}"))], ""),
        rec("GET", "/c", &[("X-Api-Key", MARK)], ""),
        rec(
            "POST",
            "/d",
            &[FORM],
            "nonce=Qx5Ty8Wv2Np6Js4Hk1&password=hunter2",
        ),
    ];
    let c = run(&recs);
    assert_eq!(c.explained.len(), 2, "{c:?}");
    assert_eq!(c.unexplained.len(), 2, "{c:?}");
    let ex = exchanges(&recs);
    let mut shown = vec![
        format!("{c:?}"),
        format!("{:?}", c.stats),
        format!("{ex:?}"),
    ];
    for s in &c.steps {
        shown.push(format!("{s:?}"));
    }
    for e in &c.explained {
        shown.push(format!("{e:?}"));
        shown.push(format!("{:?}", e.alternatives));
    }
    for u in &c.unexplained {
        shown.push(format!("{u:?}"));
        shown.push(format!("{:?}", u.why));
        shown.push(format!("{:?}", u.value()));
        shown.push(u.preview());
    }
    for value in [MARK, "Qx5Ty8Wv2Np6Js4Hk1", "hunter2"] {
        for window in value.as_bytes().windows(4) {
            let part = std::str::from_utf8(window).expect("ASCII");
            for text in &shown {
                assert!(!text.contains(part), "{part} of a value in {text}");
            }
        }
    }
}

#[test]
fn exchanges_past_the_bound_are_ignored_and_counted() {
    let recs: Vec<Rec> = (0..MAX_EXCHANGES + 3)
        .map(|_| rec("GET", "/", &[], "").reply(&[], ""))
        .collect();
    let c = run(&recs);
    assert_eq!(c.steps.len(), MAX_EXCHANGES);
    assert_eq!(c.stats.ignored, 3);
    assert!(c.stats.limited);
}

/// 200 exchanges with 1 MiB bodies: the work is counted and is linear in
/// the bytes, with a handful of comparisons; one planted token is still
/// found at the end.
#[test]
fn work_is_near_linear_in_the_bytes_read() {
    const N: usize = 200;
    let mut body = Vec::with_capacity(MAX_BODY);
    let mut x: u32 = 1;
    while body.len() < MAX_BODY {
        x = x.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        let c = b"abcdefghijklmnopqrstuvwxyz0123456789 ={}\""[(x >> 24) as usize % 41];
        body.push(c);
    }
    let text = ("Content-Type", "text/plain");
    let mut recs: Vec<Rec> = (0..N)
        .map(|i| {
            let token = format!("Rq{i:04}x9Lm2Kd7Wz");
            rec(
                "GET",
                &format!("/p?t={token}&u=Ab{i:04}c3De4Fg5Hh"),
                &[],
                "",
            )
        })
        .collect();
    // Bodies are borrowed: one buffer serves every response.
    let ex: Vec<Exchange<'_>> = {
        recs[N - 2].response = Some((
            headers(&[("Set-Cookie", "k=Zz9Yy8Xx7Ww6Vv5U; Path=/")]),
            Vec::new(),
        ));
        recs[N - 1].headers = headers(&[("Cookie", "k=Zz9Yy8Xx7Ww6Vv5U")]);
        let text_headers = headers(&[text]);
        let mut ex = exchanges(&recs);
        let shared: &'static [u8] = Box::leak(body.into_boxed_slice());
        let h: &'static Headers = Box::leak(Box::new(text_headers));
        for e in ex.iter_mut().take(N - 2) {
            e.response = Some(Reply {
                headers: h,
                body: shared,
            });
        }
        ex
    };
    let c = correlate(&ex);
    let s = c.stats;
    assert_eq!(s.responses_read, N - 1, "{s:?}");
    assert_eq!(s.occurrences, 2 * N + 1, "{s:?}");
    // Every body byte is walked once (plus headers), never once per value.
    let body_bytes = ((N - 2) * MAX_BODY) as u64;
    assert!(
        s.searched_bytes >= body_bytes && s.searched_bytes < body_bytes + 64 * 1024,
        "{s:?}"
    );
    // Random text matches no 8-byte key of any value: almost no comparisons.
    assert!(s.comparisons < 1000, "{s:?}");
    assert_eq!(s.parsed_bytes, 0);
    assert!(!s.limited, "{s:?}");
    let e = find(&c, N - 1, "k");
    assert_eq!((e.source_step, e.from), (N - 2, ExtractFrom::SetCookie));
    assert_eq!(
        c.unexplained.len(),
        2 * N,
        "every random token is unexplained once"
    );
}

/// The work spent on a hostile page is cut by the comparison budget, not
/// by the page: a value whose 8-byte prefix fills the whole body.
#[test]
fn comparisons_are_bounded_on_a_hostile_body() {
    let body = "a".repeat(MAX_BODY);
    let mut recs = vec![rec("GET", "/", &[], "").reply(&[("Content-Type", "text/plain")], &body)];
    let query = (0..MAX_CANDIDATES_PER_REQUEST)
        .map(|i| format!("v{i}=aaaaaaaa{i:03}Xy9Zw"))
        .collect::<Vec<_>>()
        .join("&");
    recs.push(rec("GET", &format!("/x?{query}"), &[], ""));
    let c = run(&recs);
    // 64 values times a million positions would be 64 Mi comparisons.
    assert_eq!(c.stats.comparisons, MAX_COMPARISONS, "{:?}", c.stats);
    assert!(c.stats.limited);
    assert!(c.explained.is_empty(), "{c:?}");
}

// ---- request headers `core::shape` does not list (bn-25pv) ----

const TOKEN_B: &str = "ckt-7Hq2Lm9Xw4Rz8Tb3";

/// A response that issues [`TOKEN_B`] in `put`, then a request that sends it
/// in the request header `carrier`.
fn issued_then_sent(put: &str, carrier: &str) -> Vec<Rec> {
    let source = match put {
        "body" => rec("GET", "/app/checkout", &[], "").reply(
            &[HTML],
            &format!(
                r#"<form><input type="hidden" name="checkout_token" value="{TOKEN_B}"></form>"#
            ),
        ),
        "header" => rec("GET", "/app/checkout", &[], "")
            .reply(&[HTML, ("X-Checkout-Token", TOKEN_B)], "<p>ok</p>"),
        _ => rec("POST", "/app/api/basket", &[JSON], r#"{"item":"teapot"}"#).reply(
            &[JSON],
            &format!(r#"{{"basket_id":"b-1","checkout_token":"{TOKEN_B}"}}"#),
        ),
    };
    vec![
        source,
        rec(
            "POST",
            "/app/checkout/confirm",
            &[JSON, (carrier, TOKEN_B)],
            r#"{"ok":1}"#,
        )
        .reply(&[JSON], r#"{"status":"placed"}"#),
    ]
}

#[test]
fn a_token_in_a_custom_request_header_is_explained_from_a_body_header_or_json() {
    let table = [
        ("body", "X-Checkout-Token", ExtractFrom::CssSelector),
        ("header", "X-Checkout-Token", ExtractFrom::Header),
        ("json", "X-Checkout-Token", ExtractFrom::JsonPointer),
        ("body", "X-Foo", ExtractFrom::CssSelector),
        ("header", "X-Foo", ExtractFrom::Header),
        ("json", "X-Foo", ExtractFrom::JsonPointer),
        ("json", "x-cHeCkOuT-tOkEn", ExtractFrom::JsonPointer),
        ("header", "X-FOO", ExtractFrom::Header),
    ];
    for (put, carrier, from) in table {
        let c = run(&issued_then_sent(put, carrier));
        let lower = carrier.to_ascii_lowercase();
        let e = find(&c, 1, &lower);
        assert_eq!(
            (e.location, e.source_step, e.from),
            (Location::Header, 0, from),
            "{put} {carrier}: {c:?}"
        );
        let s = sub(&c, e);
        assert_eq!(s.at.as_str(), format!("header:{lower}"), "{put} {carrier}");
        assert_eq!(s.value.as_str(), format!("{{{{{}}}}}", e.variable));
        assert!(c.unexplained.is_empty(), "{put} {carrier}: {c:?}");
    }
}

#[test]
fn a_constant_custom_header_no_response_issued_is_not_reported_whatever_its_name() {
    let constant = [
        ("X-Client-Build", "build-20261121-a7f3"),
        ("X-App-Version", "2.14.0-rc7"),
        // Named like a credential, but no response issued it: the client's.
        ("X-Session-Key", "Kq8Zt3Lm7Xw2Rb9Vn4"),
        ("X-Request-Trace", "7c1e9a4b-55d2-4f0e-9b8a-2d6f3c1a0e77"),
    ];
    let recs: Vec<Rec> = (0..3)
        .map(|n| {
            rec("GET", &format!("/app/page{n}"), &constant, "").reply(&[JSON], r#"{"page":"next"}"#)
        })
        .collect();
    let c = run(&recs);
    assert!(c.explained.is_empty(), "{c:?}");
    assert!(c.unexplained.is_empty(), "{c:?}");
}

#[test]
fn a_custom_header_value_a_response_held_where_no_rule_reads_is_reported() {
    let recs = vec![
        rec("GET", "/a", &[], "").reply(&[("Location", &format!("/next?t={TOKEN_B}&x=1"))], ""),
        rec("GET", "/next", &[("X-Foo", TOKEN_B)], "").reply(&[], ""),
    ];
    let c = run(&recs);
    assert!(c.explained.is_empty(), "{c:?}");
    assert_eq!(c.unexplained.len(), 1, "{c:?}");
    let u = &c.unexplained[0];
    assert_eq!(
        (u.step, u.location, u.name.as_str(), u.why),
        (1, Location::Header, "x-foo", Why::NoRule { step: 0 })
    );
    assert!(!format!("{u:?}").contains(TOKEN_B));
    assert!(!u.preview().contains(TOKEN_B));
}

#[test]
fn standard_request_headers_are_never_read_and_shape_keeps_its_list() {
    // Every carrier here is a standard header: the issued value in it is
    // neither explained nor reported.
    for carrier in [
        "User-Agent",
        "Referer",
        "Origin",
        "Sec-Fetch-Site",
        "If-None-Match",
        "Accept-Language",
        "Cache-Control",
        "X-Forwarded-Proto",
        "Proxy-Authorization",
        "Upgrade",
    ] {
        let c = run(&issued_then_sent("json", carrier));
        assert!(c.explained.is_empty(), "{carrier}: {c:?}");
        assert!(c.unexplained.is_empty(), "{carrier}: {c:?}");
    }
    // The parameter inventory is unchanged: a custom header is not one of
    // `core::shape`'s parameters, so neither `params list` nor a shape key
    // sees it.
    let recs = issued_then_sent("json", "X-Checkout-Token");
    let ex = exchanges(&recs);
    let listed = crate::shape::analyze(&ex[1].request);
    let bare = rec("POST", "/app/checkout/confirm", &[JSON], r#"{"ok":1}"#);
    let bare_ex = exchanges(std::slice::from_ref(&bare));
    let without = crate::shape::analyze(&bare_ex[0].request);
    assert_eq!(listed.params, without.params);
    assert_eq!(listed.shape, without.shape);
    assert_eq!(headers::params(&recs[1].headers).0.len(), 1);
}

#[test]
fn hostile_header_names_are_never_read_and_become_no_substitution() {
    let long = format!("x-{}", "a".repeat(crate::shape::MAX_NAME));
    for name in [
        "x-a\"b",
        "x-a\nb",
        "x-a]b",
        "x-a=b",
        "x-a b",
        "x-a:b",
        ":authority",
        "x-é",
        long.as_str(),
    ] {
        let c = run(&issued_then_sent("json", name));
        assert!(c.explained.is_empty(), "{name:?}: {c:?}");
        assert!(c.unexplained.is_empty(), "{name:?}: {c:?}");
        assert!(!headers::is_candidate(name.as_bytes()), "{name:?}");
    }
    // Every token byte is allowed, and the substitution's name is that token.
    let odd = "X-Odd!#$%&'*+.^_`|~9";
    let c = run(&issued_then_sent("json", odd));
    let e = find(&c, 1, &odd.to_ascii_lowercase());
    let at = sub(&c, e).at.as_str().to_owned();
    assert_eq!(at, format!("header:{}", odd.to_ascii_lowercase()));
    assert!(
        at.bytes()
            .all(|b| b == b':' || crate::macros::template::is_tchar(b)),
        "{at}"
    );
}

#[test]
fn a_thousand_request_headers_and_a_64_kib_value_stay_within_bounds() {
    let big = "Zq9".repeat(64 * 1024 / 3 + 1);
    let mut pairs: Vec<(String, String)> = (0..1_000)
        .map(|n| (format!("X-H{n}"), format!("tok-{n:04}-Ab{n:04}Cd")))
        .collect();
    pairs.insert(0, ("X-Big".to_owned(), big.clone()));
    let mut issued = serde_json::Map::new();
    for (n, (_, v)) in pairs.iter().enumerate() {
        issued.insert(format!("k{n}"), serde_json::Value::String(v.clone()));
    }
    let body = serde_json::Value::Object(issued).to_string();
    let mut h = Headers::new();
    for (n, v) in &pairs {
        h.push(n.as_bytes().to_vec(), v.as_bytes().to_vec());
    }
    let recs = vec![
        rec("GET", "/a", &[], "").reply(&[JSON], &body),
        Rec {
            method: "GET",
            target: "/b".to_owned(),
            headers: h,
            body: Vec::new(),
            response: None,
        },
    ];
    let (listed, cut) = headers::params(&recs[1].headers);
    assert!(cut);
    assert!(
        listed.len() < headers::MAX_REQUEST_HEADERS,
        "the big one is skipped"
    );
    assert!(!listed.iter().any(|p| p.name == "x-big"));
    assert!(
        listed
            .iter()
            .all(|p| p.value.len() <= crate::shape::MAX_VALUE)
    );
    let c = run(&recs);
    assert!(c.stats.limited);
    assert!(c.stats.occurrences <= MAX_CANDIDATES_PER_REQUEST);
    // 64 candidates; the source step takes at most 32 rules.
    assert_eq!(c.explained.len(), crate::macros::MAX_EXTRACTS, "{c:?}");
    assert!(!c.explained.iter().any(|e| e.name == "x-big"));
    assert!(c.steps[1].substitute.len() <= crate::macros::MAX_SUBSTITUTES);
    assert!(!format!("{c:?}").contains(&big[..64]));
}

/// One owned exchange of the arbitrary-bytes property.
type Owned = (Vec<u8>, Headers, Vec<u8>, Vec<u8>);

// ---- properties ----

fn token() -> impl Strategy<Value = String> {
    // Text-tier tokens, distinct by construction of the caller.
    "[A-Z][a-z][0-9][A-Z][a-z][0-9][A-Za-z0-9]{8,14}"
}

/// Where a token is put in a response.
#[derive(Debug, Clone, Copy)]
enum Put {
    Cookie,
    Header,
    Json,
    Hidden,
    Meta,
    Script,
}

/// Where a request sends it.
#[derive(Debug, Clone, Copy)]
enum Send {
    Query,
    Form,
    Cookie,
    Header,
    /// A header `core::shape` does not list (bn-25pv).
    CustomHeader,
    Json,
}

fn put() -> impl Strategy<Value = Put> {
    prop_oneof![
        Just(Put::Cookie),
        Just(Put::Header),
        Just(Put::Json),
        Just(Put::Hidden),
        Just(Put::Meta),
        Just(Put::Script),
    ]
}

fn send() -> impl Strategy<Value = Send> {
    prop_oneof![
        Just(Send::Query),
        Just(Send::Form),
        Just(Send::Cookie),
        Just(Send::Header),
        Just(Send::CustomHeader),
        Just(Send::Json),
    ]
}

/// A pair of exchanges: a response holding `token`, a later request
/// sending it. `tag` keeps names distinct.
fn scenario(tag: usize, token: &str, put: Put, send: Send) -> (Rec, Rec) {
    let name = format!("n{tag}");
    let source = match put {
        Put::Cookie => rec("GET", "/s", &[], "")
            .reply(&[("Set-Cookie", &format!("{name}={token}; Path=/"))], ""),
        Put::Header => rec("GET", "/s", &[], "").reply(&[(&format!("X-{name}"), token)], ""),
        Put::Json => rec("GET", "/s", &[], "")
            .reply(&[JSON], &format!(r#"{{"a":[{{"{name}":"{token}"}}]}}"#)),
        Put::Hidden => rec("GET", "/s", &[], "").reply(
            &[HTML],
            &format!(r#"<input type="hidden" name="{name}" value="{token}">"#),
        ),
        Put::Meta => rec("GET", "/s", &[], "").reply(
            &[HTML],
            &format!(r#"<meta name="{name}" content="{token}">"#),
        ),
        Put::Script => rec("GET", "/s", &[], "").reply(
            &[HTML],
            &format!(r#"<script>var {name} = "{token}";</script>"#),
        ),
    };
    let user = match send {
        Send::Query => rec("GET", &format!("/u?{name}={token}"), &[], ""),
        Send::Form => rec("POST", "/u", &[FORM], &format!("{name}={token}")),
        Send::Cookie => rec("GET", "/u", &[("Cookie", &format!("{name}={token}"))], ""),
        Send::Header => rec("GET", "/u", &[("X-Csrf-Token", token)], ""),
        Send::CustomHeader => rec("GET", "/u", &[(&format!("X-App-{name}"), token)], ""),
        Send::Json => rec("POST", "/u", &[JSON], &format!(r#"{{"{name}":"{token}"}}"#)),
    };
    (source, user.reply(&[], ""))
}

/// A response and a request that share nothing with anything else.
fn unrelated(tag: usize) -> Rec {
    rec("GET", &format!("/zz?q=Qz{tag:04}w8Rt5Yu"), &[], "")
        .reply(&[JSON], &format!(r#"{{"z":"Zq{tag:04}k2Hj9Lp"}}"#))
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(128))]

    #[test]
    fn never_panics_on_arbitrary_bytes(
        parts in proptest::collection::vec(
            (
                proptest::collection::vec(any::<u8>(), 0..64),
                proptest::collection::vec((any::<u8>(), proptest::collection::vec(any::<u8>(), 0..32)), 0..4),
                proptest::collection::vec(any::<u8>(), 0..256),
                proptest::collection::vec(any::<u8>(), 0..512),
            ),
            0..6,
        )
    ) {
        let names: [&[u8]; 8] = [b"Cookie", b"Set-Cookie", b"Content-Type", b"X-Csrf-Token", b"Authorization", b"Location", b"X-Checkout-Token", b"x-\"bad\nname"];
        let owned: Vec<Owned> = parts
            .into_iter()
            .map(|(target, hs, req, resp)| {
                let mut h = Headers::new();
                for (n, v) in hs {
                    h.push(names[usize::from(n) % names.len()].to_vec(), v);
                }
                (target, h, req, resp)
            })
            .collect();
        let ex: Vec<Exchange<'_>> = owned
            .iter()
            .map(|(target, h, req, resp)| Exchange {
                request: Input::new(b"POST", "http", "h.test", 80, target).with_headers(h).with_body(req),
                response: Some(Reply { headers: h, body: resp }),
            })
            .collect();
        let c = correlate(&ex);
        check_invariants(&ex, &c);
        prop_assert_eq!(correlate(&ex), c);
    }

    #[test]
    fn every_planted_token_is_explained_and_every_rule_reads_its_value(
        plants in proptest::collection::vec((token(), put(), send()), 1..5)
    ) {
        let mut recs = Vec::new();
        let mut seen = std::collections::BTreeSet::new();
        for (i, (tok, p, s)) in plants.iter().enumerate() {
            if !seen.insert(tok.clone()) {
                continue;
            }
            let (a, b) = scenario(i, tok, *p, *s);
            recs.push(a);
            recs.push(b);
        }
        let c = run(&recs);
        prop_assert!(c.unexplained.is_empty(), "{:?}", c);
        prop_assert_eq!(c.explained.len(), recs.len() / 2);
        prop_assert_eq!(correlate(&exchanges(&recs)), c);
    }

    #[test]
    fn unrelated_messages_change_nothing(
        plants in proptest::collection::vec((token(), put(), send()), 1..4),
        noise in proptest::collection::vec(0..20_usize, 0..6),
    ) {
        let mut base = Vec::new();
        let mut seen = std::collections::BTreeSet::new();
        for (i, (tok, p, s)) in plants.iter().enumerate() {
            if !seen.insert(tok.clone()) {
                continue;
            }
            let (a, b) = scenario(i, tok, *p, *s);
            base.push(a);
            base.push(b);
        }
        // Interleave: before base position `at`, insert an unrelated one.
        let mut mixed = Vec::new();
        let mut map = Vec::new();
        for (i, r) in base.iter().enumerate() {
            for (n, &at) in noise.iter().enumerate() {
                if at % (base.len() + 1) == i {
                    mixed.push(unrelated(n));
                }
            }
            map.push(mixed.len());
            mixed.push(r.clone());
        }
        let a = run(&base);
        let b = run(&mixed);
        let key = |c: &Correlation, e: &Explained, m: &dyn Fn(usize) -> usize| {
            let r = &c.steps[e.source_step].extract[e.rule];
            let s = &c.steps[e.step].substitute[e.substitute];
            (m(e.step), m(e.source_step), e.location, e.name.clone(), r.clone(), s.clone(), e.variable.clone())
        };
        let id = |s: usize| s;
        let to_mixed = |s: usize| map[s];
        let want: Vec<_> = a.explained.iter().map(|e| key(&a, e, &to_mixed)).collect();
        let got: Vec<_> = b.explained.iter().map(|e| key(&b, e, &id)).collect();
        prop_assert_eq!(got, want);
        let base_steps: std::collections::BTreeSet<usize> = map.iter().copied().collect();
        let ua: Vec<_> = a.unexplained.iter().map(|u| (map[u.step], u.name.clone(), u.why)).collect();
        let ub: Vec<_> = b
            .unexplained
            .iter()
            .filter(|u| base_steps.contains(&u.step))
            .map(|u| (u.step, u.name.clone(), u.why))
            .collect();
        prop_assert_eq!(ub, ua);
    }
}

#[test]
fn a_repeated_form_or_query_name_has_one_substitution_per_field() {
    // bn-3pn5: `form:t` would set the first `t` and drop the second, so a
    // name sent twice is written `form#1:t` and `form#2:t`, each its own.
    let recs = vec![
        rec("GET", "/form", &[], "").reply(
            &[HTML],
            r#"<form><input type="hidden" name="a" value="Zx81Qa92Lm3Kd7">
            <input type="hidden" name="b" value="Pq47Wn20Rt8Vy5"></form>"#,
        ),
        rec(
            "POST",
            "/send?t=Zx81Qa92Lm3Kd7&t=Pq47Wn20Rt8Vy5",
            &[FORM],
            "t=Zx81Qa92Lm3Kd7&u=1&t=Pq47Wn20Rt8Vy5",
        ),
    ];
    let c = run(&recs);
    assert!(c.unexplained.is_empty(), "{c:?}");
    let mut at: Vec<&str> = c.steps[1]
        .substitute
        .iter()
        .map(|s| s.at.as_str())
        .collect();
    at.sort_unstable();
    assert_eq!(at, ["form#1:t", "form#2:t", "query#1:t", "query#2:t"]);
    // Each writes the value of its own field.
    for e in c.explained.iter().filter(|e| e.step == 1) {
        let s = sub(&c, e);
        let want = if e.occurrence == 0 { "a" } else { "b" };
        assert!(rule(&c, e).expr.contains(want), "{e:?} {s:?}");
        assert_eq!(
            s.at.nth().map(|n| usize::try_from(n.get()).unwrap_or(0)),
            Some(e.occurrence + 1)
        );
    }
}

#[test]
fn a_repeated_cookie_or_header_name_gets_no_substitution() {
    // bn-3pn5: `cookie:` and `header:` set the first of a name and drop the
    // others, so a repeated one is no substitution: reported, never
    // collapsed.
    let recs = vec![
        rec("GET", "/a", &[], "").reply(
            &[
                ("X-Token", "Zx81Qa92Lm3Kd7"),
                ("Set-Cookie", "k=Pq47Wn20Rt8Vy5; Path=/"),
            ],
            "",
        ),
        rec(
            "GET",
            "/b",
            &[
                ("X-Token", "Zx81Qa92Lm3Kd7"),
                ("X-Token", "Zx81Qa92Lm3Kd7"),
                ("Cookie", "k=Pq47Wn20Rt8Vy5; k=Pq47Wn20Rt8Vy5"),
            ],
            "",
        ),
    ];
    let c = run(&recs);
    assert!(c.steps[1].substitute.is_empty(), "{c:?}");
    assert!(
        c.unexplained
            .iter()
            .chain(&c.resent)
            .all(|u| u.why == Why::NoSubstitution),
        "{c:?}"
    );
    for location in [Location::Cookie, Location::Header] {
        assert!(
            c.unexplained.iter().any(|u| u.location == location),
            "{location:?}: {c:?}"
        );
    }
}
