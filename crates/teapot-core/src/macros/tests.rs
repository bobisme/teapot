//! Tests of the macro model (bn-3k9g). The TOML round trip, the literal
//! credential refusal and the digest are tested in `teapot_store::macros`,
//! which parses files.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use proptest::prelude::*;

use super::*;

fn t(s: &str) -> Template {
    Template::parse(s).expect("template")
}

fn get(url: &str) -> Step {
    Step {
        state_changing: false,
        compute: None,
        request: StepRequest {
            http_version: None,
            method: "GET".into(),
            url: t(url),
            headers: vec![],
            body: None,
        },
        extract: vec![],
        substitute: vec![],
    }
}

fn extract(name: &str, from: ExtractFrom, expr: &str) -> Extract {
    Extract {
        name: name.into(),
        from,
        expr: expr.into(),
    }
}

fn problem(m: &Macro) -> Problem {
    m.validate().expect_err("refused")
}

#[test]
fn a_variable_must_be_defined_by_an_earlier_step() {
    let mut first = get("https://a.test/login");
    first.extract.push(extract(
        "csrf",
        ExtractFrom::CssSelector,
        "input[name=csrf]",
    ));
    let mut second = get("https://a.test/x?c={{csrf}}");
    second.substitute.push(Sub {
        at: SubAt::parse("header:X-Token").expect("at"),
        value: t("{{tok}}"),
    });
    let m = Macro::new("m", vec![first.clone(), second.clone()]);
    let p = problem(&m);
    assert_eq!(p.site.step, Some(2));
    assert!(p.site.field.starts_with("substitute header:X-Token"), "{p}");
    assert!(p.to_string().contains("{{tok}}"), "{p}");

    // Used in the step that extracts it: not yet defined.
    let mut same = get("https://a.test/{{csrf}}");
    same.extract
        .push(extract("csrf", ExtractFrom::Header, "X-Csrf"));
    assert!(matches!(
        problem(&Macro::new("m", vec![same])).kind,
        ProblemKind::Undefined { .. }
    ));

    // compute.sets is defined in its own step.
    second.compute = Some(Compute {
        command: "orders.sign".into(),
        sets: vec!["tok".into()],
    });
    Macro::new("m", vec![first, second])
        .validate()
        .expect("valid");
}

#[test]
fn the_url_authority_is_literal() {
    for bad in [
        "{{base}}/x",
        "https://{{host}}/x",
        "https://a.{{x}}.test/",
        "ftp://a.test/",
        "/relative",
        "https:///x",
        "https://a.test/a b",
    ] {
        let mut s = get("https://ok.test/");
        s.request.url = Template::parse(bad).expect("parses as a template");
        let m = Macro::new("m", vec![s]);
        assert!(m.validate().is_err(), "{bad}");
    }
    let mut first = get("https://ok.test/");
    first
        .extract
        .push(extract("id", ExtractFrom::JsonPointer, "/id"));
    for good in [
        "https://a.test",
        "https://a.test/orders/{{id}}",
        "http://a.test:8080?x={{id}}",
    ] {
        let mut s = get("https://ok.test/");
        s.request.url = t(good);
        Macro::new("m", vec![first.clone(), s])
            .validate()
            .unwrap_or_else(|e| panic!("{good}: {e}"));
    }
}

#[test]
fn bounds_are_enforced() {
    let many = Macro::new("m", vec![get("https://a.test/"); MAX_STEPS + 1]);
    assert!(matches!(problem(&many).kind, ProblemKind::TooMany { .. }));
    assert!(matches!(
        problem(&Macro::new("m", vec![])).kind,
        ProblemKind::NoSteps
    ));
    let mut s = get("https://a.test/");
    s.request.headers = vec![HeaderLine("X".into(), t("1")); MAX_HEADERS + 1];
    assert!(matches!(
        problem(&Macro::new("m", vec![s])).kind,
        ProblemKind::TooMany { .. }
    ));
    let mut s = get("https://a.test/");
    s.request.body = Some(Body::Base64("A".repeat(MAX_BODY_BYTES * 2)));
    assert!(matches!(
        problem(&Macro::new("m", vec![s])).kind,
        ProblemKind::TooLong { .. }
    ));
    let mut s = get("https://a.test/");
    s.request.headers = vec![HeaderLine("X".into(), t("a\nb"))];
    assert!(matches!(
        problem(&Macro::new("m", vec![s])).kind,
        ProblemKind::BadByte { byte: b'\n' }
    ));
    let mut m = Macro::new("m", vec![get("https://a.test/")]);
    m.format = 2;
    assert!(matches!(problem(&m).kind, ProblemKind::Format(2)));
}

#[test]
fn extract_expressions_are_checked() {
    let check = |from, expr: &str| {
        let mut s = get("https://a.test/");
        s.extract.push(extract("v", from, expr));
        Macro::new("m", vec![s]).validate()
    };
    check(ExtractFrom::Regex, r"token=(\w+)").expect("regex");
    check(ExtractFrom::Regex, "(").expect_err("bad regex");
    check(ExtractFrom::Regex, r"\w{1000}\w{1000}\w{1000}").expect_err("too big");
    check(ExtractFrom::CssSelector, "form#login input[name=csrf]").expect("css");
    check(ExtractFrom::CssSelector, "input[").expect_err("bad css");
    check(ExtractFrom::CssSelector, &":not(".repeat(40)).expect_err("too deep");
    check(ExtractFrom::JsonPointer, "/a/0/b~1c").expect("pointer");
    check(ExtractFrom::JsonPointer, "a").expect_err("no slash");
    check(ExtractFrom::JsonPointer, "/a~2").expect_err("bad escape");
    check(ExtractFrom::SetCookie, "sid").expect("cookie");
    check(ExtractFrom::SetCookie, "a b").expect_err("not a token");
    check(ExtractFrom::Header, &"x".repeat(MAX_EXPR_BYTES + 1)).expect_err("long");
}

#[test]
fn substitution_locations() {
    for good in [
        "json:a.b[0]",
        "json+:a",
        "form:csrf",
        "query:page",
        "cookie:sid",
        "header:X-Csrf",
        "path:",
    ] {
        SubAt::parse(good).unwrap_or_else(|e| panic!("{good}: {e}"));
    }
    for bad in [
        "csrf",
        "method:",
        "json-:a",
        "form-:a",
        "header:",
        "path:/x",
        "nope:x",
        "form:a=b",
        "header:Bad Name",
    ] {
        assert!(SubAt::parse(bad).is_err(), "{bad}");
    }
}

#[test]
fn a_substitution_becomes_an_edit() {
    let sub = |at: &str| Sub {
        at: SubAt::parse(at).expect("at"),
        value: t("{{v}}"),
    };
    assert_eq!(
        sub("header:X-Csrf").to_edit(b"abc", None),
        Ok(Edit::Header {
            name: "X-Csrf".into(),
            value: Some("abc".into())
        })
    );
    assert!(sub("header:X").to_edit(b"a\r\nInjected: 1", None).is_err());
    assert!(sub("cookie:sid").to_edit(b"a;b", None).is_err());
    assert!(sub("path:").to_edit(b"no-slash", None).is_err());
    let err = sub("form:pw")
        .to_edit(&[0xff, 0xfe], None)
        .expect_err("not text");
    assert!(!err.to_string().contains('\u{fffd}'));
    // JSON keeps a number where there was one, else a string.
    let body = br#"{"id": 7, "token": "x"}"#;
    assert_eq!(
        sub("json:id").to_edit(b"42", Some(body)),
        Ok(Edit::Json {
            path: JsonPath::parse("id").expect("path"),
            value: serde_json::json!(42)
        })
    );
    assert_eq!(
        sub("json:token").to_edit(b"42", Some(body)),
        Ok(Edit::Json {
            path: JsonPath::parse("token").expect("path"),
            value: serde_json::json!("42")
        })
    );
}

#[test]
fn rendering_a_request_refuses_splitting() {
    struct One(Vec<u8>);
    impl Resolve for One {
        fn resolve(&self, _: &Reference) -> Option<Vec<u8>> {
            Some(self.0.clone())
        }
    }
    struct Nothing;
    impl Resolve for Nothing {
        fn resolve(&self, _: &Reference) -> Option<Vec<u8>> {
            None
        }
    }
    let mut s = get("https://a.test/x?q={{session.cookie.a}}");
    s.request.headers = vec![HeaderLine("X".into(), t("{{session.header.x}}"))];
    let err = s
        .request
        .render(0, &One(b"a\r\nb".to_vec()))
        .expect_err("split");
    // The URL reference is atomic (review th-169bmk): refused there first.
    assert!(matches!(
        err.kind,
        StepRenderKind::BadByte(_) | StepRenderKind::Render(RenderError::Structural(..))
    ));
    s.request.url = t("https://a.test/x");
    let err = s
        .request
        .render(0, &One(b"a\r\nb".to_vec()))
        .expect_err("split");
    assert!(matches!(err.kind, StepRenderKind::BadByte(_)));
    s.request.url = t("https://a.test/x?q={{session.cookie.a}}");
    let ok = s.request.render(0, &One(b"v".to_vec())).expect("renders");
    assert_eq!(ok.url, b"https://a.test/x?q=v");
    assert_eq!(ok.headers, vec![("X".to_owned(), b"v".to_vec())]);
    let err = s.request.render(2, &Nothing).expect_err("missing");
    assert_eq!(err.site.step, Some(3));
    assert!(matches!(
        err.kind,
        StepRenderKind::Render(RenderError::Missing(_))
    ));
}

#[test]
fn secret_references_and_state_changing_steps() {
    let mut a = get("https://a.test/login");
    a.state_changing = true;
    a.request.body = Some(Body::Text(t(
        "u=alice&p={{secret:alice.password}}&q={{secret:alice.password}}",
    )));
    let mut b = get("https://a.test/");
    b.request.headers = vec![HeaderLine(
        "Authorization".into(),
        t("Bearer {{secret:bob.token}}"),
    )];
    let m = Macro::new("m", vec![a, b]);
    let secrets: Vec<_> = m.secret_references().into_iter().collect();
    assert_eq!(secrets, vec![("alice", "password"), ("bob", "token")]);
    assert_eq!(m.state_changing_steps(), vec![1]);
    assert_eq!(m.references().len(), 3);
}

#[test]
fn macro_names() {
    for good in ["checkout", "a", "login-2", "A_b"] {
        check_name(good).expect(good);
    }
    for bad in ["", "-x", ".x", "a/b", "a.b", "../x", &"a".repeat(65)] {
        assert!(check_name(bad).is_err(), "{bad}");
    }
}

/// Knows the variables and session cookies in its map.
struct Known(BTreeMap<String, String>);

impl Resolve for Known {
    fn resolve(&self, r: &Reference) -> Option<Vec<u8>> {
        let (Reference::Var(key) | Reference::SessionCookie(key)) = r else {
            return None;
        };
        self.0.get(key).map(|v| v.clone().into_bytes())
    }
}

fn arb_step() -> impl Strategy<Value = Step> {
    (
        "[A-Z]{1,8}",
        "[a-z/{}?=.:]{0,30}",
        proptest::collection::vec(("[A-Za-z-]{0,6}", "\\PC{0,12}"), 0..4),
        proptest::option::of("\\PC{0,40}"),
        proptest::collection::vec(("[a-z{}]{0,5}", 0..5_u8, "\\PC{0,10}"), 0..3),
        proptest::collection::vec(("[a-z+:-]{0,10}", "[a-z{}]{0,10}"), 0..3),
        any::<bool>(),
    )
        .prop_map(|(method, path, headers, body, extracts, subs, state)| {
            let tpl = |s: &str| Template::parse(s).unwrap_or_else(|_| Template::literal(s));
            Step {
                state_changing: state,
                compute: None,
                request: StepRequest {
                    http_version: None,
                    method,
                    url: tpl(&format!("https://h.test/{path}")),
                    headers: headers
                        .into_iter()
                        .map(|(n, v)| HeaderLine(n, tpl(&v)))
                        .collect(),
                    body: body.map(|b| Body::Text(tpl(&b))),
                },
                extract: extracts
                    .into_iter()
                    .map(|(name, k, expr)| Extract {
                        name,
                        from: match k {
                            0 => ExtractFrom::SetCookie,
                            1 => ExtractFrom::Header,
                            2 => ExtractFrom::JsonPointer,
                            3 => ExtractFrom::CssSelector,
                            _ => ExtractFrom::Regex,
                        },
                        expr,
                    })
                    .collect(),
                substitute: subs
                    .into_iter()
                    .filter_map(|(at, v)| {
                        Some(Sub {
                            at: SubAt::parse(&at).ok()?,
                            value: tpl(&v),
                        })
                    })
                    .collect(),
            }
        })
}

proptest! {
    #[test]
    fn validate_never_panics(steps in proptest::collection::vec(arb_step(), 0..5)) {
        let m = Macro::new("m", steps);
        let _ = m.validate();
        let _ = m.references();
    }

    #[test]
    fn sub_at_never_panics(text in "\\PC{0,40}") {
        if let Ok(at) = SubAt::parse(&text) {
            let sub = Sub { at, value: Template::literal("x") };
            let _ = sub.to_edit(b"v", Some(b"{\"a\":1}"));
        }
    }

    #[test]
    fn a_valid_macro_resolves_or_names_what_is_missing(
        keys in proptest::sample::subsequence(vec!["x", "sid", "y"], 0..=3),
        value in "[a-z0-9]{0,6}",
    ) {
        // Steps that use variables the resolver may or may not know.
        let values: BTreeMap<String, String> =
            keys.iter().map(|k| ((*k).to_owned(), value.clone())).collect();
        let mut a = get("https://a.test/");
        a.extract.push(extract("x", ExtractFrom::Header, "X"));
        let mut b = get("https://a.test/{{x}}");
        b.request.headers.push(HeaderLine("C".into(), t("{{session.cookie.sid}}")));
        let m = Macro::new("m", vec![a, b]);
        prop_assert!(m.validate().is_ok());
        let r = Known(values.clone());
        match m.steps[1].request.render(1, &r) {
            Ok(out) => {
                prop_assert!(values.contains_key("x") && values.contains_key("sid"));
                prop_assert_eq!(out.headers[0].1.clone(), values["sid"].clone().into_bytes());
            }
            Err(e) => {
                prop_assert!(!(values.contains_key("x") && values.contains_key("sid")));
                let is_missing = matches!(e.kind, StepRenderKind::Render(RenderError::Missing(_)));
                prop_assert!(is_missing);
            }
        }
    }
}

/// bn-2k90 (review th-1s4upd): a resolved value that holds a byte of its
/// body's grammar refuses the step; the error names the reference, never
/// the value. A plain value renders, and the redactor masks it.
#[test]
#[allow(clippy::too_many_lines)]
fn a_reference_value_that_changes_the_body_shape_is_refused() {
    struct Secret(&'static str);
    impl Resolve for Secret {
        fn resolve(&self, _: &Reference) -> Option<Vec<u8>> {
            Some(self.0.as_bytes().to_vec())
        }
    }
    let step = |content_type: Option<&str>, body: &str| {
        let mut s = get("https://a.test/login");
        s.request.method = "POST".into();
        if let Some(ct) = content_type {
            s.request.headers = vec![HeaderLine("Content-Type".into(), t(ct))];
        }
        s.request.body = Some(Body::Text(t(body)));
        s
    };
    let leak = "LEAK-1s4upd";
    let refused = [
        // The reviewer's cases.
        (
            "text/html",
            "<input name=password value=\"{{secret:s.password}}\">",
            "x\" data-note=\"LEAK-1s4upd",
        ),
        (
            "text/html",
            "<input name=password value='{{secret:s.password}}'>",
            "x' data-note='LEAK-1s4upd",
        ),
        (
            "text/html",
            "<form><textarea name=password>{{secret:s.password}}</textarea></form>",
            "x</textarea><p>LEAK-1s4upd</p><textarea>",
        ),
        (
            "text/html",
            "<form><select name=password><option>{{secret:s.password}}</option></select></form>",
            "x</option></select><p>LEAK-1s4upd</p><select><option>",
        ),
        (
            "application/xml",
            "<a><password>{{secret:s.password}}</password></a>",
            "x</password><note>LEAK-1s4upd</note><password>",
        ),
        (
            "application/soap+xml",
            "<a password=\"{{secret:s.password}}\"/>",
            "x\" note=\"LEAK-1s4upd",
        ),
        (
            "text/html",
            "<p>{{secret:s.password}}</p>",
            "LEAK-1s4upd&amp;",
        ),
        (
            "text/html",
            "<p>{{secret:s.password}}</p>",
            "LEAK-1s4upd\u{0}",
        ),
        // Form.
        (
            "application/x-www-form-urlencoded",
            "password={{secret:s.password}}",
            "x&note=LEAK-1s4upd",
        ),
        (
            "application/x-www-form-urlencoded",
            "password={{secret:s.password}}",
            "LEAK-1s4upd%2",
        ),
        (
            "application/x-www-form-urlencoded",
            "password={{secret:s.password}}",
            "x;note=LEAK-1s4upd",
        ),
        // JSON, typed or not.
        (
            "application/json",
            "{\"password\": \"{{secret:s.password}}\"}",
            "x\", \"note\": \"LEAK-1s4upd",
        ),
        (
            "application/vnd.a+json",
            "{\"password\": \"{{secret:s.password}}\"}",
            "LEAK-1s4upd\\",
        ),
        // Multipart.
        (
            "multipart/form-data; boundary=XyZ",
            "--XyZ\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\n{{secret:s.password}}\r\n--XyZ--\r\n",
            "x\r\n--XyZ\r\nContent-Disposition: form-data; name=\"note\"\r\n\r\nLEAK-1s4upd",
        ),
        (
            "multipart/form-data; boundary=XyZ",
            "--XyZ\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\n{{secret:s.password}}\r\n--XyZ--\r\n",
            "x--XyZ--LEAK-1s4upd",
        ),
    ];
    for (ct, body, value) in refused {
        let err = step(Some(ct), body)
            .request
            .render(0, &Secret(value))
            .expect_err(value);
        assert!(
            matches!(
                err.kind,
                StepRenderKind::Render(RenderError::Structural(..))
            ),
            "{ct}: {err:?}"
        );
        let text = err.to_string();
        assert!(text.contains("{{secret:s.password}}"), "{text}");
        assert!(text.contains("it was not sent"), "{text}");
        assert!(!text.contains(leak) && !text.contains(value), "{text}");
    }
    // A body with no type is read as JSON when it is JSON.
    assert!(
        step(None, "{\"password\": \"{{secret:s.password}}\"}")
            .request
            .render(0, &Secret("x\",\"note\":\"LEAK"))
            .is_err()
    );
    // A form value in the form's own encoding renders.
    let form = step(
        Some("application/x-www-form-urlencoded"),
        "password={{secret:s.password}}",
    );
    let ok = form
        .request
        .render(0, &Secret("a%26b%3Dc+d"))
        .expect("escapes");
    assert_eq!(ok.body, b"password=a%26b%3Dc+d");
    // A reference a form or JSON substitution of the step writes again is
    // written encoded for its body, so it cannot change the shape first.
    for (ct, body, want) in [
        (
            "application/x-www-form-urlencoded",
            "password={{secret:s.password}}&n=1",
            &b"password=x%26note%3DLEAK&n=1"[..],
        ),
        (
            "application/json",
            "{\"password\": \"{{secret:s.password}}\"}",
            &b"{\"password\": \"x\\\",\\\"note\\\":\\\"LEAK\"}"[..],
        ),
    ] {
        let mut s = step(Some(ct), body);
        let at = if ct.ends_with("json") {
            "json:password"
        } else {
            "form:password"
        };
        s.substitute = vec![Sub {
            at: SubAt::parse(at).expect("at"),
            value: t("{{secret:s.password}}"),
        }];
        let value = if ct.ends_with("json") {
            "x\",\"note\":\"LEAK"
        } else {
            "x&note=LEAK"
        };
        let rewritten = s.rewritten_references();
        let ok = s
            .request
            .render_rewritten(0, &Secret(value), &rewritten)
            .expect(ct);
        assert_eq!(ok.body, want, "{}", String::from_utf8_lossy(&ok.body));
        // Without the substitution it is refused.
        assert!(s.request.render(0, &Secret(value)).is_err());
    }
    // A body the redactor masks whole is not checked.
    let ok = step(Some("text/plain"), "p={{secret:s.password}}")
        .request
        .render(0, &Secret("x\"<&"))
        .expect("renders");
    assert_eq!(ok.body, b"p=x\"<&");
    // A plain value renders in every body, and the redactor masks it in
    // each sensitive field.
    let redactor = crate::redact::Redactor::standard();
    for (ct, body, _) in refused {
        if body.starts_with("<p>") {
            continue;
        }
        let secret = "Plain0secret9value";
        let rendered = step(Some(ct), body)
            .request
            .render(0, &Secret(secret))
            .expect(ct);
        assert!(
            rendered
                .body
                .windows(secret.len())
                .any(|w| w == secret.as_bytes()),
            "{ct}"
        );
        let headers: crate::flow::Headers =
            std::iter::once((b"content-type".as_slice(), ct.as_bytes())).collect();
        let out = redactor.body_bytes(&headers, &rendered.body);
        assert!(
            !out.windows(secret.len()).any(|w| w == secret.as_bytes()),
            "{ct}: {}",
            String::from_utf8_lossy(&out)
        );
    }
    // A Cookie header: a reference may not add a cookie.
    let mut s = get("https://a.test/");
    s.request.headers = vec![HeaderLine(
        "Cookie".into(),
        t("sid={{session.cookie.sid}}; lang=en"),
    )];
    for value in ["a; admin=1", "a, admin=1"] {
        let err = s.request.render(0, &Secret(value)).expect_err(value);
        assert!(err.to_string().contains("{{session.cookie.sid}}"), "{err}");
        assert!(!err.to_string().contains("admin"), "{err}");
    }
    let ok = s.request.render(0, &Secret("abc")).expect("cookie");
    assert_eq!(ok.headers[0].1, b"sid=abc; lang=en");
    // Another header keeps its own rule: no control byte but TAB.
    s.request.headers = vec![HeaderLine("X-A".into(), t("{{session.header.x}}"))];
    assert!(s.request.render(0, &Secret("a; b, c")).is_ok());
    assert!(s.request.render(0, &Secret("a\r\nb")).is_err());
}

/// bn-2k90 (reviews th-1s4upd, th-169bmk): every reference in a URL is
/// atomic; only a variable that is the entire URL (a followed Location)
/// keeps the space and control rule alone.
#[test]
#[allow(clippy::too_many_lines)]
fn a_reference_value_that_changes_the_url_shape_is_refused() {
    struct One(&'static str);
    impl Resolve for One {
        fn resolve(&self, _: &Reference) -> Option<Vec<u8>> {
            Some(self.0.as_bytes().to_vec())
        }
    }
    struct Each(Vec<(&'static str, &'static str)>);
    impl Resolve for Each {
        fn resolve(&self, r: &Reference) -> Option<Vec<u8>> {
            let text = r.to_string();
            self.0
                .iter()
                .find(|(name, _)| text.contains(name))
                .map(|(_, v)| v.as_bytes().to_vec())
        }
    }
    let leak = "password=x&note=LEAK";
    let refused = [
        // The reviewer's cases.
        ("https://h.test/?{{secret:s.p}}", leak),
        ("https://h.test/?a=1&{{secret:s.p}}", leak),
        ("https://h.test/?{{secret:s.p}}=fixed", "password&note=LEAK"),
        ("https://h.test/{{secret:s.p}}", "?password=x&note=LEAK"),
        // Inside a value or a segment.
        (
            "https://a.test/login?password={{secret:s.p}}",
            "x&note=LEAK",
        ),
        ("https://a.test/login?password={{secret:s.p}}", "x;y"),
        ("https://a.test/login?password={{secret:s.p}}", "x#LEAK"),
        ("https://a.test/login?password=a{{secret:s.p}}", "x=y"),
        ("https://a.test/login?password={{secret:s.p}}", "x+y"),
        ("https://a.test/login?password={{secret:s.p}}", "x%zz"),
        ("https://a.test/login?password={{secret:s.p}}", "x y"),
        ("https://a.test/users/{{secret:s.p}}/x", "a/b"),
        ("https://a.test/users/{{secret:s.p}}", "a:b@c"),
        ("https://a.test/x#{{secret:s.p}}", "a=1&b"),
        // A secret or session value as the entire URL.
        ("{{secret:s.p}}", "https://h.test/?a=1"),
        ("{{session.header.x}}", "https://h.test/"),
        // A variable that is not the entire URL.
        ("{{base}}/login", "https://h.test"),
        ("https://a.test/{{path}}", "a/b"),
    ];
    for (url, value) in refused {
        let err = get(url).request.render(0, &One(value)).expect_err(url);
        assert!(
            matches!(
                err.kind,
                StepRenderKind::Render(RenderError::Structural(..))
            ),
            "{url}: {err:?}"
        );
        let text = err.to_string();
        assert!(text.contains("a request URL"), "{text}");
        assert!(text.contains("it was not sent"), "{text}");
        assert!(!text.contains(value), "{text}");
    }
    // Two references: the first may not make a context for the second.
    let two = get("https://h.test/?a={{first}}{{secret:s.p}}");
    for values in [
        vec![("first", "password="), ("secret", "x")],
        vec![("first", "a"), ("secret", "=x&note=LEAK")],
    ] {
        let err = two.request.render(0, &Each(values)).expect_err("two");
        assert!(
            matches!(
                err.kind,
                StepRenderKind::Render(RenderError::Structural(..))
            ),
            "{err:?}"
        );
    }
    let ok = two
        .request
        .render(0, &Each(vec![("first", "abc"), ("secret", "Plain0")]))
        .expect("plain");
    assert_eq!(ok.url, b"https://h.test/?a=abcPlain0");
    // A variable that is the entire URL: a followed Location.
    let ok = get("{{next}}")
        .request
        .render(0, &One("https://h.test/a/b?a=1&b=2;c=3#f"))
        .expect("location");
    assert_eq!(ok.url, b"https://h.test/a/b?a=1&b=2;c=3#f");
    assert!(
        get("{{next}}")
            .request
            .render(0, &One("https://h.test/ x"))
            .is_err()
    );
    // Plain values in a query value and in a path segment.
    for (url, value, want) in [
        (
            "https://a.test/x?password={{secret:s.p}}&n=1",
            "Plain0secret%2B9",
            &b"https://a.test/x?password=Plain0secret%2B9&n=1"[..],
        ),
        (
            "https://a.test/users/{{secret:s.p}}/x",
            "abc-123_~.",
            &b"https://a.test/users/abc-123_~./x"[..],
        ),
    ] {
        let ok = get(url).request.render(0, &One(value)).expect(url);
        assert_eq!(ok.url, want, "{url}");
    }
    // A `query:` substitution of the step that writes the reference again:
    // it is written percent-encoded.
    let mut s = get("https://a.test/login?password={{secret:s.p}}&n=1");
    s.substitute = vec![Sub {
        at: SubAt::parse("query:password").expect("at"),
        value: t("{{secret:s.p}}"),
    }];
    let rewritten = s.rewritten_references();
    let ok = s
        .request
        .render_rewritten(0, &One("x&note=LE AK"), &rewritten)
        .expect("encoded");
    assert_eq!(
        ok.url,
        b"https://a.test/login?password=x%26note%3DLE%20AK&n=1"
    );
    assert!(s.request.render(0, &One("x&note=LEAK")).is_err());
}

/// bn-2k90 (review th-zea803): a delimiter made of bytes from more than one
/// piece (literal text and values, or two values) refuses the step; the
/// error names every reference and no value. Normal steps still render.
#[test]
#[allow(clippy::too_many_lines)]
fn a_delimiter_made_across_pieces_is_refused() {
    struct Each(Vec<(&'static str, String)>);
    impl Resolve for Each {
        fn resolve(&self, r: &Reference) -> Option<Vec<u8>> {
            let text = r.to_string();
            self.0
                .iter()
                .find(|(name, _)| text.contains(name))
                .map(|(_, v)| v.as_bytes().to_vec())
        }
    }
    let step = |ct: &str, body: &str| {
        let mut s = get("https://a.test/x");
        s.request.method = "POST".into();
        s.request.headers = vec![HeaderLine("Content-Type".into(), t(ct))];
        s.request.body = Some(Body::Text(t(body)));
        s
    };
    let multipart = "multipart/form-data; boundary=Bnd";
    let part = |content: &str| {
        format!(
            "--Bnd\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n{content}\r\n--Bnd--\r\n"
        )
    };
    let refuse = |s: &Step, values: Vec<(&'static str, String)>, why: &str| {
        let err = s.request.render(0, &Each(values.clone())).expect_err(why);
        assert!(
            matches!(err.kind, StepRenderKind::Shape(_)),
            "{why}: {err:?}"
        );
        let text = err.to_string();
        assert!(text.contains("it was not sent"), "{text}");
        for (name, value) in &values {
            assert!(text.contains(name), "{why}: {text}");
            assert!(
                value.len() < 3 || !text.contains(value.as_str()),
                "{why}: {text}"
            );
        }
    };
    // The reviewer's case: `\r\n-` + `-Bnd` + `\r\n` opens a part.
    let content = "v\r\n-{{x}}\r\nContent-Disposition: form-data; name=\"note\"\r\n\r\nLEAK";
    refuse(
        &step(multipart, &part(content)),
        vec![("x", "-Bnd".into())],
        "reviewer",
    );
    // Every split point of the delimiter between the text and the value.
    let delimiter = "--Bnd";
    for at in 0..=delimiter.len() {
        let (before, after) = delimiter.split_at(at);
        let content = format!(
            "v\r\n{before}{{{{x}}}}\r\nContent-Disposition: form-data; name=\"note\"\r\n\r\nLEAK"
        );
        if after.contains("--Bnd") {
            continue; // the value guard refuses it alone
        }
        refuse(
            &step(multipart, &part(&content)),
            vec![("x", after.into())],
            before,
        );
    }
    // Two adjacent references make `--Bnd`.
    let content = "v\r\n{{x}}{{y}}\r\nContent-Disposition: form-data; name=\"note\"\r\n\r\nLEAK";
    refuse(
        &step(multipart, &part(content)),
        vec![("x", "--".into()), ("y", "Bnd".into())],
        "two",
    );
    // A closing delimiter made across pieces ends the body early.
    let content = "v\r\n-{{x}}--\r\nLEAK";
    refuse(
        &step(multipart, &part(content)),
        vec![("x", "-Bnd".into())],
        "close",
    );
    // A form pair split across two references (`%` then `26`) is inert:
    // the same pairs. A name made of a reference is not the macro's.
    let form = "application/x-www-form-urlencoded";
    let ok = step(form, "a=%{{x}}{{y}}&b=1")
        .request
        .render(0, &Each(vec![("x", "2".into()), ("y", "6".into())]))
        .expect("inert");
    assert_eq!(ok.body, b"a=%26&b=1");
    refuse(
        &step(form, "a=1&{{x}}{{y}}=2"),
        vec![("x", "pass".into()), ("y", "word".into())],
        "form name",
    );
    // JSON: a key made of references, and HTML: a tag made of references.
    refuse(
        &step("application/json", "{\"{{x}}{{y}}\": 1}"),
        vec![("x", "pass".into()), ("y", "word".into())],
        "json key",
    );
    refuse(
        &step("text/html", "<p {{x}}{{y}}=1>t</p>"),
        vec![("x", "on".into()), ("y", "click".into())],
        "html attribute",
    );
    // A URL query name made of references.
    let mut s = get("https://a.test/x?{{x}}{{y}}=1");
    refuse(
        &s,
        vec![("x", "pass".into()), ("y", "word".into())],
        "url name",
    );
    // Normal steps still render: values in a multipart part, a form, JSON
    // (a number too), HTML and the URL.
    s.request.url = t("https://a.test/u/{{x}}?a={{y}}&b=2");
    let values = || Each(vec![("x", "id-1".into()), ("y", "Plain0".into())]);
    assert_eq!(
        s.request.render(0, &values()).expect("url").url,
        b"https://a.test/u/id-1?a=Plain0&b=2"
    );
    for (ct, body) in [
        (multipart, part("{{x}}-{{y}}")),
        (form, "a={{x}}&b={{y}}".to_owned()),
        (
            "application/json",
            "{\"a\": \"{{x}}\", \"n\": {{y}}}".to_owned(),
        ),
        ("text/html", "<p title=\"{{x}}\">{{y}}</p>".to_owned()),
    ] {
        let values = Each(vec![("x", "id-1".into()), ("y", "42".into())]);
        step(ct, &body).request.render(0, &values).expect(ct);
    }
}

/// bn-2k90 (review th-2ktg6t): the multipart structure is read as far as
/// the redactor reads it, and a body it cannot read whole is refused.
#[test]
#[allow(clippy::too_many_lines)]
fn the_multipart_structure_check_reads_as_far_as_the_redactor() {
    struct Each(Vec<(&'static str, String)>);
    impl Resolve for Each {
        fn resolve(&self, r: &Reference) -> Option<Vec<u8>> {
            let text = r.to_string();
            self.0
                .iter()
                .find(|(name, _)| text.contains(name))
                .map(|(_, v)| v.as_bytes().to_vec())
        }
    }
    let step = |ct: &str, body: &str| {
        let mut s = get("https://a.test/x");
        s.request.method = "POST".into();
        s.request.headers = vec![HeaderLine("Content-Type".into(), t(ct))];
        s.request.body = Some(Body::Text(t(body)));
        s
    };
    let shape_refused = |s: &Step, values: Vec<(&'static str, String)>, why: &str| {
        let err = s.request.render(0, &Each(values)).expect_err(why);
        assert!(
            matches!(err.kind, StepRenderKind::Shape(_)),
            "{why}: {err:?}"
        );
    };
    // Multipart: 1,025 parts, the injection after part 1,024 (past the old
    // shape reader's cut, within the redactor's 10,000).
    let mut body = String::new();
    for n in 0..1025 {
        let _ = write!(
            body,
            "--B\r\nContent-Disposition: form-data; name=\"f{n}\"\r\n\r\nv\r\n"
        );
    }
    body.push_str("--B\r\nContent-Disposition: form-data; name=\"z\"\r\n\r\nv\r\n-{{x}}\r\nContent-Disposition: form-data; name=\"note\"\r\n\r\nLEAK\r\n--B--\r\n");
    shape_refused(
        &step("multipart/form-data; boundary=B", &body),
        vec![("x", "-B".into())],
        "1025 parts",
    );
    // A multipart body past the redactor's cut is unread: refused.
    let mut body = "--B\r\n\r\nv\r\n".repeat(crate::multipart::MAX_PARTS);
    body.push_str("--B\r\n\r\n{{x}}\r\n--B--\r\n");
    assert!(body.len() <= template::MAX_TEMPLATE_BYTES);
    shape_refused(
        &step("multipart/form-data; boundary=B", &body),
        vec![("x", "v".into())],
        "cut",
    );
}

/// bn-2k90 (review th-3tu89g): JSON is read with no depth limit, and a
/// rendering it cannot read is refused.
#[test]
#[allow(clippy::too_many_lines)]
fn the_json_structure_check_has_no_depth_limit() {
    struct Each(Vec<(&'static str, String)>);
    impl Resolve for Each {
        fn resolve(&self, r: &Reference) -> Option<Vec<u8>> {
            let text = r.to_string();
            self.0
                .iter()
                .find(|(name, _)| text.contains(name))
                .map(|(_, v)| v.as_bytes().to_vec())
        }
    }
    let step = |ct: &str, body: &str| {
        let mut s = get("https://a.test/x");
        s.request.method = "POST".into();
        s.request.headers = vec![HeaderLine("Content-Type".into(), t(ct))];
        s.request.body = Some(Body::Text(t(body)));
        s
    };
    let shape_refused = |s: &Step, values: Vec<(&'static str, String)>, why: &str| {
        let err = s.request.render(0, &Each(values)).expect_err(why);
        assert!(
            matches!(err.kind, StepRenderKind::Shape(_)),
            "{why}: {err:?}"
        );
    };
    // JSON deeper than serde's limit: `0,1` makes two values.
    for depth in [127, 128, 129, 300] {
        let body = format!("{}{{{{x}}}}{}", "[".repeat(depth), "]".repeat(depth));
        shape_refused(
            &step("application/json", &body),
            vec![("x", "0,1".into())],
            "deep json",
        );
        // A number value at that depth still renders.
        step("application/json", &body)
            .request
            .render(0, &Each(vec![("x", "7".into())]))
            .expect("deep number");
    }
}

/// bn-2k90 (review th-1r8jx3): the redactor's decisions for each element
/// are compared, not only names.
#[test]
#[allow(clippy::too_many_lines)]
fn the_markup_structure_check_compares_decisions() {
    struct Each(Vec<(&'static str, String)>);
    impl Resolve for Each {
        fn resolve(&self, r: &Reference) -> Option<Vec<u8>> {
            let text = r.to_string();
            self.0
                .iter()
                .find(|(name, _)| text.contains(name))
                .map(|(_, v)| v.as_bytes().to_vec())
        }
    }
    let step = |ct: &str, body: &str| {
        let mut s = get("https://a.test/x");
        s.request.method = "POST".into();
        s.request.headers = vec![HeaderLine("Content-Type".into(), t(ct))];
        s.request.body = Some(Body::Text(t(body)));
        s
    };
    let shape_refused = |s: &Step, values: Vec<(&'static str, String)>, why: &str| {
        let err = s.request.render(0, &Each(values)).expect_err(why);
        assert!(
            matches!(err.kind, StepRenderKind::Shape(_)),
            "{why}: {err:?}"
        );
    };
    // Markup: a reference in an attribute that decides masking. An unknown
    // type or a sensitive autocomplete makes the placeholder's control
    // sensitive; the runtime value makes it safe.
    let secret = || ("secret", "Plain0secret9".to_owned());
    for (ct, element) in [
        ("text/html", "input"),
        ("text/html", "button"),
        ("text/html", "option"),
        ("application/xml", "input"),
        ("application/xml", "button"),
        ("application/xml", "option"),
        ("application/xml", "param"),
        ("application/atom+xml", "input"),
    ] {
        let close = if ct == "text/html" && element == "input" {
            String::new()
        } else {
            format!("</{element}>")
        };
        let wrap = |inner: String| {
            if ct == "text/html" {
                inner
            } else {
                format!("<r>{inner}</r>")
            }
        };
        let typed = wrap(format!(
            "<{element} type=\"{{{{kind}}}}\" value=\"{{{{secret:s.p}}}}\">{close}"
        ));
        shape_refused(
            &step(ct, &typed),
            vec![("kind", "text".into()), secret()],
            &typed,
        );
        let auto = wrap(format!(
            "<{element} autocomplete=\"{{{{mode}}}}\" value=\"{{{{secret:s.p}}}}\">{close}"
        ));
        shape_refused(
            &step(ct, &auto),
            vec![("mode", "off".into()), secret()],
            &auto,
        );
        // A plain value reference in a classified control still renders.
        let plain = wrap(format!(
            "<{element} type=\"password\" name=\"pw\" value=\"{{{{secret:s.p}}}}\">{close}"
        ));
        step(ct, &plain)
            .request
            .render(0, &Each(vec![secret()]))
            .expect(&plain);
    }
    for (ct, element) in [
        ("text/html", "textarea"),
        ("text/html", "select"),
        ("application/xml", "textarea"),
        ("application/xml", "select"),
    ] {
        let body = if ct == "text/html" {
            format!(
                "<form><{element} autocomplete=\"{{{{mode}}}}\" name=\"a\">{{{{secret:s.p}}}}</{element}></form>"
            )
        } else {
            format!(
                "<r><{element} autocomplete=\"{{{{mode}}}}\" name=\"a\">{{{{secret:s.p}}}}</{element}></r>"
            )
        };
        shape_refused(
            &step(ct, &body),
            vec![("mode", "off".into()), secret()],
            &body,
        );
    }
    // A name part from a reference: `pass{{x}}`.
    shape_refused(
        &step("text/html", "<input name=\"pass{{x}}\" value=\"v\">"),
        vec![("x", "word".into())],
        "name part",
    );
}

/// bn-2k90 (review th-3tvs3p): the structure of a body is what the
/// redactor's own readers read in it, decoded as they decode it: a
/// character reference beside a reference, a JSON key or a form name
/// split across pieces, is judged on the decoded value.
#[test]
#[allow(clippy::too_many_lines)]
fn the_structure_check_reads_with_the_redactors_readers() {
    struct Each(Vec<(&'static str, &'static str)>);
    impl Resolve for Each {
        fn resolve(&self, r: &Reference) -> Option<Vec<u8>> {
            let text = r.to_string();
            self.0
                .iter()
                .find(|(name, _)| text.contains(name))
                .map(|(_, v)| v.as_bytes().to_vec())
        }
    }
    let step = |ct: &str, body: &str| {
        let mut s = get("https://a.test/x");
        s.request.method = "POST".into();
        s.request.headers = vec![HeaderLine("Content-Type".into(), t(ct))];
        s.request.body = Some(Body::Text(t(body)));
        s
    };
    let render = |ct: &str, body: &str, values: Vec<(&'static str, &'static str)>| {
        step(ct, body).request.render(0, &Each(values))
    };
    let refused = |ct: &str, body: &str, values: Vec<(&'static str, &'static str)>| {
        let err = render(ct, body, values).expect_err(body);
        assert!(
            matches!(err.kind, StepRenderKind::Shape(_)),
            "{body}: {err:?}"
        );
    };
    let secret = ("secret", "Plain0secret9");
    // Character references on either side of the reference, decimal and
    // hexadecimal, make a safe `type` or `autocomplete` at send time.
    let cases: &[(&str, &str, &'static str)] = &[
        ("type", "&#116;{{kind}}", "ext"),
        ("type", "&#x74;{{kind}}", "ext"),
        ("type", "{{kind}}&#116;", "tex"),
        ("type", "&#116;{{kind}}&#x74;", "ex"),
        ("autocomplete", "&#111;{{kind}}", "ff"),
        ("autocomplete", "{{kind}}&#x66;", "of"),
    ];
    for (ct, element) in [
        ("text/html", "input"),
        ("text/html", "button"),
        ("text/html", "option"),
        ("application/xml", "input"),
        ("application/xml", "button"),
        ("application/xml", "option"),
        ("application/xml", "param"),
        ("application/atom+xml", "input"),
    ] {
        let html = ct == "text/html";
        let close = if html && element == "input" {
            String::new()
        } else {
            format!("</{element}>")
        };
        let wrap = |inner: String| {
            if html {
                inner
            } else {
                format!("<r>{inner}</r>")
            }
        };
        for (attr, value, kind) in cases {
            let body = wrap(format!(
                "<{element} {attr}=\"{value}\" value=\"{{{{secret:s.p}}}}\">{close}"
            ));
            refused(ct, &body, vec![("kind", kind), secret]);
        }
        // A named reference beside a name: `name="{{x}}&amp;"`.
        let body = wrap(format!(
            "<{element} name=\"{{{{x}}}}&amp;\" value=\"v\">{close}"
        ));
        refused(ct, &body, vec![("x", "password")]);
        // A plain value reference still renders, and so does a reference
        // beside a character reference that changes no decision.
        let body = wrap(format!(
            "<{element} type=\"password\" name=\"pw\" value=\"&#65;{{{{secret:s.p}}}}\">{close}"
        ));
        render(ct, &body, vec![secret]).expect(&body);
    }
    for (ct, element) in [
        ("text/html", "textarea"),
        ("text/html", "select"),
        ("application/xml", "textarea"),
        ("application/xml", "select"),
    ] {
        let (open, end) = if ct == "text/html" {
            ("<form>", "</form>")
        } else {
            ("<r>", "</r>")
        };
        let body = format!(
            "{open}<{element} autocomplete=\"&#111;{{{{kind}}}}\" name=\"a\">{{{{secret:s.p}}}}</{element}>{end}"
        );
        refused(ct, &body, vec![("kind", "ff"), secret]);
    }
    // A JSON key split across pieces, as the key reader decodes it.
    refused(
        "application/json",
        r#"{"pass{{x}}": "v"}"#,
        vec![("x", "word")],
    );
    refused(
        "application/json",
        r#"{"passw{{x}}": "v"}"#,
        vec![("x", "ord")],
    );
    render(
        "application/json",
        r#"{"user": "{{x}}", "n": [1, {{y}}]}"#,
        vec![("x", "bob"), ("y", "2")],
    )
    .expect("json");
    // A form name split across a percent escape.
    refused(
        "application/x-www-form-urlencoded",
        "pass%{{x}}=v",
        vec![("x", "77ord")],
    );
    render(
        "application/x-www-form-urlencoded",
        "user={{x}}&password={{secret:s.p}}",
        vec![("x", "bob"), secret],
    )
    .expect("form");
    // A multipart part named across pieces.
    refused(
        "multipart/form-data; boundary=B",
        "--B\r\nContent-Disposition: form-data; name=\"pass{{x}}\"\r\n\r\nv\r\n--B--\r\n",
        vec![("x", "word")],
    );
    render(
        "multipart/form-data; boundary=B",
        "--B\r\nContent-Disposition: form-data; name=\"user\"\r\n\r\n{{x}}\r\n--B--\r\n",
        vec![("x", "bob")],
    )
    .expect("multipart");
}

/// bn-2k90 (review th-2318ys): a reference that supplies a name is
/// refused whatever its value (a JSON scalar included): the two inert
/// renderings give two names. A bare form or query pair is named, not
/// counted.
#[test]
fn a_reference_that_names_a_field_is_refused_whatever_its_value() {
    struct One(&'static str);
    impl Resolve for One {
        fn resolve(&self, _: &Reference) -> Option<Vec<u8>> {
            Some(self.0.as_bytes().to_vec())
        }
    }
    let step = |url: &str, ct: &str, body: Option<&str>| {
        let mut s = get(url);
        if let Some(body) = body {
            s.request.method = "POST".into();
            s.request.headers = vec![HeaderLine("Content-Type".into(), t(ct))];
            s.request.body = Some(Body::Text(t(body)));
        }
        s
    };
    let refused = |s: &Step, value: &'static str, why: &str| {
        let err = s.request.render(0, &One(value)).expect_err(why);
        assert!(
            matches!(err.kind, StepRenderKind::Shape(_)),
            "{why} ({value}): {err:?}"
        );
    };
    let cases = [
        step("https://a.test/x?{{x}}=1", "", None),
        step(
            "https://a.test/x",
            "application/x-www-form-urlencoded",
            Some("{{x}}=1"),
        ),
        step(
            "https://a.test/x",
            "application/json",
            Some(r#"{"{{x}}":1}"#),
        ),
        step("https://a.test/x", "text/html", Some("<{{x}}>")),
        step("https://a.test/x", "text/html", Some("<p {{x}}=1>")),
        step(
            "https://a.test/x",
            "application/xml",
            Some(r#"<r {{x}}="v"/>"#),
        ),
    ];
    for (n, s) in cases.iter().enumerate() {
        for value in ["true", "false", "null", "0", "1.5"] {
            // `<0>` and `<1.5>` are text, not tags, in HTML (a tag name
            // starts with a letter): no name is supplied, and they render.
            if n == 3 && !value.starts_with(|c: char| c.is_ascii_alphabetic()) {
                s.request.render(0, &One(value)).expect("text");
                continue;
            }
            refused(s, value, &format!("{:?}", s.request.body));
        }
    }
    // A bare pair (a flag) supplied by a reference.
    refused(
        &step(
            "https://a.test/x",
            "application/x-www-form-urlencoded",
            Some("a=1&{{x}}"),
        ),
        "admin",
        "form flag",
    );
    refused(
        &step("https://a.test/x?a=1&{{x}}", "", None),
        "admin",
        "query flag",
    );
    // A JSON number or boolean in a bare value position still renders.
    for (body, value) in [
        (r#"{"n": {{num}}}"#, "42"),
        (r#"{"n": {{num}}}"#, "-1.5e3"),
        (r#"{"b": {{flag}}}"#, "true"),
        (r#"{"b": {{flag}}}"#, "false"),
    ] {
        step("https://a.test/x", "application/json", Some(body))
            .request
            .render(0, &One(value))
            .expect(body);
    }
    // A bare null there is refused: `null` and `0` are two kinds.
    refused(
        &step(
            "https://a.test/x",
            "application/json",
            Some(r#"{"n": {{v}}}"#),
        ),
        "null",
        "bare null",
    );
}
