//! Tests of the macro model (bn-3k9g). The TOML round trip, the literal
//! credential refusal and the digest are tested in `teapot_store::macros`,
//! which parses files.

use std::collections::BTreeMap;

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
    assert!(matches!(err.kind, StepRenderKind::BadByte(_)));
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
