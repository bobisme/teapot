//! `--at` specs and raw templates: tables and properties.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use proptest::prelude::*;

use super::*;
use crate::flow::Headers;
use crate::points::{Extraction, Options, Parts, extract};

fn points_of(target: &str, headers: &[(&str, &str)], body: &[u8]) -> Extraction {
    let mut list = Headers::new();
    for (name, value) in headers {
        list.push(name.as_bytes(), value.as_bytes());
    }
    extract(
        &Parts {
            method: b"POST",
            target: target.as_bytes(),
            headers: &list,
            body,
        },
        &Options {
            headers: vec!["X-Api".into(), "User-Agent".into()],
            session_cookies: vec!["sid".into()],
        },
    )
}

fn fixture() -> Extraction {
    let data = STANDARD.encode(r#"{"role":"user"}"#);
    points_of(
        "/users/42/edit?id=7&tag=a&tag=b&user%20name=x",
        &[
            ("Content-Type", "application/json"),
            ("Cookie", &format!("sid=abc; data={data}")),
            ("User-Agent", "ua"),
        ],
        br#"{"user":{"role":"u"},"items":[{"qty":1}]}"#,
    )
}

fn ids(chosen: &[&Point]) -> Vec<String> {
    chosen.iter().map(|p| p.id.to_string()).collect()
}

fn pick(specs: &[&str]) -> Result<Vec<String>, SelectError> {
    let found = fixture();
    let specs = Spec::parse_all(specs).unwrap_or_else(|e| panic!("{specs:?}: {e}"));
    select(&found.points, &specs, DEFAULT_MAX_SELECTED).map(|c| ids(&c))
}

#[test]
fn each_form_resolves_on_the_fixture() {
    let table: &[(&str, &str)] = &[
        ("query:id", "p1:query:id"),
        ("query:tag#1", "p1:query:tag#1"),
        ("query:tag", "p1:query:tag"),
        ("query:user name", "p1:query:user%20name"),
        ("p1:query:user%20name", "p1:query:user%20name"),
        ("json:user.role", "p1:json:$.user.role"),
        ("json:$.user.role", "p1:json:$.user.role"),
        ("json:items[0].qty", "p1:json:$.items[0].qty"),
        ("cookie:sid", "p1:cookie:sid"),
        ("header:X-Api", "p1:header:x-api"),
        ("header:USER-AGENT", "p1:header:user-agent"),
        ("path:2", "p1:path:2"),
        (
            "cookie:data>base64>json:$.role",
            "p1:cookie:data>base64>json:$.role",
        ),
        (
            "cookie:data>base64>json:role",
            "p1:cookie:data>base64>json:$.role",
        ),
        (
            "p1:cookie:data>base64>json:$.role",
            "p1:cookie:data>base64>json:$.role",
        ),
    ];
    for (spec, expect) in table {
        assert_eq!(pick(&[spec]), Ok(vec![(*expect).to_owned()]), "{spec}");
    }
}

#[test]
fn xml_and_multipart_and_form_forms_resolve() {
    let xml = points_of(
        "/x",
        &[("Content-Type", "application/xml")],
        b"<r lang=\"en\"><id>1</id><id>2</id></r>",
    );
    for (spec, id) in [
        ("xml:/r/id[2]", "p1:xml:/r/id[2]"),
        ("xml:/r/@lang", "p1:xml:/r/@lang"),
    ] {
        let specs = Spec::parse_all([spec]).unwrap_or_default();
        let chosen = select(&xml.points, &specs, 8).map(|c| ids(&c));
        assert_eq!(chosen, Ok(vec![id.to_owned()]), "{spec}");
    }
    let form = points_of(
        "/f",
        &[("Content-Type", "application/x-www-form-urlencoded")],
        b"a=1&b=2&a=3",
    );
    let specs = Spec::parse_all(["form:a#1"]).unwrap_or_default();
    assert_eq!(
        select(&form.points, &specs, 8).map(|c| ids(&c)),
        Ok(vec!["p1:form:a#1".to_owned()])
    );
}

#[test]
fn an_unknown_name_gives_the_nearest_existing_ones() {
    let cases: &[(&str, &str)] = &[
        ("query:idd", "p1:query:id"),
        ("query:tga", "p1:query:tag"),
        ("json:user.rol", "p1:json:$.user.role"),
        ("cookie:sidd", "p1:cookie:sid"),
        ("header:X-Apii", "p1:header:x-api"),
        ("p1:query:ids", "p1:query:id"),
    ];
    for (spec, near) in cases {
        match pick(&[spec]) {
            Err(SelectError::NoMatch {
                near: found,
                spec: said,
                ..
            }) => {
                assert_eq!(found.first().map(String::as_str), Some(*near), "{spec}");
                assert!(found.len() <= 3);
                assert_eq!(said, *spec);
            }
            other => panic!("{spec}: {other:?}"),
        }
    }
    let Err(error) = pick(&["query:zzzzzzzzzz"]) else {
        panic!("matched");
    };
    let message = error.to_string();
    assert!(message.contains("matches no point"), "{message}");
    assert!(
        message.contains("p1:query:id"),
        "it lists what the request has: {message}"
    );
}

#[test]
fn a_bad_spec_is_a_typed_error() {
    assert_eq!(Spec::parse("  "), Err(SpecError::Empty));
    assert_eq!(
        Spec::parse(&"a".repeat(MAX_SPEC_LEN + 1)),
        Err(SpecError::TooLong)
    );
    let unknown = Spec::parse("qurey:id");
    assert!(
        matches!(
            &unknown,
            Err(SpecError::UnknownKind {
                nearest: Some("query"),
                ..
            })
        ),
        "{unknown:?}"
    );
    for text in [
        "path:0",
        "path:x",
        "query:",
        "json:a..b",
        "cookie:a>nope>json:x",
        "cookie:a>base64",
        "nested:x",
        "class:nope",
        "location:nope",
        "p1:bogus",
        "justaword",
    ] {
        assert!(Spec::parse(text).is_err(), "{text} parsed");
    }
    let many = vec!["all"; MAX_SPECS + 1];
    assert_eq!(Spec::parse_all(many), Err(SpecError::TooMany));
}

#[test]
fn class_location_and_all_choose_many_in_request_order_once_each() {
    let all = pick(&["all"]).unwrap_or_default();
    let found = fixture();
    assert_eq!(all, ids(&found.points.iter().collect::<Vec<_>>()));

    let query = pick(&["class:query"]).unwrap_or_default();
    assert_eq!(
        query,
        [
            "p1:query:id",
            "p1:query:tag",
            "p1:query:tag#1",
            "p1:query:user%20name"
        ]
    );
    // A union: overlapping specs give each point once, in request order.
    let both = pick(&["query:tag#1", "class:query", "location:query"]).unwrap_or_default();
    assert_eq!(both, query);
    let body_and_path = pick(&["class:path,body"]).unwrap_or_default();
    assert!(body_and_path.iter().any(|i| i.starts_with("p1:path:")));
    assert!(body_and_path.iter().any(|i| i.starts_with("p1:json:")));
    assert!(!body_and_path.iter().any(|i| i.starts_with("p1:query:")));
    let json = pick(&["location:json"]).unwrap_or_default();
    assert_eq!(json, ["p1:json:$.items[0].qty", "p1:json:$.user.role"]);
    // The session cookie is ambient, not a cookie-class point.
    assert_eq!(
        pick(&["class:ambient"]).map(|v| v.contains(&"p1:cookie:sid".to_owned())),
        Ok(true)
    );
    // A class the request has no point of is a no-match, not an empty write.
    let found = points_of("/a", &[], b"");
    let specs = Spec::parse_all(["class:body"]).unwrap_or_default();
    assert!(matches!(
        select(&found.points, &specs, 8),
        Err(SelectError::NoMatch { .. })
    ));
}

#[test]
fn the_cap_is_an_error_not_a_silent_cut() {
    let found = fixture();
    let specs = Spec::parse_all(["all"]).unwrap_or_default();
    let n = found.points.len();
    assert!(select(&found.points, &specs, n).is_ok());
    assert_eq!(
        select(&found.points, &specs, n - 1),
        Err(SelectError::TooMany {
            selected: n,
            limit: n - 1
        })
    );
    // Never over MAX_SELECTED, whatever is asked.
    let many: Vec<String> = (0..MAX_SELECTED + 8).map(|i| format!("a{i}=1")).collect();
    let big = points_of(&format!("/p?{}", many.join("&")), &[], b"");
    let specs = Spec::parse_all(["location:query"]).unwrap_or_default();
    let chosen = select(&big.points, &specs, usize::MAX);
    assert!(
        chosen.is_ok()
            || matches!(chosen, Err(SelectError::TooMany { limit, .. }) if limit == MAX_SELECTED),
        "{chosen:?}"
    );
}

#[test]
fn templates_give_a_position_per_marker_pair() {
    let text = "GET /s?q=§test§&p=§1§ HTTP/1.1\r\nHost: h\r\n\r\n";
    let template = Template::parse(text.as_bytes()).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(template.len(), 2);
    let defaults: Vec<&[u8]> = template
        .positions()
        .iter()
        .map(|p| &p.default[..])
        .collect();
    assert_eq!(defaults, [&b"test"[..], b"1"]);
    assert_eq!(template.positions()[0].offset, text.find('§').unwrap_or(0));
    assert_eq!(
        template.render_defaults(),
        b"GET /s?q=test&p=1 HTTP/1.1\r\nHost: h\r\n\r\n"
    );
    // Written exactly: raw bytes, a space, no escaping, no length fix.
    assert_eq!(
        template
            .render(&[b"a b\r\n&", b"\x00\xff"])
            .unwrap_or_default(),
        b"GET /s?q=a b\r\n&&p=\x00\xff HTTP/1.1\r\nHost: h\r\n\r\n"
    );
    assert_eq!(
        template.render_one(1, b"X").unwrap_or_default(),
        b"GET /s?q=test&p=X HTTP/1.1\r\nHost: h\r\n\r\n"
    );
    assert_eq!(
        template.render(&[b"only one"]),
        Err(TemplateError::PayloadCount {
            positions: 2,
            given: 1
        })
    );
    assert!(template.render_one(2, b"x").is_err());
}

#[test]
fn an_unclosed_marker_is_a_typed_error_naming_the_offset() {
    let text = "GET /a?x=§1§&y=§2 HTTP/1.1\r\n\r\n";
    let at = text.rfind('§').unwrap_or(0);
    assert_eq!(
        Template::parse(text.as_bytes()),
        Err(TemplateError::Unclosed { offset: at })
    );
    let message = TemplateError::Unclosed { offset: at }.to_string();
    assert!(message.contains(&at.to_string()), "{message}");
    // `§§` is one empty position; a lone UTF-8 byte of the marker is text.
    let t = Template::parse("a§§b".as_bytes()).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(t.len(), 1);
    assert_eq!(Template::parse(b"a\xc2b\xa7c").map(|t| t.len()), Ok(0));
    assert_eq!(Template::parse(b"").map(|t| t.len()), Ok(0));
}

#[test]
fn templates_are_bounded() {
    let many = "§x§".repeat(template::MAX_POSITIONS + 1);
    assert!(matches!(
        Template::parse(many.as_bytes()),
        Err(TemplateError::TooManyPositions { .. })
    ));
    assert!(Template::parse("§x§".repeat(template::MAX_POSITIONS).as_bytes()).is_ok());
    let big = vec![b'a'; template::MAX_TEMPLATE + 1];
    assert!(matches!(
        Template::parse(&big),
        Err(TemplateError::TooLarge { .. })
    ));
}

proptest! {
    #[test]
    fn no_text_makes_a_spec_panic(text in "\\PC{0,80}") {
        let _ = Spec::parse(&text);
    }

    #[test]
    fn no_bytes_make_a_template_panic_and_the_defaults_are_the_text_without_markers(
        bytes in proptest::collection::vec(prop_oneof![
            Just(0xC2u8), Just(0xA7u8), any::<u8>()
        ], 0..64)
    ) {
        if let Ok(template) = Template::parse(&bytes) {
            let rendered = template.render_defaults();
            let marker = "§".as_bytes();
            let mut stripped = Vec::new();
            let mut i = 0;
            while i < bytes.len() {
                if bytes[i..].starts_with(marker) {
                    i += marker.len();
                } else {
                    stripped.push(bytes[i]);
                    i += 1;
                }
            }
            prop_assert_eq!(rendered, stripped);
        }
    }
}
