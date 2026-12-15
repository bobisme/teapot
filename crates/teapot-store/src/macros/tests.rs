//! Tests of macro files (bn-3k9g).

use std::os::unix::fs::PermissionsExt as _;

use proptest::prelude::*;
use teapot_core::flow::FlowHttpVersion;
use teapot_core::macros::{Body, HeaderLine, Reference, Step, StepRequest, Sub, SubAt, Template};
use time::macros::datetime;

use super::*;

/// A four-step macro as a person would write it.
const CHECKOUT: &str = r#"# login, add to basket, check out, confirm
format = 1

[[steps]]
state_changing = true

[steps.request]
method = "POST"
url = "https://shop.test/login"
headers = [
    ["Content-Type", "application/x-www-form-urlencoded"],
]
body = { text = "user=alice&password={{secret:alice.password}}" }

[[steps.extract]]
name = "csrf"
from = "css_selector"
expr = "input[name=csrf]"

[[steps.extract]]
name = "sid"
from = "set_cookie"
expr = "sid"

[[steps]]
state_changing = true

[steps.request]
method = "POST"
url = "https://shop.test/cart"
headers = [
    ["Cookie", "sid={{sid}}; theme={{session.cookie.theme}}"],
    ["Content-Type", "application/json"],
]
body = { text = '{"item": 7, "qty": 1, "csrf": "{{csrf}}"}' }

[[steps.extract]]
name = "order"
from = "json_pointer"
expr = "/order/id"

[[steps]]
state_changing = false

[steps.compute]
command = "orders.sign"
sets = ["sig"]

[steps.request]
method = "GET"
url = "https://shop.test/orders/{{order}}?sig={{sig}}"
headers = [
    ["Authorization", "Bearer {{secret:alice.token}}"],
]

[[steps.extract]]
name = "nonce"
from = "regex"
expr = 'nonce="([0-9a-f]+)"'

[[steps]]
state_changing = true

[steps.request]
method = "POST"
url = "https://shop.test/orders/{{order}}/confirm"
headers = [["Content-Type", "application/json"]]
body = { base64 = "eyJhIjoxfQ==" }

[[steps.substitute]]
at = "header:X-Nonce"
value = "{{nonce}}"

[[steps.substitute]]
at = "cookie:sid"
value = "{{sid}}"
"#;

fn rules() -> Redactor {
    Redactor::standard()
}

fn path() -> PathBuf {
    PathBuf::from("checkout.toml")
}

fn load_text(text: &str) -> Result<Loaded, MacroError> {
    parse("checkout", &path(), text, &rules())
}

fn temp() -> (tempfile::TempDir, MacroDir) {
    let tmp = tempfile::tempdir().expect("tempdir");
    let dir = MacroDir::new(tmp.path().join("macros"));
    (tmp, dir)
}

#[test]
fn a_four_step_macro_round_trips() {
    let loaded = load_text(CHECKOUT).expect("loads");
    let mac = loaded.mac;
    assert_eq!(mac.name, "checkout");
    assert_eq!(mac.steps.len(), 4);
    assert_eq!(mac.state_changing_steps(), vec![1, 2, 4]);
    assert_eq!(
        mac.secret_references().into_iter().collect::<Vec<_>>(),
        vec![("alice", "password"), ("alice", "token")]
    );
    assert_eq!(
        mac.steps[3].request.body,
        Some(Body::Base64("eyJhIjoxfQ==".into()))
    );

    // Through the file: write, read back, the same macro; and the text is
    // the canonical form, so a second write is byte for byte the same.
    let (_tmp, dir) = temp();
    let written = dir
        .write(&mac, WriteMode::Create, &rules(), &[])
        .expect("writes");
    assert_eq!(written, mac);
    let back = dir.load("checkout", &rules()).expect("reads");
    assert_eq!(back.mac, mac);
    assert!(!back.verified_cleared);
    let first = fs::read(dir.path_of("checkout").expect("path")).expect("file");
    dir.write(&back.mac, WriteMode::Replace, &rules(), &[])
        .expect("rewrites");
    let second = fs::read(dir.path_of("checkout").expect("path")).expect("file");
    assert_eq!(first, second);
    assert!(
        String::from_utf8(first)
            .expect("utf-8")
            .starts_with("# teapot macro")
    );

    // Create refuses an existing macro.
    assert!(matches!(
        dir.write(&mac, WriteMode::Create, &rules(), &[]),
        Err(MacroError::Exists { .. })
    ));
}

#[test]
fn protocol_round_trips_and_older_files_remain_http1_by_default() {
    let legacy = load_text(CHECKOUT).expect("legacy file");
    assert!(
        legacy
            .mac
            .steps
            .iter()
            .all(|step| step.request.http_version.is_none())
    );

    let text = CHECKOUT.replacen(
        "[steps.request]\nmethod = \"POST\"",
        "[steps.request]\nhttp_version = \"HTTP/2\"\nmethod = \"POST\"",
        1,
    );
    let loaded = load_text(&text).expect("versioned file");
    assert_eq!(
        loaded.mac.steps[0].request.http_version,
        Some(FlowHttpVersion::Http2)
    );
    let (_tmp, dir) = temp();
    dir.write(&loaded.mac, WriteMode::Create, &rules(), &[])
        .expect("write");
    let back = dir.load("checkout", &rules()).expect("read");
    assert_eq!(
        back.mac.steps[0].request.http_version,
        Some(FlowHttpVersion::Http2)
    );
}

#[test]
fn files_are_owner_only() {
    let (_tmp, dir) = temp();
    let mac = load_text(CHECKOUT).expect("loads").mac;
    dir.write(&mac, WriteMode::Create, &rules(), &[])
        .expect("writes");
    let mode = |p: &Path| fs::metadata(p).expect("meta").permissions().mode() & 0o777;
    assert_eq!(mode(dir.dir()), 0o700);
    assert_eq!(mode(&dir.path_of("checkout").expect("path")), 0o600);
    // No temporary file is left.
    let names: Vec<_> = fs::read_dir(dir.dir())
        .expect("list")
        .map(|e| e.expect("entry").file_name())
        .collect();
    assert_eq!(names, vec![std::ffi::OsString::from("checkout.toml")]);
}

#[test]
fn an_unknown_key_fails_with_its_line() {
    let edited = CHECKOUT.replace(
        "state_changing = false\n",
        "state_changing = false\nretries = 3\n",
    );
    let line = edited
        .lines()
        .position(|l| l.starts_with("retries"))
        .expect("line")
        + 1;
    match load_text(&edited) {
        Err(MacroError::Syntax {
            line: got, message, ..
        }) => {
            assert_eq!(got, line, "{message}");
            assert!(message.contains("retries"), "{message}");
        }
        other => panic!("{other:?}"),
    }
    // Unknown keys are refused at every level.
    for (from, to) in [
        ("format = 1\n", "format = 1\nauthor = \"x\"\n"),
        ("method = \"GET\"\n", "method = \"GET\"\ntimeout = 3\n"),
        ("expr = \"sid\"\n", "expr = \"sid\"\nattr = \"v\"\n"),
        (
            "value = \"{{nonce}}\"\n",
            "value = \"{{nonce}}\"\nonce = true\n",
        ),
        ("sets = [\"sig\"]\n", "sets = [\"sig\"]\nargs = []\n"),
        (
            "body = { base64 = \"eyJhIjoxfQ==\" }",
            "body = { base64 = \"eyJhIjoxfQ==\", gzip = true }",
        ),
        ("from = \"regex\"", "from = \"xpath\""),
    ] {
        let edited = CHECKOUT.replacen(from, to, 1);
        assert_ne!(edited, CHECKOUT, "{from}");
        assert!(
            matches!(load_text(&edited), Err(MacroError::Syntax { .. })),
            "{to}"
        );
    }
}

#[test]
fn template_and_model_errors_name_where() {
    let bad = CHECKOUT.replace("{{secret:alice.token}}", "{{secret:alice}}");
    let Err(MacroError::Syntax { line, .. }) = load_text(&bad) else {
        panic!("refused");
    };
    assert_eq!(
        Some(line),
        bad.lines()
            .position(|l| l.contains("Authorization"))
            .map(|n| n + 1)
    );
    let bad = CHECKOUT.replace("?sig={{sig}}", "?sig={{signature}}");
    match load_text(&bad) {
        Err(MacroError::Invalid { problem, .. }) => {
            assert_eq!(problem.site.step, Some(3));
            assert!(problem.to_string().contains("{{signature}}"));
        }
        other => panic!("{other:?}"),
    }
}

const MARKER: &str = "MARKERc0ffee7e57";

/// A macro as a recorder builds it, with credential values in it.
fn recorded() -> Macro {
    let t = |s: &str| Template::literal(s);
    Macro::new(
        "login",
        vec![
            Step {
                state_changing: true,
                compute: None,
                request: StepRequest {
                    http_version: None,
                    method: "POST".into(),
                    url: t(&format!("https://a.test/login?next=%2F&token={MARKER}1")),
                    headers: vec![
                        HeaderLine(
                            "Content-Type".into(),
                            t("application/x-www-form-urlencoded"),
                        ),
                        HeaderLine("Cookie".into(), t(&format!("sid={MARKER}2; theme=dark"))),
                        HeaderLine("Authorization".into(), t(&format!("Bearer {MARKER}3"))),
                        HeaderLine("X-Api-Key".into(), t(&format!("{MARKER}4"))),
                    ],
                    body: Some(Body::Text(t(&format!("user=alice&password={MARKER}5")))),
                },
                extract: vec![],
                substitute: vec![],
            },
            Step {
                state_changing: false,
                compute: None,
                request: StepRequest {
                    http_version: None,
                    method: "GET".into(),
                    url: t("https://a.test/me"),
                    headers: vec![HeaderLine("X-Note".into(), t(&format!("re {MARKER}5")))],
                    body: None,
                },
                extract: vec![],
                substitute: vec![],
            },
        ],
    )
}

fn secrets() -> Vec<SecretValue> {
    vec![
        SecretValue {
            session: "alice".into(),
            name: "password".into(),
            value: format!("{MARKER}5").into_bytes(),
        },
        SecretValue {
            session: "alice".into(),
            name: "reset".into(),
            value: format!("{MARKER}1").into_bytes(),
        },
    ]
}

#[test]
fn a_written_file_never_contains_the_marker() {
    let (_tmp, dir) = temp();
    let written = dir
        .write(&recorded(), WriteMode::Create, &rules(), &secrets())
        .expect("writes");
    let bytes = fs::read(dir.path_of("login").expect("path")).expect("file");
    let text = String::from_utf8(bytes).expect("utf-8");
    assert!(!text.contains(MARKER), "{text}");
    for want in [
        "{{secret:alice.reset}}",
        "sid={{session.cookie.sid}}; theme={{session.cookie.theme}}",
        "{{session.header.Authorization}}",
        "{{session.header.X-Api-Key}}",
        "password={{secret:alice.password}}",
        "re {{secret:alice.password}}",
    ] {
        assert!(text.contains(want), "{want} in {text}");
    }
    let back = dir.load("login", &rules()).expect("reads");
    assert_eq!(back.mac, written);
    // Debug of a secret never shows it.
    assert!(!format!("{:?}", secrets()).contains(MARKER));
}

#[test]
fn a_value_with_no_reference_is_refused_on_write() {
    // A password that is not a session secret: nothing to refer to.
    let (_tmp, dir) = temp();
    let err = dir
        .write(&recorded(), WriteMode::Create, &rules(), &[])
        .expect_err("refused");
    let text = err.to_string();
    assert!(matches!(err, MacroError::LiteralSecret { .. }), "{text}");
    assert!(!text.contains(MARKER), "{text}");
    assert!(text.contains("step 1"), "{text}");
    assert!(text.contains("session_secrets"), "{text}");
    assert!(!dir.dir().exists() || fs::read_dir(dir.dir()).expect("list").next().is_none());
}

#[test]
fn a_literal_authorization_is_refused_on_load() {
    let (_tmp, dir) = temp();
    fs::create_dir(dir.dir()).expect("dir");
    let file = CHECKOUT.replace("Bearer {{secret:alice.token}}", &format!("Bearer {MARKER}"));
    fs::write(dir.path_of("checkout").expect("path"), &file).expect("write");
    let err = dir.load("checkout", &rules()).expect_err("refused");
    let text = err.to_string();
    match &err {
        MacroError::LiteralSecret { site, .. } => {
            assert_eq!(site.step, Some(3));
            assert_eq!(site.field, "header Authorization");
        }
        other => panic!("{other:?}"),
    }
    assert!(!text.contains(MARKER), "{text}");
    assert!(text.contains("{{secret:<session>.<name>}}"), "{text}");
    // A bare credential with no scheme word too.
    let file = CHECKOUT.replace("Bearer {{secret:alice.token}}", "abcdef123456");
    assert!(matches!(
        load_text(&file),
        Err(MacroError::LiteralSecret { .. })
    ));
}

/// bn-14k3 (th-2j54c8), bn-2i78q: a credential a URL parser reads in a macro
/// URL is refused, as written or decoded once (a server decodes a path or a
/// query once): a password, an IPv6 host, a port after the host, and a user
/// name alone in the URL's own authority.
#[test]
fn a_macro_url_with_a_credential_is_refused() {
    let with = |url: &str| CHECKOUT.replacen("https://shop.test/cart", url, 1);
    for url in [
        "https://alice:hunter2@shop.test/cart",
        "https://alice:hunter2@shop.test:8443/cart",
        "https://alice:hunter2@[::1]:8443/cart",
        "https://alice:hunter2@[2001:db8::1]/cart",
        "https://alice@shop.test/cart",
        "https://alice%3Ahunter2%40shop.test/cart",
        "https://shop.test/r/https:%2F%2Falice%3Ahunter2%40host/x",
        "https://shop.test/r/https%3A%2F%2Falice%3Ahunter2%40host:8443/x",
        "https://shop.test/r/https:%2F%2Falice%3Ahunter2%253Fx%40host/x",
        "https://shop.test/r/https:%2F%2Falice%3A123%252Fhunter2%40host/x",
        "https://shop.test/r/https:%2F%2Falice%3Ahunter2%2520x%40host/x",
        "https://shop.test/r/http://alice:hunter2/ss%40host",
        "https://shop.test/r/http://alice:hunter2@[::1]/x",
        "https://shop.test/r?next=https%3A%2F%2Falice%3Ahunter2%40host",
        "https://shop.test/r?next=https://alice:hunter2@host:8443/x",
        "https://shop.test/r?next=https%3A%2F%2Falice%40host",
    ] {
        match load_text(&with(url)) {
            Err(MacroError::LiteralSecret { .. }) => {}
            other => panic!("{url}: {other:?}"),
        }
    }
}

/// bn-2i78q (th-oq5er3, th-3rtq9u): what no URL parser reads as user
/// information loads, though masking over-masks it: a port before an address
/// in the query, an encoded URL with an address in its path, a `@handle` in a
/// path after a port, an encoded `@` in a path, `mailto:`.
#[test]
fn a_macro_url_with_an_address_and_no_credential_loads() {
    let with = |url: &str| CHECKOUT.replacen("https://shop.test/cart", url, 1);
    for url in [
        // th-oq5er3.
        "https://shop.test:8443/cart?email=a@b.c",
        // th-3rtq9u.
        "https://shop.test/r/https:%2F%2Fhost%2Fusers%2Falice%40example.test",
        "https://shop.test:8443/@user",
        "https://localhost:3000/@user",
        "https://shop.test/r/localhost:3000/@user",
        "https://shop.test:8443/u/%40handle",
        "https://shop.test/users/alice%40example.test/cart",
        "https://shop.test/cart?email=a@b.c",
        "https://shop.test:8443/cart?email=a%40b.c&at=12:30",
        "https://shop.test/contact?to=mailto:a@b.c",
        "https://shop.test/contact?to=mailto%3Aa%40b.c",
        "https://[::1]:8443/@user",
        "https://shop.test:8443/r?next=https%3A%2F%2Fhost%2F%40user",
    ] {
        load_text(&with(url)).unwrap_or_else(|e| panic!("{url}: {e:?}"));
    }
}

/// bn-2i78q: the same reading in a body, a header and a substitution: a URL
/// with a port beside an address loads, a password in a `scheme://`
/// authority is refused.
#[test]
fn a_body_header_or_substitution_is_judged_by_the_parsed_reading() {
    const BODY: &str = r#"{"item": 7, "qty": 1, "csrf": "{{csrf}}"}"#;
    let body = |b: &str| CHECKOUT.replacen(BODY, b, 1);
    let header = |v: &str| {
        CHECKOUT.replacen(
            r#"["Content-Type", "application/json"],
]"#,
            &format!(
                r#"["Content-Type", "application/json"],
    ["X-Callback", "{v}"],
]"#
            ),
            1,
        )
    };
    let substitute = |v: &str| {
        CHECKOUT.replacen(
            "at = \"header:X-Nonce\"\nvalue = \"{{nonce}}\"",
            &format!("at = \"header:X-Nonce\"\nvalue = \"{v}\""),
            1,
        )
    };
    for (what, text) in [
        (
            "body",
            body(r#"{"cb": "https://shop.test:8443", "email": "a@b.c", "at": "12:30"}"#),
        ),
        (
            "body",
            body(r#"{"cb":"https://shop.test:8443","email":"a@b.c","at":"12:30"}"#),
        ),
        (
            "body",
            body(r#"{"to": "mailto:a@b.c", "u": "localhost:3000/@user"}"#),
        ),
        ("header", header("https://shop.test:8443/cart?email=a@b.c")),
        ("header", header("localhost:3000/@user")),
        ("substitute", substitute("https://shop.test:8443/@user")),
    ] {
        assert_ne!(text, CHECKOUT, "{what}: the fixture changed");
        load_text(&text).unwrap_or_else(|e| panic!("{what}: {text}: {e:?}"));
    }
    for (what, text) in [
        ("body", body(r#"{"dsn": "postgres://u:hunter2@db/x"}"#)),
        ("body", body(r#"{"cb": "https%3A%2F%2Fu%3Ahunter2%40h"}"#)),
        ("header", header("https://u:hunter2@shop.test:8443/x")),
        ("substitute", substitute("https://u:hunter2@[::1]/x")),
    ] {
        assert_ne!(text, CHECKOUT, "{what}: the fixture changed");
        match load_text(&text) {
            Err(MacroError::LiteralSecret { .. }) => {}
            other => panic!("{what}: {text}: {other:?}"),
        }
    }
}

/// th-dyzz6c: a scheme-relative authority (`//` or `\\` and no scheme) holds
/// a credential a browser or server reads against its page: refused raw and
/// encoded once in a JSON callback, a header, a query value, a form value, a
/// substitution, an extract expression and markup text.
#[test]
fn a_scheme_relative_credential_is_refused_everywhere() {
    for (what, text) in scheme_relative_credentials() {
        assert_ne!(text, CHECKOUT, "{what}: the fixture changed");
        match load_text(&text) {
            Err(MacroError::LiteralSecret { .. }) => {}
            other => panic!("{what}: {text}: {other:?}"),
        }
    }
    // With no user information, a scheme-relative URL loads.
    for (what, text) in [
        (
            "json callback",
            CHECKOUT.replacen(
                CHECKOUT_BODY,
                r#"{"csrf":"{{csrf}}","callback":"//host.test:8443/u/@me"}"#,
                1,
            ),
        ),
        (
            "query value",
            CHECKOUT.replacen(
                "https://shop.test/cart",
                "https://shop.test/cart?cb=//host.test/u/@me",
                1,
            ),
        ),
    ] {
        assert_ne!(text, CHECKOUT, "{what}: the fixture changed");
        load_text(&text).unwrap_or_else(|e| panic!("{what}: {text}: {e:?}"));
    }
}

/// The JSON body of [`CHECKOUT`]'s second step.
const CHECKOUT_BODY: &str = r#"{"item": 7, "qty": 1, "csrf": "{{csrf}}"}"#;

/// The reproducers of th-dyzz6c: [`CHECKOUT`] with a scheme-relative
/// credential in one place, named.
fn scheme_relative_credentials() -> Vec<(&'static str, String)> {
    const BODY: &str = CHECKOUT_BODY;
    const JSON_TYPE: &str = r#"["Content-Type", "application/json"],
]"#;
    vec![
        (
            "json callback",
            CHECKOUT.replacen(
                BODY,
                r#"{"item":7,"qty":1,"csrf":"{{csrf}}","callback":"//alice:hunter2@host.test/path"}"#,
                1,
            ),
        ),
        (
            "json callback, encoded",
            CHECKOUT.replacen(
                BODY,
                r#"{"item":7,"csrf":"{{csrf}}","callback":"%2F%2Falice%3Ahunter2%40host.test"}"#,
                1,
            ),
        ),
        (
            "json callback, backslashes",
            CHECKOUT.replacen(
                BODY,
                r#"{"item":7,"csrf":"{{csrf}}","callback":"\\\\alice:hunter2@host.test"}"#,
                1,
            ),
        ),
        (
            "header",
            CHECKOUT.replacen(
                JSON_TYPE,
                r#"["Content-Type", "application/json"],
    ["X-Callback", "//alice:hunter2@host.test/path"],
]"#,
                1,
            ),
        ),
        (
            "query value",
            CHECKOUT.replacen(
                "https://shop.test/cart",
                "https://shop.test/cart?cb=//alice:hunter2@host.test",
                1,
            ),
        ),
        (
            "query value, encoded",
            CHECKOUT.replacen(
                "https://shop.test/cart",
                "https://shop.test/cart?cb=%2F%2Falice%3Ahunter2%40host.test",
                1,
            ),
        ),
        (
            "form value",
            CHECKOUT.replacen(
                "user=alice&password",
                "cb=//alice:hunter2@host.test&user=alice&password",
                1,
            ),
        ),
        (
            "form value, encoded",
            CHECKOUT.replacen(
                "user=alice&password",
                "cb=%2F%2Falice%3Ahunter2%40host.test&user=alice&password",
                1,
            ),
        ),
        (
            "substitution",
            CHECKOUT.replacen(
                "at = \"header:X-Nonce\"\nvalue = \"{{nonce}}\"",
                "at = \"header:X-Nonce\"\nvalue = \"//alice:hunter2@host.test\"",
                1,
            ),
        ),
        (
            "extract expression",
            CHECKOUT.replacen(
                r#"expr = 'nonce="([0-9a-f]+)"'"#,
                "expr = '//alice:hunter2@host.test'",
                1,
            ),
        ),
        (
            "markup text",
            CHECKOUT.replacen(BODY, "<p>{{csrf}} //alice:hunter2@host.test</p>", 1).replacen(
                JSON_TYPE,
                r#"["Content-Type", "text/html"],
]"#,
                1,
            ),
        ),
    ]
}

#[test]
fn other_literal_values_are_refused_on_load() {
    let cases = [
        // A cookie value.
        (
            "sid={{sid}}; theme={{session.cookie.theme}}",
            "sid={{sid}}; theme=dark",
            "header Cookie cookie theme",
        ),
        // A sensitive form field.
        (
            "password={{secret:alice.password}}",
            "password=hunter22",
            "body field password",
        ),
        // A sensitive JSON key.
        (
            r#""csrf": "{{csrf}}""#,
            r#""csrf": "f00dfeed""#,
            "body field csrf",
        ),
        // A sensitive query parameter.
        (
            "?sig={{sig}}",
            "?sig={{sig}}&api_key=abc",
            "url query api_key",
        ),
        // A secret format in a header that is not sensitive by name.
        (
            "[\"Content-Type\", \"application/json\"],",
            "[\"Content-Type\", \"application/json\"],\n    [\"X-Note\", \"AKIAABCDEFGHIJKLMNOP\"],",
            "header X-Note",
        ),
        // A literal value in a sensitive substitution.
        (
            "value = \"{{sid}}\"",
            "value = \"abc123\"",
            "substitute cookie:sid",
        ),
    ];
    for (from, to, field) in cases {
        let text = CHECKOUT.replacen(from, to, 1);
        assert_ne!(text, CHECKOUT, "{from}");
        match load_text(&text) {
            Err(MacroError::LiteralSecret { site, .. }) => assert_eq!(site.field, field, "{to}"),
            other => panic!("{to}: {other:?}"),
        }
    }
    // A reference in an unquoted JSON position is not a literal.
    let text = CHECKOUT.replacen(r#""csrf": "{{csrf}}""#, r#""csrf": {{csrf}}"#, 1);
    load_text(&text).expect("a reference is not a literal");
}

#[test]
fn editing_one_byte_clears_verified() {
    let mac = load_text(CHECKOUT).expect("loads").mac;
    let mut verified = mac.clone();
    verified.verified = Some(verified_now(&mac, datetime!(2026-11-21 10:00 UTC)).expect("digest"));
    let (_tmp, dir) = temp();
    dir.write(&verified, WriteMode::Create, &rules(), &[])
        .expect("writes");
    let file = dir.path_of("checkout").expect("path");
    let back = dir.load("checkout", &rules()).expect("reads");
    assert_eq!(back.mac.verified, verified.verified);
    assert!(!back.verified_cleared);

    // One byte of what the macro sends changes: unverified.
    let text = fs::read_to_string(&file).expect("text");
    let edited = text.replacen("qty\\\": 1", "qty\\\": 2", 1);
    let edited = if edited == text {
        text.replacen("\"qty\": 1", "\"qty\": 2", 1)
    } else {
        edited
    };
    assert_ne!(edited, text);
    assert_eq!(edited.len(), text.len());
    fs::write(&file, &edited).expect("edit");
    let back = dir.load("checkout", &rules()).expect("reads");
    assert_eq!(back.mac.verified, None);
    assert!(back.verified_cleared);

    // A comment is not part of the digest.
    let commented = format!("# reviewed\n{text}");
    fs::write(&file, commented).expect("edit");
    let back = dir.load("checkout", &rules()).expect("reads");
    assert!(back.mac.verified.is_some());

    // Writing a macro whose digest does not match drops the claim.
    let mut changed = verified;
    changed.steps[0].state_changing = false;
    let written = dir
        .write(&changed, WriteMode::Replace, &rules(), &[])
        .expect("writes");
    assert_eq!(written.verified, None);
}

#[test]
fn links_and_special_files_are_refused() {
    let (tmp, dir) = temp();
    fs::create_dir(dir.dir()).expect("dir");
    let outside = tmp.path().join("outside.toml");
    fs::write(&outside, CHECKOUT).expect("write");
    std::os::unix::fs::symlink(&outside, dir.path_of("linked").expect("path")).expect("link");
    assert!(matches!(
        dir.load("linked", &rules()),
        Err(MacroError::Link { .. })
    ));
    fs::create_dir(dir.path_of("adir").expect("path")).expect("dir");
    assert!(matches!(
        dir.load("adir", &rules()),
        Err(MacroError::NotRegular { .. })
    ));
    rustix::fs::mknodat(
        rustix::fs::CWD,
        dir.path_of("fifo").expect("path"),
        rustix::fs::FileType::Fifo,
        rustix::fs::Mode::RUSR | rustix::fs::Mode::WUSR,
        0,
    )
    .expect("fifo");
    assert!(matches!(
        dir.load("fifo", &rules()),
        Err(MacroError::NotRegular { .. })
    ));
    // The listing reports each; it reads nothing through a link.
    let listed = dir.list(&rules()).expect("lists");
    let names: Vec<_> = listed.iter().map(|l| l.name.as_str()).collect();
    assert_eq!(names, vec!["adir", "fifo", "linked"]);
    assert!(listed.iter().all(|l| l.result.is_err()));
    // Removing the link removes the link, not what it points at.
    dir.remove("linked").expect("removes");
    assert!(outside.exists());

    // A macros directory that is a link is refused.
    let (tmp2, _) = temp();
    let real = tmp2.path().join("real");
    fs::create_dir(&real).expect("dir");
    fs::write(real.join("checkout.toml"), CHECKOUT).expect("write");
    let linked_dir = MacroDir::new(tmp2.path().join("macros"));
    std::os::unix::fs::symlink(&real, linked_dir.dir()).expect("link");
    assert!(matches!(
        linked_dir.load("checkout", &rules()),
        Err(MacroError::Link { .. })
    ));
    assert!(matches!(
        linked_dir.list(&rules()),
        Err(MacroError::Link { .. })
    ));
}

#[test]
fn size_and_names_are_bounded() {
    let (_tmp, dir) = temp();
    fs::create_dir(dir.dir()).expect("dir");
    let big = format!("{CHECKOUT}\n#{}", "x".repeat(MAX_FILE_BYTES));
    fs::write(dir.path_of("big").expect("path"), big).expect("write");
    assert!(matches!(
        dir.load("big", &rules()),
        Err(MacroError::TooLarge { .. })
    ));
    fs::write(dir.path_of("bin").expect("path"), [0xff, 0xfe]).expect("write");
    assert!(matches!(
        dir.load("bin", &rules()),
        Err(MacroError::NotUtf8 { .. })
    ));
    for bad in ["../x", "a/b", "", ".hidden"] {
        assert!(matches!(
            dir.load(bad, &rules()),
            Err(MacroError::BadName(_))
        ));
    }
    assert!(matches!(
        dir.load("absent", &rules()),
        Err(MacroError::NotFound { .. })
    ));
    assert!(matches!(
        dir.remove("absent"),
        Err(MacroError::NotFound { .. })
    ));
}

#[test]
fn deep_nesting_does_not_overflow() {
    // Within the size bound, as deep as a file can nest.
    let deep = format!("format = {}1{}", "[".repeat(200_000), "]".repeat(200_000));
    assert!(load_text(&deep).is_err());
    let tables = format!(
        "format = 1\nx = {}{}",
        "{a=".repeat(100_000),
        "}".repeat(100_000)
    );
    assert!(load_text(&tables).is_err());
}

#[test]
fn sanitize_leaves_references_alone() {
    let mac = load_text(CHECKOUT).expect("loads").mac;
    assert_eq!(sanitize(&mac, &rules(), &secrets()), mac);
    // A sub value holding a secret value becomes its reference.
    let mut m = mac;
    m.steps[3].substitute.push(Sub {
        at: SubAt::parse("form:pw").expect("at"),
        value: Template::literal(&format!("{MARKER}5")),
    });
    let clean = sanitize(&m, &rules(), &secrets());
    let refs: Vec<_> = clean.steps[3].substitute[2]
        .value
        .references()
        .cloned()
        .collect();
    assert_eq!(
        refs,
        vec![Reference::Secret {
            session: "alice".into(),
            name: "password".into()
        }]
    );
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    #[test]
    fn parse_never_panics(text in "\\PC{0,400}") {
        let _ = load_text(&text);
    }

    /// Every one-byte change of a verified file: refused, or loaded
    /// unverified, or loaded verified only when the macro is the same.
    #[test]
    fn any_one_byte_edit_is_caught(at in 0..2000_usize, byte in 0x20_u8..0x7f) {
        let mac = load_text(CHECKOUT).expect("loads").mac;
        let mut verified = mac.clone();
        verified.verified = Some(verified_now(&mac, datetime!(2026-11-21 10:00 UTC)).expect("digest"));
        let text = to_file_text(&verified).expect("text");
        let mut bytes = text.into_bytes();
        let at = at % bytes.len();
        prop_assume!(bytes[at] != byte);
        bytes[at] = byte;
        let Ok(edited) = String::from_utf8(bytes) else { return Ok(()) };
        if let Ok(loaded) = load_text(&edited)
            && loaded.mac.verified.is_some()
        {
            let mut same = loaded.mac;
            same.verified = None;
            prop_assert_eq!(same, mac);
        }
    }

    /// Mutated copies of a real file never panic the loader.
    #[test]
    fn mutated_files_never_panic(edits in proptest::collection::vec((0..2000_usize, any::<u8>()), 1..8)) {
        let mut bytes = CHECKOUT.as_bytes().to_vec();
        for (at, b) in edits {
            let at = at % bytes.len();
            bytes[at] = b;
        }
        if let Ok(text) = String::from_utf8(bytes) {
            let _ = load_text(&text);
        }
    }
}

/// bn-oy72: what a macro would store or send is read with each reference
/// as a boundary, raw and decoded up to three times, `+` as a space too. A
/// short value is a hit only as a whole word; one with a byte that is not
/// a letter or digit is always a hit; a long one is a hit anywhere.
#[test]
fn literal_holds_reads_every_literal_byte_a_macro_sends() {
    let one = |url: &str, header: &str, body: &str| {
        Macro::new(
            "m",
            vec![Step {
                state_changing: true,
                compute: None,
                request: StepRequest {
                    http_version: None,
                    method: "POST".into(),
                    url: Template::parse(url).expect("url"),
                    headers: vec![HeaderLine(
                        "X-Note".into(),
                        Template::parse(header).expect("header"),
                    )],
                    body: Some(Body::Text(Template::parse(body).expect("body"))),
                },
                extract: vec![],
                substitute: vec![],
            }],
        )
    };
    let hit = |mac: &Macro, v: &str| literal_holds(mac, &[v.as_bytes()], &[]);
    for (url, header, body) in [
        ("https://a.test/login/Zq", "x", "a=b"),
        ("https://a.test/login/%2FZq", "x", "a=b"),
        ("https://a.test/login/x%252FZq", "x", "a=b"),
        ("https://a.test/login?n=a+Zq", "x", "a=b"),
        ("https://a.test/login", "note Zq", "a=b"),
        (
            "https://a.test/login",
            "x",
            "password={{secret:s.pw}}&note=Zq",
        ),
        (
            "https://a.test/login",
            "x",
            r#"{"pw":"{{secret:s.pw}}","note":"Zq"}"#,
        ),
        ("https://a.test/login", "x", "a={{secret:s.pw}}Zq"),
    ] {
        assert!(hit(&one(url, header, body), "Zq"), "{url} {header} {body}");
    }
    for (url, header, body) in [
        ("https://a.test/login/Zqx", "x", "a=b"),
        ("https://a.test/xZq/en", "x", "password={{secret:s.pw}}"),
        ("https://a.test/login", "{{secret:s.Zq}}", "a=b"),
    ] {
        assert!(!hit(&one(url, header, body), "Zq"), "{url} {header} {body}");
    }
    // A literal `{{` is read as sent, not as `{{open}}`.
    let braces = one("https://a.test/login/a{{open}}b", "x", "a=b");
    assert!(hit(&braces, "a{{b"));
    // Long: anywhere, raw or decoded.
    let long = one("https://a.test/p/xs3cret%2Dpwy", "x", "a=b");
    assert!(hit(&long, "s3cret-pw"));
    // A short value that holds a separator cannot be told apart.
    assert!(hit(&one("https://a.test/", "x", "a=b"), "a-"));
    assert!(!literal_holds(
        &one("https://a.test/", "x", "a=b"),
        &[b""],
        &[]
    ));
}

/// A one-step macro for the exempt-name tests. A body that starts with `{`
/// is sent as `application/json`, any other as a form.
fn post(url: &str, header: &str, body: Option<&str>) -> Macro {
    let ct = match body {
        Some(b) if b.trim_start().starts_with('{') => "application/json",
        Some(_) => "application/x-www-form-urlencoded",
        None => "text/plain",
    };
    post_typed(url, header, body, &[ct])
}

/// [`post`] with the `Content-Type` headers given (none, one or several).
fn post_typed(url: &str, header: &str, body: Option<&str>, content_types: &[&str]) -> Macro {
    let mut headers = vec![HeaderLine(
        "X-Note".into(),
        Template::parse(header).expect("header"),
    )];
    for ct in content_types {
        headers.push(HeaderLine(
            "Content-Type".into(),
            Template::parse(ct).expect("content type"),
        ));
    }
    Macro::new(
        "m",
        vec![Step {
            state_changing: true,
            compute: None,
            request: StepRequest {
                http_version: None,
                method: "POST".into(),
                url: Template::parse(url).expect("url"),
                headers,
                body: body.map(|b| Body::Text(Template::parse(b).expect("body"))),
            },
            extract: vec![],
            substitute: vec![],
        }],
    )
}

/// bn-39fr review: a body name is exempt only for the media type that gives
/// it that meaning, read from the step's one `Content-Type`.
#[test]
fn a_body_name_is_exempt_only_under_the_content_type_that_reads_it() {
    let hit = |mac: &Macro| literal_holds(mac, &[b"password".as_slice()], &password_secret());
    let url = "https://a.test/dvwa/login.php";
    let form = format!("username=admin&password={REF}&Login=Login");
    let json = format!(r#"{{"user":"a","password":"{REF}"}}"#);
    let form_ct = "application/x-www-form-urlencoded";
    let held = |body: &str, cts: &[&str]| hit(&post_typed(url, "x", Some(body), cts));
    // Accepted.
    assert!(!held(&form, &[form_ct]));
    assert!(!held(
        &form,
        &["Application/X-WWW-Form-Urlencoded; charset=UTF-8"]
    ));
    assert!(!held(&json, &["application/json"]));
    assert!(!held(&json, &["application/json; charset=utf-8"]));
    assert!(!held(&json, &["application/vnd.api+json"]));
    // Refused: no type, text/plain, the other type, many, odd.
    assert!(held(&form, &[]));
    assert!(held(&form, &["text/plain"]));
    assert!(held(&form, &["application/json"]));
    assert!(held(&json, &[form_ct]));
    assert!(held(&json, &[]));
    assert!(held(&json, &["text/plain"]));
    assert!(held(&form, &[form_ct, form_ct]));
    assert!(held(&form, &[form_ct, "text/plain"]));
    assert!(held(&json, &["application/json", "application/json"]));
    assert!(held(&form, &["multipart/form-data; boundary=x"]));
    assert!(held(&form, &["application/x-www-form-urlencoded-x"]));
    assert!(held(&form, &["{{secret:s.password}}"]));
    assert!(held(&json, &["application/+json"]));
    for bad in [
        "application/foo/bar+json",
        "text/plain,application/vnd+json",
        "application/ json",
        "application/json;",
        "application/json; charset",
        "application/json; charset=",
        "application/json charset=utf-8",
        "",
        "application",
        "/json",
        "application/",
        "application/json; =utf-8",
        "application/json; charset=\"utf-8",
        "application/json, text/plain",
    ] {
        assert!(held(&json, &[bad]), "{bad:?}");
    }
    assert!(!held(&json, &["application/json; charset=\"utf-8\""]));
    assert!(!held(&json, &["APPLICATION/VND.API+JSON ; Charset=UTF-8"]));
    assert!(!held(
        &form,
        &["application/x-www-form-urlencoded;charset=utf-8"]
    ));
    // A query name does not depend on the body type.
    let query = post_typed(&format!("{url}?password={REF}"), "x", None, &[]);
    assert!(!hit(&query));
    // `sanitize` reads the body the same way: with no type the field name is
    // not exempt, so it is rewritten and nothing in clear is written.
    let untyped = post_typed(url, "x", Some(&form), &[]);
    let clean = sanitize(&untyped, &Redactor::standard(), &password_secret());
    assert!(!literal_holds(
        &clean,
        &[b"password".as_slice()],
        &password_secret()
    ));
    assert_ne!(clean, untyped);
}

/// The stored secret `s.password`, whose value is the word `password`.
fn password_secret() -> Vec<SecretValue> {
    vec![SecretValue {
        session: "s".into(),
        name: "password".into(),
        value: b"password".to_vec(),
    }]
}

const REF: &str = "{{secret:s.password}}";

/// bn-39fr: a password that is also the name of the field that carries it
/// (DVWA: admin / `password`) is not held by a macro that names the field
/// and sends the value by reference. Judged by the macro's structure: the
/// name of a pair or member whose value is exactly one secret reference is
/// the only exempt place. Every other copy is held and the write refuses it.
#[test]
#[allow(clippy::too_many_lines, reason = "one table of leaks, read three ways")]
fn a_password_that_names_its_field_is_held_only_where_it_is_sent() {
    let hit = |mac: &Macro| literal_holds(mac, &[b"password".as_slice()], &password_secret());
    let form = format!("username=admin&password={REF}&Login=Login");
    let ok_url = "https://a.test/dvwa/login.php";
    // Accepted: the DVWA shape, in a body, a query and a JSON member.
    assert!(!hit(&post(ok_url, "x", Some(&form))));
    assert!(!hit(&post(&format!("{ok_url}?password={REF}"), "x", None)));
    let json = format!(r#"{{"email":"a","password":"{REF}"}}"#);
    assert!(!hit(&post(ok_url, "x", Some(&json))));
    // Refused: the word anywhere else.
    let leaks: Vec<(String, String, Option<String>)> = vec![
        // a path segment, with and without a trailing `=`
        (
            format!("https://a.test/leak/password=?password={REF}"),
            "x".into(),
            None,
        ),
        (
            "https://a.test/leak/password=".to_owned(),
            "x".into(),
            Some(form.clone()),
        ),
        (
            "https://a.test/password".into(),
            "x".into(),
            Some(form.clone()),
        ),
        // a value, also `note=password=`
        (
            ok_url.into(),
            "x".into(),
            Some(format!("password={REF}&note=password=")),
        ),
        (
            ok_url.into(),
            "x".into(),
            Some(format!("password={REF}&note=password")),
        ),
        // a literal-valued key
        (format!("{ok_url}?password=password"), "x".into(), None),
        (ok_url.into(), "x".into(), Some("password=password".into())),
        (
            ok_url.into(),
            "x".into(),
            Some(format!("password=password&password={REF}")),
        ),
        // a header
        (ok_url.into(), "password=".into(), Some(form.clone())),
        (ok_url.into(), "password".into(), Some(form.clone())),
        // JSON: a literal member value, a literal-valued key
        (
            ok_url.into(),
            "x".into(),
            Some(format!(r#"{{"password":"{REF}","memo":"password"}}"#)),
        ),
        (
            ok_url.into(),
            "x".into(),
            Some(format!(
                r#"{{"password":"{REF}","password2":{{"password":"password"}}}}"#
            )),
        ),
        // a body the parsers do not read: nothing is exempt
        (
            ok_url.into(),
            "x".into(),
            Some(format!("password={REF}&password")),
        ),
        (
            ok_url.into(),
            "x".into(),
            Some(format!(r#"{{"password":"{REF}""#)),
        ),
        (
            ok_url.into(),
            "x".into(),
            Some(format!(r#"{{"password":"{REF}"}} password"#)),
        ),
    ];
    for (url, header, body) in &leaks {
        assert!(
            hit(&post(url, header, body.as_deref())),
            "{url} {header} {body:?}"
        );
    }
    // The text check and the write agree.
    let secret = |v: &str| {
        vec![SecretValue {
            session: "s".into(),
            name: "password".into(),
            value: v.as_bytes().to_vec(),
        }]
    };
    let good = post(ok_url, "x", Some(&form));
    let text = to_file_text(&good).expect("text");
    assert!(!macro_text_holds(&good, &text, &secret("password")));
    for (url, header, body) in &leaks {
        let bad = post(url, header, body.as_deref());
        let text = to_file_text(&bad).expect("text");
        assert!(
            macro_text_holds(&bad, &text, &secret("password")),
            "{url} {header} {body:?}"
        );
    }
    // `sanitize` rewrites every copy that is not the field name.
    let mixed = post(
        "https://a.test/leak/password",
        "x",
        Some(&format!("password={REF}&note=password")),
    );
    let clean = sanitize(&mixed, &rules(), &secret("password"));
    assert!(!hit(&clean));
    assert!(
        literal_forms(&mask_exempt(&clean, b"password", &password_secret()))
            .iter()
            .all(|f| !f.windows(8).any(|w| w == b"password")),
        "{clean:?}"
    );
    let Some(Body::Text(t)) = &clean.steps[0].request.body else {
        panic!("body");
    };
    assert!(t.to_string().starts_with("password="), "{t}");
}

proptest! {
    /// bn-39fr invariant: for macros built from parts that hold the value
    /// at random places, the value is held exactly when some part outside
    /// an exempt name span holds it, and a macro that passes `sanitize`
    /// holds it nowhere but at exempt names.
    #[test]
    fn the_value_survives_only_at_exempt_name_spans(
        path in prop_oneof![Just("/a"), Just("/password"), Just("/x/password=")],
        header in prop_oneof![Just("n"), Just("password"), Just("password=")],
        pairs in proptest::collection::vec(
            (
                prop_oneof![Just("password"), Just("note"), Just("a")],
                prop_oneof![Just("{{secret:s.password}}"), Just("password"), Just("v"), Just("password=")],
            ),
            0..4,
        ),
        json in any::<bool>(),
    ) {
        let url = format!("https://a.test{path}");
        let body = if json {
            let members: Vec<String> = pairs
                .iter()
                .map(|(k, v)| {
                    let v = v.replace('=', "");
                    format!(r#""{k}":"{v}""#)
                })
                .collect();
            format!("{{{}}}", members.join(","))
        } else {
            pairs.iter().map(|(k, v)| format!("{k}={v}")).collect::<Vec<_>>().join("&")
        };
        let mac = post(&url, header, Some(&body));
        // The oracle: held when the path or header holds the word, or any
        // pair other than `password=<one reference>` does.
        let word = |t: &str| t.contains("password");
        let pair_leaks = pairs.iter().any(|(k, v)| {
            let v = if json { v.replace('=', "") } else { (*v).to_owned() };
            let exempt = *k == "password" && v == REF;
            let held = word(k) || word(&v.replace(REF, ""));
            if exempt { false } else { held }
        });
        let expect = word(path) || word(header) || pair_leaks;
        let got = literal_holds(&mac, &[b"password".as_slice()], &password_secret());
        prop_assert_eq!(got, expect, "{} | {} | {}", url, header, body);
        // After `sanitize`, no copy is left outside an exempt name.
        let secret = vec![SecretValue {
            session: "s".into(),
            name: "password".into(),
            value: b"password".to_vec(),
        }];
        let clean = sanitize(&mac, &rules(), &secret);
        prop_assert!(
            !literal_holds(&clean, &[b"password".as_slice()], &password_secret()),
            "{:?}",
            clean
        );
    }
}

/// bn-39fr review: only a reference to a secret that holds this value makes a
/// name exempt. A variable, a session cookie or header, a secret that holds
/// another value, in a form, a query or a JSON member, gives none.
#[test]
fn only_a_reference_to_the_secret_that_holds_the_value_makes_a_name_exempt() {
    let secrets = vec![
        SecretValue {
            session: "s".into(),
            name: "password".into(),
            value: b"hunter2".to_vec(),
        },
        SecretValue {
            session: "s".into(),
            name: "other".into(),
            value: b"unrelated".to_vec(),
        },
    ];
    let hit = |mac: &Macro| literal_holds(mac, &[b"hunter2".as_slice()], &secrets);
    let ok_url = "https://a.test/login";
    // The one exemption: a reference to the secret that holds `hunter2`.
    let own = "{{secret:s.password}}";
    assert!(!hit(&post(ok_url, "x", Some(&format!("hunter2={own}")))));
    assert!(!hit(&post(&format!("{ok_url}?hunter2={own}"), "x", None)));
    assert!(!hit(&post(
        ok_url,
        "x",
        Some(&format!(r#"{{"hunter2":"{own}"}}"#))
    )));
    // Every other kind of reference, and a secret that holds another value.
    for other in [
        "{{x}}",
        "{{session.cookie.sid}}",
        "{{session.header.X-Token}}",
        "{{secret:s.other}}",
        "{{secret:t.password}}",
        "{{secret:s.missing}}",
    ] {
        for mac in [
            post(ok_url, "x", Some(&format!("hunter2={other}"))),
            post(&format!("{ok_url}?hunter2={other}"), "x", None),
            post(ok_url, "x", Some(&format!(r#"{{"hunter2":"{other}"}}"#))),
        ] {
            assert!(hit(&mac), "{other}: {mac:?}");
            let text = to_file_text(&mac).expect("text");
            assert!(macro_text_holds(&mac, &text, &secrets), "{other}");
            // `sanitize` rewrites the name, since it is a copy of the value.
            let clean = sanitize(&mac, &rules(), &secrets);
            assert!(!hit(&clean), "{other}: {clean:?}");
        }
    }
}

/// bn-oy72: the disclosure gate reads every decoded form, whole and by
/// piece, both ways.
#[test]
fn disclosure_safe_reads_every_form_and_piece_both_ways() {
    use super::disclosure_safe;
    let secrets: [&[u8]; 2] = [b"hunter2", b"testbed-bearer-alice-1"];
    for clean in [
        "/app/account",
        "GET",
        "POST",
        "https://app.example.com",
        "flow-4",
    ] {
        assert!(disclosure_safe(clean.as_bytes(), &secrets), "{clean}");
    }
    for leak in [
        "/account/hunter2",
        "/account/%68unter2",
        "/account/%2568unter2",
        "/account/%252568unter2",
        "/account/x%252F%2568unter2",
        "/a?x=hunter2&y=1",
        "hunter2",
        "hunter2x",
        // The other way: a piece a secret holds.
        "/app/api/bearer/me",
        "alice",
        "unter",
        "/x;bearer",
        "/x,alice",
    ] {
        assert!(!disclosure_safe(leak.as_bytes(), &secrets), "{leak}");
    }
    // A piece with no letter or digit discloses nothing.
    assert!(disclosure_safe(b"/-/", &[b"a-b-c-d".as_slice()]));
}

/// bn-26rd (reviews th-2t3jee, th-1w24fk): the literal check reads a body as
/// the redactor does, so a secret in an XML element (masked with the
/// element's content since bn-2k90) and a body in another encoding are
/// literals, not "nothing to hide". The XML and HTML cases in full are in
/// `export/tests/redaction.rs` (`markup`).
#[test]
fn xml_and_wide_text_bodies_are_literals_to_the_macro_check() {
    use base64::Engine as _;
    let step = |content_type: &str, body: &[u8]| {
        format!(
            "format = 1\n\n[[steps]]\nstate_changing = true\n\n[steps.request]\nmethod = \"POST\"\nurl = \"https://shop.test/x\"\nheaders = [[\"Content-Type\", \"{content_type}\"]]\nbody = {{ base64 = \"{}\" }}\n",
            base64::engine::general_purpose::STANDARD.encode(body)
        )
    };
    let wide: Vec<u8> = "password=hunter22"
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
    for (ct, body) in [
        (
            "text/xml",
            b"<a><password><v>hunter22</v></password></a>".to_vec(),
        ),
        ("text/xml", b"<password value=\\\"hunter22\\\"/>".to_vec()),
        ("text/plain; charset=utf-16le", wide.clone()),
        ("text/plain", wide.clone()),
        ("application/octet-stream", wide),
        ("text/html", b"<a><password>hunter22</password></a>".to_vec()),
        ("text/plain", b"preamble\r\n--B\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\nhunter22\r\n--B--\r\n".to_vec()),
        ("text/plain", b"<a><password><![CDATA[hunter22]]></password></a>".to_vec()),
        ("text/plain", b"--B\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\nhunter22\r\n--B--\r\n".to_vec()),
    ] {
        let err = load_text(&step(ct, &body)).expect_err(ct);
        assert!(
            matches!(err, MacroError::LiteralSecret { .. }),
            "{ct}: {err:?}"
        );
    }
    // A body with nothing to hide still loads.
    // (A text body of no known type is masked whole, so it does not.)
    assert!(load_text(&step("application/x-www-form-urlencoded", b"a=1")).is_ok());
    assert!(load_text(&step("text/plain", b"hello")).is_err());
}
