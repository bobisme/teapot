//! bn-3pn5: a field name sent more than once in one request. `form:name`
//! sets the first field of a name and drops the rest, so each occurrence
//! gets its own substitution (`form#2:name`) and every value is sent
//! encoded, not as written in place. Each test builds the step as a replay
//! sends it (`macros::run::build`: rendered, substitutions applied) and
//! checks the bytes of the query and the body.

use super::*;
use crate::macros::run;

/// Resolves each secret to the value the capture stored under its name.
struct Stored<'a>(&'a Capture);

impl teapot_core::macros::Resolve for Stored<'_> {
    fn resolve(&self, reference: &Reference) -> Option<Vec<u8>> {
        match reference {
            Reference::Secret { name, .. } => self
                .0
                .secrets
                .iter()
                .find(|s| &s.name == name)
                .map(|s| s.value.expose_secret().as_bytes().to_vec()),
            Reference::Var(_) => Some(b"var".to_vec()),
            _ => None,
        }
    }
}

/// Step `step` (0-based) as a replay sends it: `(target, body)`.
fn sent(c: &Capture, step: usize) -> (String, String) {
    let built = run::build(
        step,
        &c.mac.steps[step],
        &Stored(c),
        datetime!(2026-11-21 10:00:00 UTC),
    )
    .unwrap_or_else(|e| panic!("step {step} does not build: {e:?}"));
    let target = built.request.line.as_ref().map_or_else(String::new, |l| {
        String::from_utf8_lossy(l.target.as_bytes()).into_owned()
    });
    let body = String::from_utf8_lossy(&built.body.unwrap_or_default()).into_owned();
    (target, body)
}

/// The substitutions of step `step`, as written.
fn subs(c: &Capture, step: usize) -> Vec<&str> {
    c.mac.steps[step]
        .substitute
        .iter()
        .map(|s| s.at.as_str())
        .collect()
}

#[test]
fn the_reviewers_repeated_password_replays_both_values_encoded() {
    // Review th-3c0pv4: the second value was written in place raw
    // (`alice&pass&2`), so the replay refused it as Structural(Form).
    let body = "username=alice&password=alice-pass-1&password=alice%26pass%262";
    let login = lone_login("", &[], FORM, body.as_bytes());
    let c = captures(&[], &login);
    assert_eq!(subs(&c, 0), ["form#1:password", "form#2:password"]);
    let (_, wire) = sent(&c, 0);
    assert_eq!(wire, body);
}

#[test]
fn repeated_form_values_with_reserved_bytes_go_out_encoded() {
    // & % + = and a space, in the first and in the second value. A space
    // recorded as `+` goes out as `%20`: the same value.
    let body = "username=alice&password=p%26q%25r%2Bs%3Dt+u&password=a%26b%25c%2Bd%3De+f";
    let login = lone_login("", &[], FORM, body.as_bytes());
    let c = captures(&[], &login);
    let (_, wire) = sent(&c, 0);
    assert_eq!(
        wire,
        "username=alice&password=p%26q%25r%2Bs%3Dt%20u&password=a%26b%25c%2Bd%3De%20f"
    );
    let stored: Vec<&str> = c.secrets.iter().map(|s| s.value.expose_secret()).collect();
    assert!(stored.contains(&"p&q%r+s=t u"), "{stored:?}");
    assert!(stored.contains(&"a&b%c+d=e f"), "{stored:?}");
}

#[test]
fn a_single_password_keeps_the_plain_substitution() {
    let body = "username=alice&password=a%26b%25c%2Bd%3De+f";
    let login = lone_login("", &[], FORM, body.as_bytes());
    let c = captures(&[], &login);
    assert_eq!(subs(&c, 0), ["form:password"]);
    let (_, wire) = sent(&c, 0);
    assert_eq!(wire, "username=alice&password=a%26b%25c%2Bd%3De%20f");
}

#[test]
fn a_repeated_typed_query_field_replays_each_value_encoded() {
    let login = lone_login(
        "api_key=Qx5Ty8Wv2Np6%26Js4&api_key=Mx7Uv4Aa9B%25p2+Cc%3D5%2B",
        &[],
        FORM,
        b"username=alice&password=alice-pass-1",
    );
    let c = captures(&[], &login);
    assert!(
        subs(&c, 0).contains(&"query#2:api_key"),
        "{:?}",
        subs(&c, 0)
    );
    let (target, wire) = sent(&c, 0);
    assert_eq!(
        target,
        "/app/login?api_key=Qx5Ty8Wv2Np6%26Js4&api_key=Mx7Uv4Aa9B%25p2%20Cc%3D5%2B"
    );
    assert_eq!(wire, "username=alice&password=alice-pass-1");
}

#[test]
fn a_repeated_sensitive_value_nothing_explains_replays_each_value_encoded() {
    // The gap site: a kept page sends `api_key` twice, values no response
    // holds; each is a secret and each is written again encoded.
    let (earlier, login) = site(
        "/form?api_key=Qx5Ty8Wv2Np6Js4Hk1&api_key=Mx7Uv4Aa9Bp2%26Cc5%2B%25",
        "/signin",
        "",
        FORM_BODY,
        &[],
    );
    let c = captures(&earlier, &login);
    assert_eq!(subs(&c, 0), ["query#1:api_key", "query#2:api_key"]);
    let (target, _) = sent(&c, 0);
    assert!(
        target.ends_with("/form?api_key=Qx5Ty8Wv2Np6Js4Hk1&api_key=Mx7Uv4Aa9Bp2%26Cc5%2B%25"),
        "{target}"
    );
}

#[test]
fn a_json_password_with_a_quote_and_a_backslash_replays_escaped() {
    // The JSON site: the secret is written inside a JSON string, so a quote
    // would end it; a `json:` substitution writes it again escaped.
    let body = r#"{"username":"alice","password":"pa\"ss\\w&rd 1"}"#;
    let login = lone_login("", &[], "application/json", body.as_bytes());
    let c = captures(&[], &login);
    assert_eq!(subs(&c, 0), ["json:password"]);
    let (_, wire) = sent(&c, 0);
    assert_eq!(wire, body);
    assert!(c.notes.is_empty(), "{:?}", c.notes);
}

#[test]
fn a_json_body_that_repeats_a_key_is_refused_by_name() {
    // Review cr-21i0w9: `serde_json::Value` keeps the last `password`, so
    // the first was written raw to the macro and checked by nothing.
    for body in [
        r#"{"username":"alice","password":"FIRST-SECRET-123","password":"SECOND-SECRET-456"}"#,
        r#"{"username":"alice","password":"SECOND-SECRET-456","auth":{"otp":"FIRST-SECRET-123","otp":"x"}}"#,
        r#"{"username":"alice","password":"SECOND-SECRET-456","list":[{"k":"FIRST-SECRET-123","k":"y"}]}"#,
    ] {
        let login = lone_login("", &[], "application/json", body.as_bytes());
        match build(&login, &[], options(&[])) {
            Err(CaptureError::Unwritable { part, why, .. }) => {
                assert_eq!(part, "JSON body", "{body}");
                assert!(why.contains("key twice"), "{why}");
                assert!(!why.contains("SECRET"), "{why}");
            }
            Err(other) => panic!("{body}: refused for another reason: {other}"),
            Ok(c) => panic!(
                "{body}: captured:\n{}",
                canonical_toml(&c.mac).unwrap_or_default()
            ),
        }
    }
}

#[test]
fn the_duplicate_key_refusal_follows_the_body_gate() {
    // Review cr-21i0w9 round 2: with no type the gate sniffs JSON, so the
    // body is refused as for a JSON type; sent as a form, the same bytes
    // are a form and the new guard does not judge them (the redirect
    // check's own reading, unchanged since bn-1yqm, still may).
    let body =
        r#"{"username":"alice","password":"FIRST-SECRET-123","password":"SECOND-SECRET-456"}"#;
    let mut untyped = lone_login("", &[], "application/json", body.as_bytes());
    untyped.flow.request.headers.remove_all(b"content-type");
    match build(&untyped, &[], options(&[])) {
        Err(CaptureError::Unwritable { part, why, .. }) => {
            assert_eq!(part, "JSON body");
            assert!(why.contains("key twice"), "{why}");
        }
        Err(other) => panic!("refused for another reason: {other}"),
        Ok(_) => panic!("captured"),
    }
    let form = lone_login("", &[], FORM, body.as_bytes());
    if let Err(CaptureError::Unwritable { why, .. }) = build(&form, &[], options(&[])) {
        assert_ne!(why, DUPLICATE_JSON_KEY);
    }
}

#[test]
fn one_key_in_different_objects_is_no_repeat() {
    // The control: the same key at two places is two paths, each read.
    let body = r#"{"username":"alice","password":"SECOND-SECRET-456","a":{"password":"Kd7Lm3Zx81Qa92"},"b":[{"password":"Np6Js4Hk1Qx5Ty"},{"password":"Wv2Mx7Uv4Aa9Bp"}]}"#;
    let login = lone_login("", &[], "application/json", body.as_bytes());
    let c = captures(&[], &login);
    let (_, wire) = sent(&c, 0);
    assert_eq!(wire, body);
}
