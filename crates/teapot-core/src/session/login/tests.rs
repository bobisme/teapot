//! Recognition tables: ten login shapes, ten non-logins, hostile inputs and
//! a property that nothing panics.

use std::fmt::Write as _;

use proptest::prelude::*;

use super::*;
use crate::flow::Headers;

const FORM: &str = "application/x-www-form-urlencoded";
const JSON: &str = "application/json";

/// One request and maybe its response, owned.
struct Case {
    method: &'static str,
    target: String,
    content_type: Option<String>,
    cookie: Option<String>,
    body: Vec<u8>,
    response: Option<(u16, Headers, Vec<u8>)>,
}

fn req(method: &'static str, target: &str, content_type: Option<&str>, body: &str) -> Case {
    Case {
        method,
        target: target.to_owned(),
        content_type: content_type.map(str::to_owned),
        cookie: None,
        body: body.as_bytes().to_vec(),
        response: None,
    }
}

impl Case {
    fn answer(mut self, status: u16, headers: &[(&str, &str)], body: &str) -> Self {
        let mut h = Headers::new();
        for (n, v) in headers {
            h.push(n.as_bytes().to_vec(), v.as_bytes().to_vec());
        }
        self.response = Some((status, h, body.as_bytes().to_vec()));
        self
    }

    fn with_cookie(mut self, cookie: &str) -> Self {
        self.cookie = Some(cookie.to_owned());
        self
    }

    fn run(&self) -> Option<Login> {
        let mut headers = Headers::new();
        if let Some(ct) = &self.content_type {
            headers.push(b"content-type".to_vec(), ct.as_bytes().to_vec());
        }
        if let Some(c) = &self.cookie {
            headers.push(b"cookie".to_vec(), c.as_bytes().to_vec());
        }
        let input = Input::new(
            self.method.as_bytes(),
            "https",
            "app.example.test",
            443,
            self.target.as_bytes(),
        )
        .with_headers(&headers)
        .with_body(&self.body);
        let answer = self.response.as_ref().map(|(s, h, b)| Answer {
            status: Some(*s),
            headers: h,
            body: b,
        });
        recognise(&input, answer.as_ref())
    }
}

fn logins() -> Vec<(&'static str, Case)> {
    vec![
        (
            "form: username and password (the testbed's)",
            req(
                "POST",
                "/app/login",
                Some(FORM),
                "username=alice&password=alice-pass-1&csrf_token=csrf-0001&next=%2Fapp%2Faccount",
            )
            .answer(
                302,
                &[("Set-Cookie", "sid=sess-0001; Path=/; HttpOnly")],
                "",
            ),
        ),
        (
            "form: e-mail and password",
            req(
                "POST",
                "/session",
                Some(FORM),
                "email=a%40b.test&password=hunter22",
            ),
        ),
        (
            "JSON: username and password",
            req(
                "POST",
                "/api/login",
                Some(JSON),
                r#"{"username":"alice","password":"s3cret!"}"#,
            ),
        ),
        (
            "JSON: nested user object, passwd",
            req(
                "POST",
                "/api/auth",
                Some(JSON),
                r#"{"user":{"login":"alice","passwd":"x"},"remember":true}"#,
            ),
        ),
        (
            "multipart: user and password parts",
            req(
                "POST",
                "/login",
                Some("multipart/form-data; boundary=XyZ"),
                "--XyZ\r\nContent-Disposition: form-data; name=\"user\"\r\n\r\nalice\r\n--XyZ\r\nContent-Disposition: form-data; name=\"pass\"\r\n\r\npw\r\n--XyZ--\r\n",
            ),
        ),
        (
            "form: a password field alone (an unlock or PIN page)",
            req("POST", "/unlock", Some(FORM), "pin=1234"),
        ),
        (
            "form: Java j_username and j_password",
            req(
                "POST",
                "/j_security_check",
                Some(FORM),
                "j_username=alice&j_password=pw",
            ),
        ),
        (
            "GET with the password in the query",
            req("GET", "/login?user=alice&pwd=secret", None, ""),
        ),
        (
            "JSON one-time code with a bearer token back",
            req(
                "POST",
                "/api/verify",
                Some(JSON),
                r#"{"email":"a@b.test","otp":"123456"}"#,
            )
            .answer(
                200,
                &[("Content-Type", "application/json")],
                r#"{"data":{"access_token":"eyJabc.def.ghi","expires_in":3600}}"#,
            ),
        ),
        (
            "form client credentials with a new session cookie",
            req(
                "POST",
                "/oauth/token",
                Some(FORM),
                "client_id=app&client_secret=abc123&grant_type=client_credentials",
            )
            .answer(200, &[("Set-Cookie", "PHPSESSID=9f8e7d6c; Path=/")], ""),
        ),
    ]
}

fn non_logins() -> Vec<(&'static str, Case)> {
    vec![
        (
            "a search form",
            req("GET", "/search?q=shoes&sort=price_asc", None, ""),
        ),
        (
            "a POST search form",
            req("POST", "/search", Some(FORM), "query=shoes&page=2"),
        ),
        (
            "sign-up without a password (it logs the new user in)",
            req(
                "POST",
                "/signup",
                Some(FORM),
                "name=Alice&email=a%40b.test&csrf_token=csrf-0001",
            )
            .answer(302, &[("Set-Cookie", "sid=sess-0009; Path=/")], ""),
        ),
        (
            "sign-up with a password and its confirmation",
            req(
                "POST",
                "/register",
                Some(FORM),
                "username=alice&password=pw&password_confirmation=pw",
            ),
        ),
        (
            "a password change",
            req(
                "POST",
                "/account/password",
                Some(FORM),
                "old_password=a&new_password=b",
            ),
        ),
        (
            "a profile update with a CSRF token",
            req(
                "POST",
                "/app/profile",
                Some(FORM),
                "display_name=Al&csrf_token=csrf-0002",
            ),
        ),
        (
            "a newsletter sign-up",
            req("POST", "/newsletter", Some(FORM), "email=a%40b.test"),
        ),
        (
            "the login page itself (a GET that sets a first-visit cookie)",
            req("GET", "/app/login", None, "").answer(
                200,
                &[("Set-Cookie", "PHPSESSID=abcdef12; Path=/")],
                "",
            ),
        ),
        (
            "a JSON comment",
            req(
                "POST",
                "/api/comments",
                Some(JSON),
                r#"{"post":7,"text":"nice","passport_photo":false}"#,
            ),
        ),
        (
            "a password-reset request (e-mail only)",
            req(
                "POST",
                "/forgot",
                Some(FORM),
                "email=a%40b.test&authenticity_token=Zx9",
            ),
        ),
    ]
}

#[test]
fn ten_login_shapes_are_recognised() {
    for (what, case) in logins() {
        let login = case
            .run()
            .unwrap_or_else(|| panic!("not recognised: {what}"));
        assert!(!login.signals.is_empty(), "{what}");
    }
}

#[test]
fn ten_non_logins_are_not() {
    for (what, case) in non_logins() {
        assert_eq!(case.run(), None, "recognised: {what}");
    }
}

#[test]
fn the_testbed_login_names_its_fields_and_the_session_cookie() {
    let (_, case) = logins().remove(0);
    let login = case.run().expect("a login");
    assert_eq!(
        login.signals,
        [
            Signal::PasswordField,
            Signal::UserAndPassword,
            Signal::SessionCookie
        ]
    );
    let roles: Vec<(&str, Role)> = login
        .fields
        .iter()
        .map(|f| (f.name.as_str(), f.role))
        .collect();
    assert_eq!(
        roles,
        [
            ("username", Role::User),
            ("password", Role::Password),
            ("csrf_token", Role::AntiForgery),
            ("next", Role::Other)
        ]
    );
    assert_eq!(login.session_cookies, ["sid"]);
    assert!(login.flags.is_empty(), "{:?}", login.flags);
    // Nothing in it is a value.
    let shown = format!("{login:?}");
    for value in ["alice-pass-1", "csrf-0001", "sess-0001", "alice\""] {
        assert!(!shown.contains(value), "{shown}");
    }
}

#[test]
fn a_bearer_token_is_found_by_its_pointer_and_a_get_password_is_flagged() {
    let mut cases = logins();
    let (_, otp) = cases.remove(8);
    let login = otp.run().expect("a login");
    assert_eq!(login.bearer.as_deref(), Some("/data/access_token"));
    assert!(login.signals.contains(&Signal::BearerToken));
    let (_, get) = cases.remove(7);
    let login = get.run().expect("a login");
    assert!(login.has(Flag::CredentialInUrl));
    let (_, nested) = cases.remove(3);
    let login = nested.run().expect("a login");
    let pw = login.with_role(Role::Password).next().expect("password");
    assert_eq!(
        (pw.name.as_str(), pw.leaf.as_str()),
        ("$.user.passwd", "passwd")
    );
}

#[test]
fn roles_follow_the_table() {
    for (name, role) in [
        ("password", Role::Password),
        ("Passwd", Role::Password),
        ("user[password]", Role::Password),
        ("pwd", Role::Password),
        ("PIN", Role::Password),
        // Not a password; still credential-like by correlation's rule.
        ("passport_number", Role::Credential),
        ("username", Role::User),
        ("E-Mail", Role::User),
        ("login", Role::User),
        ("uid", Role::User),
        ("auth_user", Role::Credential),
        ("csrf_token", Role::AntiForgery),
        ("_xsrf", Role::AntiForgery),
        ("authenticity_token", Role::AntiForgery),
        ("otp", Role::Credential),
        ("client_secret", Role::Credential),
        ("session_id", Role::Credential),
        ("next", Role::Other),
        ("remember_me", Role::Other),
        ("", Role::Other),
    ] {
        assert_eq!(role_of(name), role, "{name}");
    }
    assert_eq!(leaf_name(Location::Json, "$.a.b"), "b");
    assert_eq!(leaf_name(Location::Json, "$.items[0]"), "items");
    assert_eq!(leaf_name(Location::Json, r#"$["odd key"]"#), "odd key");
    assert_eq!(leaf_name(Location::Form, "a.b"), "a.b");
}

#[test]
fn a_response_cookie_the_request_already_sent_or_a_deletion_is_not_new() {
    let base = || req("POST", "/api/verify", Some(FORM), "otp=123456");
    // The same value as the request sent: not new.
    let same = base().with_cookie("sid=abc12345; lang=en").answer(
        200,
        &[("Set-Cookie", "sid=abc12345; Path=/")],
        "",
    );
    assert_eq!(same.run(), None);
    // A deletion.
    let gone = base().answer(200, &[("Set-Cookie", "sid=x; Max-Age=0")], "");
    assert_eq!(gone.run(), None);
    // A new value is.
    let new = base().with_cookie("sid=abc12345").answer(
        200,
        &[("Set-Cookie", "sid=zzz99999; Path=/")],
        "",
    );
    assert_eq!(new.run().expect("login").session_cookies, ["sid"]);
    // A tracking cookie is not session-like.
    let tracking = base().answer(200, &[("Set-Cookie", "_ga=GA1.2.3; Path=/")], "");
    assert_eq!(tracking.run(), None);
}

// ---- Hostile inputs ---------------------------------------------------------

#[test]
fn a_one_mebibyte_form_is_read_up_to_the_bound() {
    let mut body = String::from("username=alice&password=pw&");
    body.push_str("pad=");
    body.push_str(&"x".repeat(1024 * 1024));
    let login = req("POST", "/login", Some(FORM), &body)
        .run()
        .expect("a login");
    assert!(login.fields.len() <= shape::MAX_PARAMS);
}

#[test]
fn ten_thousand_fields_are_cut_at_the_parameter_bound_and_flagged() {
    let mut body = String::from("username=alice&password=pw");
    for i in 0..10_000 {
        let _ = write!(body, "&f{i}=v");
    }
    let login = req("POST", "/login", Some(FORM), &body)
        .run()
        .expect("a login");
    assert!(login.fields.len() <= shape::MAX_PARAMS);
    assert!(login.has(Flag::Truncated));
    // A password past the bound is not seen: the login is not recognised
    // from what was never read.
    let mut late = String::new();
    for i in 0..10_000 {
        let _ = write!(late, "f{i}=v&");
    }
    late.push_str("password=pw");
    assert_eq!(req("POST", "/login", Some(FORM), &late).run(), None);
}

#[test]
fn binary_bodies_are_not_logins_and_do_not_panic() {
    let bytes: Vec<u8> = (0..=255u8).cycle().take(64 * 1024).collect();
    let mut case = req("POST", "/upload", Some("application/octet-stream"), "");
    case.body.clone_from(&bytes);
    assert_eq!(case.run(), None);
    // Declared a form but binary: decoded lossily, no password field.
    let mut case = req("POST", "/upload", Some(FORM), "");
    case.body = bytes;
    assert_eq!(case.run(), None);
    // A binary response to a real login: no token, still a login.
    let mut case = req("POST", "/login", Some(FORM), "user=a&password=b");
    case.response = Some((200, Headers::new(), vec![0xff, 0x00, b'{', 0xfe]));
    assert!(case.run().is_some());
}

#[test]
fn duplicate_password_fields_are_one_login_flagged() {
    let login = req(
        "POST",
        "/login",
        Some(FORM),
        "username=alice&password=one&password=two",
    )
    .run()
    .expect("a login");
    assert!(login.has(Flag::DuplicatePassword));
    assert_eq!(login.with_role(Role::Password).count(), 2);
}

#[test]
fn a_password_in_a_get_query_is_recognised_and_flagged() {
    let login = req("GET", "/auth?password=pw", None, "")
        .run()
        .expect("recognised: a credential on the wire");
    assert_eq!(login.signals, [Signal::PasswordField]);
    assert!(login.has(Flag::CredentialInUrl));
}

#[test]
fn a_refused_or_missing_response_is_flagged() {
    let refused = req("POST", "/login", Some(FORM), "user=a&password=b")
        .answer(401, &[], "wrong")
        .run()
        .expect("a login");
    assert!(refused.has(Flag::Refused));
    let none = req("POST", "/login", Some(FORM), "user=a&password=b")
        .run()
        .expect("a login");
    assert!(none.has(Flag::NoResponse));
}

#[test]
fn deep_and_wide_json_responses_are_searched_within_their_bounds() {
    let mut deep = String::new();
    for _ in 0..64 {
        deep.push_str("{\"a\":");
    }
    deep.push_str("{\"token\":\"t0k3n\"}");
    for _ in 0..64 {
        deep.push('}');
    }
    let case = req("POST", "/api", Some(JSON), r#"{"otp":"1"}"#).answer(
        200,
        &[("Content-Type", "application/json")],
        &deep,
    );
    // Deeper than the bound: not found, so not a login.
    assert_eq!(case.run(), None);
    let mut wide = String::from("[");
    for i in 0..10_000 {
        let _ = write!(wide, "{{\"n\":{i}}},");
    }
    wide.push_str("{\"token\":\"late\"}]");
    let case = req("POST", "/api", Some(JSON), r#"{"otp":"1"}"#).answer(
        200,
        &[("Content-Type", "application/json")],
        &wide,
    );
    assert_eq!(case.run(), None, "past the node budget");
}

#[test]
fn a_bearer_header_is_found_by_scheme_and_shape_and_named_by_fingerprint() {
    let with = |value: &str| {
        let mut h = Headers::new();
        h.push(b"Authorization".to_vec(), value.as_bytes().to_vec());
        h
    };
    let h = with("Bearer eyJhbGciOi.abc-def_123");
    assert_eq!(bearer_token(&h), Some(&b"eyJhbGciOi.abc-def_123"[..]));
    let h = with("bearer   testbed-bearer-alice-1  ");
    assert_eq!(bearer_token(&h), Some(&b"testbed-bearer-alice-1"[..]));
    for refused in [
        "Basic YWxpY2U6cGFzcw==",
        "Bearer",
        "Bearer ",
        "Bearer short",
        "Bearer undefined",
        "Bearer two words-here",
        "Bearertoken-without-space",
        "Bearer tok\u{7f}en-123456",
    ] {
        assert_eq!(bearer_token(&with(refused)), None, "{refused}");
    }
    let long = format!("Bearer {}", "a".repeat(MAX_BEARER_TOKEN + 1));
    assert_eq!(bearer_token(&with(&long)), None);
    assert_eq!(bearer_token(&Headers::new()), None);

    // Short, stable, hex, and not the token.
    let print = fingerprint(b"testbed-bearer-alice-1");
    assert_eq!(print.len(), FINGERPRINT_LEN);
    assert!(print.bytes().all(|b| b.is_ascii_hexdigit()), "{print}");
    assert_eq!(print, fingerprint(b"testbed-bearer-alice-1"));
    assert_ne!(print, fingerprint(b"testbed-bearer-alice-2"));
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    #[test]
    fn never_panics_on_any_bytes(
        method in prop::sample::select(vec!["GET", "POST", "PUT", "x y"]),
        target in "[ -~]{0,64}",
        ct in prop::option::of(prop::sample::select(vec![FORM, JSON, "multipart/form-data; boundary=b", "text/plain"])),
        body in prop::collection::vec(any::<u8>(), 0..512),
        cookie in prop::collection::vec(any::<u8>(), 0..64),
        resp in prop::collection::vec(any::<u8>(), 0..512),
    ) {
        let mut headers = Headers::new();
        if let Some(ct) = ct {
            headers.push(b"content-type".to_vec(), ct.as_bytes().to_vec());
        }
        let mut rh = Headers::new();
        rh.push(b"set-cookie".to_vec(), cookie);
        rh.push(b"content-type".to_vec(), b"application/json".to_vec());
        let input = Input::new(method.as_bytes(), "http", "h.test", 80, target.as_bytes())
            .with_headers(&headers)
            .with_body(&body);
        let answer = Answer { status: Some(200), headers: &rh, body: &resp };
        let got = recognise(&input, Some(&answer));
        if let Some(login) = got {
            prop_assert!(!login.signals.is_empty());
            prop_assert!(login.fields.len() <= shape::MAX_PARAMS);
        }
    }
}
