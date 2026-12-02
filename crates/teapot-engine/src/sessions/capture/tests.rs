//! The capture on built flows: the testbed's two-step login, a bearer
//! token, a user name stored as a secret, and no value in the macro file.

use std::net::SocketAddr;

use teapot_core::cookie::Jar;
use teapot_core::flow::{
    Annotations, ConnectionFacts, Destination, Flow, FlowHttpVersion, FlowId, FlowState, Headers,
    HttpVersion, Origin, Provenance, Request, RequestLine, Response, Scheme, StatusLine, Timing,
    WireBytes,
};
use teapot_store::macros::canonical_toml;
use time::macros::datetime;

use super::*;

const LISTENER: &str = "127.0.0.1:8080";

fn headers(list: &[(&str, &str)]) -> Headers {
    let mut h = Headers::new();
    for (n, v) in list {
        h.push(n.as_bytes().to_vec(), v.as_bytes().to_vec());
    }
    h
}

#[allow(
    clippy::too_many_arguments,
    reason = "a flow spelled out in one call: request line, headers, body, then the response's"
)]
fn loaded(
    id: u64,
    method: &str,
    target: &str,
    request_headers: &[(&str, &str)],
    request_body: &str,
    status: u16,
    response_headers: &[(&str, &str)],
    response_body: &str,
) -> Loaded {
    let at = datetime!(2026-11-21 10:00:00 UTC);
    let request = Request {
        line: Some(RequestLine {
            method: method.into(),
            target: target.into(),
            version: HttpVersion::Http11,
        }),
        headers: headers(request_headers),
        body: None,
        trailers: None,
        raw_head: WireBytes::from(&b""[..]),
        anomalies: vec![],
        timing: Timing::starting(at),
    };
    let response = Response {
        line: Some(StatusLine {
            version: HttpVersion::Http11,
            status,
            reason: "".into(),
        }),
        headers: headers(response_headers),
        body: None,
        trailers: None,
        raw_head: "".into(),
        anomalies: vec![],
        timing: Timing::starting(at),
    };
    Loaded {
        flow: Flow {
            http_version: None,
            h2_stream: None,
            id: FlowId(id),
            state: FlowState::Complete,
            origin: Origin::Proxy,
            parent: None,
            provenance: Provenance::Originated,
            destination: Some(Destination {
                scheme: Scheme::Http,
                host: "app.example.test".to_owned(),
                port: 8000,
            }),
            connection: ConnectionFacts {
                listener_addr: LISTENER.parse::<SocketAddr>().ok(),
                ..ConnectionFacts::default()
            },
            request,
            request_sent: None,
            response: Some(response),
            response_sent: None,
            tunnel: None,
            websocket: None,
            error: None,
            annotations: Annotations::default(),
        },
        request_body: request_body.as_bytes().to_vec(),
        request_decoded: false,
        response_body: response_body.as_bytes().to_vec(),
    }
}

const PAGE: &str = r#"<html><body><form method="post" action="/app/login">
<input type="hidden" name="csrf_token" value="csrf-0001-7f3a9c">
<input type="hidden" name="next" value="/app/account">
<input name="username"><input type="password" name="password">
</form></body></html>"#;

/// The testbed's login: a page that hands out a CSRF token, an unrelated
/// page, and the POST.
fn testbed() -> (Vec<Loaded>, Loaded) {
    let page = loaded(
        1,
        "GET",
        "/app/login",
        &[("Host", "app.example.test:8000")],
        "",
        200,
        &[("Content-Type", "text/html")],
        PAGE,
    );
    let other = loaded(
        2,
        "GET",
        "/static/site.css",
        &[("Host", "app.example.test:8000")],
        "",
        200,
        &[("Content-Type", "text/css")],
        "body{}",
    );
    let login = loaded(
        3,
        "POST",
        "/app/login",
        &[
            ("Host", "app.example.test:8000"),
            ("Content-Type", "application/x-www-form-urlencoded"),
        ],
        "csrf_token=csrf-0001-7f3a9c&next=%2Fapp%2Faccount&username=alice&password=alice-pass-1",
        302,
        &[
            ("Location", "/app/account"),
            (
                "Set-Cookie",
                "sid=sess-0001-9b8c7d6e; Path=/; HttpOnly; SameSite=Lax",
            ),
        ],
        "",
    );
    (vec![page, other], login)
}

fn options(secret_fields: &[String]) -> Options<'_> {
    Options {
        session: "alice",
        macro_name: "login-alice",
        secret_fields,
    }
}

#[test]
fn the_testbed_login_becomes_two_steps_with_the_token_read_and_the_password_referred_to() {
    let (earlier, login) = testbed();
    let c = build(&login, &earlier, options(&[])).expect("built");
    assert_eq!(c.steps.len(), 2, "{:?}", c.steps);
    assert_eq!((c.steps[0].flow, c.steps[1].flow), (1, 3));
    assert!(!c.mac.steps[0].state_changing);
    assert!(c.mac.steps[1].state_changing);
    assert_eq!(c.mac.steps[0].extract.len(), 1);
    assert_eq!(c.mac.steps[0].extract[0].name, "csrf_token");
    let secrets: Vec<&str> = c.secrets.iter().map(|s| s.name.as_str()).collect();
    assert_eq!(secrets, ["password"]);
    assert!(c.gaps.is_empty(), "{:?}", c.gaps);
    assert_eq!(c.origin(), "http://app.example.test:8000");
    let refs: Vec<String> = c.mac.steps[1]
        .request
        .body
        .iter()
        .flat_map(|b| match b {
            Body::Text(t) => t.references().map(ToString::to_string).collect::<Vec<_>>(),
            Body::Base64(_) => Vec::new(),
        })
        .collect();
    assert_eq!(refs, ["{{csrf_token}}", "{{secret:alice.password}}"]);
    let text = canonical_toml(&c.mac).expect("toml");
    for value in ["alice-pass-1", "csrf-0001-7f3a9c", "sess-0001-9b8c7d6e"] {
        assert!(!text.contains(value), "{value} in\n{text}");
    }
    assert!(!c.leaks(&c.mac, text.as_bytes()));
    // The user name is not a secret by default.
    assert!(text.contains("username=alice"), "{text}");
    // The jar learns the login's cookie through the jar's rules.
    let mut jar = Jar::default();
    assert_eq!(
        c.learn_into(&mut jar, datetime!(2026-11-21 10:00:01 UTC)),
        1
    );
    assert_eq!(jar.iter().next().map(|c| c.name.as_str()), Some("sid"));
}

#[test]
fn capture_preserves_effective_http10_when_the_protocol_column_is_legacy_null() {
    let (mut earlier, mut login) = testbed();
    for loaded in earlier.iter_mut().chain(std::iter::once(&mut login)) {
        assert_eq!(loaded.flow.http_version, None);
        loaded
            .flow
            .request
            .line
            .as_mut()
            .expect("request line")
            .version = HttpVersion::Http10;
    }

    let captured = build(&login, &earlier, options(&[])).expect("built");
    assert!(
        captured
            .mac
            .steps
            .iter()
            .all(|step| step.request.http_version == Some(FlowHttpVersion::Http1_0))
    );
}

#[test]
fn a_user_name_is_a_secret_when_its_name_is_credential_like_or_named() {
    let (earlier, mut login) = testbed();
    login.request_body =
        b"csrf_token=csrf-0001-7f3a9c&auth_user=alice-the-admin&password=alice-pass-1".to_vec();
    let c = build(&login, &earlier, options(&[])).expect("built");
    let secrets: Vec<(&str, &str)> = c
        .secrets
        .iter()
        .map(|s| (s.name.as_str(), s.info.why.as_str()))
        .collect();
    assert_eq!(
        secrets,
        [("auth_user", "credential"), ("password", "password")]
    );
    let text = canonical_toml(&c.mac).expect("toml");
    assert!(!text.contains("alice-the-admin"), "{text}");

    let (earlier, login) = testbed();
    let named = ["username".to_owned()];
    let c = build(&login, &earlier, options(&named)).expect("built");
    let user = c
        .secrets
        .iter()
        .find(|s| s.name == "username")
        .expect("username stored");
    assert_eq!(user.info.why, "user");
    let text = canonical_toml(&c.mac).expect("toml");
    assert!(!text.contains("username=alice"), "{text}");
}

/// bn-y9m6: the identity is the first field named `username`, `user`,
/// `login` or `email` (any case), form or top-level JSON; never another
/// field, and none when it is stored as a secret.
#[test]
fn the_login_identity_is_the_first_user_name_field_and_nothing_else() {
    let identity = |c: &Capture| c.identity.clone().map(|i| (i.field, i.value));
    // bn-oy72: the testbed's password `alice-pass-1` holds the user name,
    // so the name is not shown.
    let (earlier, mut login) = testbed();
    let c = build(&login, &earlier, options(&[])).expect("built");
    assert_eq!(identity(&c), None);
    login.request_body =
        b"csrf_token=csrf-0001-7f3a9c&username=alice&password=s3cret-pw-9".to_vec();
    let c = build(&login, &earlier, options(&[])).expect("built");
    assert_eq!(
        identity(&c),
        Some(("username".to_owned(), "alice".to_owned()))
    );

    // Named a secret: not shown.
    let named = ["username".to_owned()];
    let c = build(&login, &earlier, options(&named)).expect("built");
    assert_eq!(identity(&c), None);

    let json = |body: &str| {
        loaded(
            9,
            "POST",
            "/api/login",
            &[("Content-Type", "application/json")],
            body,
            200,
            &[("Set-Cookie", "sid=sess-0009-1a2b3c4d; Path=/; HttpOnly")],
            "",
        )
    };
    let c = build(
        &json(r#"{"Email":"bob@example.test","User":"b","password":"pw-123456"}"#),
        &[],
        options(&[]),
    )
    .expect("built");
    assert_eq!(
        identity(&c),
        Some(("Email".to_owned(), "bob@example.test".to_owned()))
    );
    // A nested field is not the identity; neither is any other field.
    let c = build(
        &json(r#"{"profile":{"username":"x"},"password":"pw-123456","tenant":"t"}"#),
        &[],
        options(&[]),
    )
    .expect("built");
    assert_eq!(identity(&c), None);
}

#[test]
fn a_bearer_token_becomes_the_header_value_and_a_rule_never_a_literal() {
    let login = loaded(
        9,
        "POST",
        "/api/login",
        &[("Content-Type", "application/json")],
        r#"{"email":"a@b.test","password":"pw-123456"}"#,
        200,
        &[("Content-Type", "application/json")],
        r#"{"data":{"access_token":"eyJhbGciOi.bearer-marker-77.sig"}}"#,
    );
    let c = build(&login, &[], options(&[])).expect("built");
    assert_eq!(
        c.bearer.as_ref().map(Secret::expose_secret),
        Some("Bearer eyJhbGciOi.bearer-marker-77.sig")
    );
    let rule = &c.mac.steps[0].extract[0];
    assert_eq!(
        (rule.name.as_str(), rule.expr.as_str()),
        (BEARER_VARIABLE, "/data/access_token")
    );
    let text = canonical_toml(&c.mac).expect("toml");
    assert!(!text.contains("bearer-marker-77"), "{text}");
    assert!(!text.contains("pw-123456"), "{text}");
    assert!(text.contains("{{secret:alice.password}}"), "{text}");
}

#[test]
fn a_value_nothing_explains_is_a_gap_by_place_and_a_sensitive_one_is_kept_out() {
    let (_, mut login) = testbed();
    // No page before it: the token is unexplained.
    login.request_body =
        b"csrf_token=csrf-0001-7f3a9c&username=alice&password=alice-pass-1".to_vec();
    let c = build(&login, &[], options(&[])).expect("built");
    assert_eq!(c.gaps.len(), 1, "{:?}", c.gaps);
    let gap = &c.gaps[0];
    assert_eq!(
        (
            gap.step,
            gap.location.as_str(),
            gap.name.as_str(),
            gap.why.as_str()
        ),
        (1, "form", "csrf_token", "not-found")
    );
    assert_eq!(gap.size, 16);
    let text = canonical_toml(&c.mac).expect("toml");
    assert!(!text.contains("csrf-0001-7f3a9c"), "{text}");
    assert!(
        c.secrets
            .iter()
            .any(|s| s.name == "csrf_token" && s.info.why == "unexplained")
    );
}

#[test]
fn a_flow_that_is_not_a_login_is_refused_by_id() {
    let (earlier, _) = testbed();
    let err = build(&earlier[0], &[], options(&[])).expect_err("not a login");
    assert_eq!(err, CaptureError::NotALogin(FlowId(1)));
}

#[test]
fn candidates_are_safe_same_origin_proxy_flows_on_the_same_listener() {
    let (earlier, login) = testbed();
    assert!(is_candidate(&login.flow, &earlier[0].flow));
    let mut replay = earlier[0].clone();
    replay.flow.origin = Origin::Replay;
    assert!(!is_candidate(&login.flow, &replay.flow));
    let mut job = earlier[0].clone();
    job.flow.connection.listener_addr = "127.0.0.1:9999".parse().ok();
    assert!(!is_candidate(&login.flow, &job.flow));
    let mut post = earlier[0].clone();
    if let Some(line) = post.flow.request.line.as_mut() {
        line.method = "POST".into();
    }
    assert!(!is_candidate(&login.flow, &post.flow));
    let mut elsewhere = earlier[0].clone();
    if let Some(d) = elsewhere.flow.destination.as_mut() {
        d.port = 8001;
    }
    assert!(!is_candidate(&login.flow, &elsewhere.flow));
}

#[test]
fn secret_names_are_made_valid() {
    assert_eq!(secret_name("password"), "password");
    assert_eq!(secret_name("user[password]"), "user_password_");
    assert_eq!(secret_name("$.user.pass"), "user_pass");
    assert_eq!(secret_name("Authorization"), "Authorization");
    assert_eq!(secret_name("__"), "secret");
    assert_eq!(origin_text("https", "h.test", 443), "https://h.test");
    assert_eq!(origin_text("http", "::1", 8080), "http://[::1]:8080");
}
