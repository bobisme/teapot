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
        work_budget: WORK_BUDGET,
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

// bn-u8x9 (owner decision 2026-12-04): short plain cookie values are not
// in the secrecy set; everything else stays strict.

/// A form page at `form` (a CSRF token) and a POST login to `action` with `body`, each step
/// sending `cookie` when not empty, the login answered `302` to `/home2024`
/// with `sid` and `set`.
fn site(form: &str, action: &str, cookie: &str, body: &str, set: &[&str]) -> (Vec<Loaded>, Loaded) {
    let mut request_headers = vec![("Host", "app.example.test:8000")];
    if !cookie.is_empty() {
        request_headers.push(("Cookie", cookie));
    }
    let page_html = format!(
        r#"<html><body><form method="post" action="{action}">
<input type="hidden" name="csrf_token" value="csrf-0001-7f3a9c">
<input name="username"><input type="password" name="password">
</form></body></html>"#
    );
    let page = loaded(
        1,
        "GET",
        form,
        &request_headers,
        "",
        200,
        &[("Content-Type", "text/html")],
        &page_html,
    );
    let mut login_sent = request_headers.clone();
    login_sent.push(("Content-Type", "application/x-www-form-urlencoded"));
    let mut answer = vec![
        ("Location", "/home2024"),
        ("Set-Cookie", "sid=sess-0001-9b8c7d6e; Path=/; HttpOnly"),
    ];
    answer.extend(set.iter().map(|c| ("Set-Cookie", *c)));
    let login = loaded(2, "POST", action, &login_sent, body, 302, &answer, "");
    (vec![page], login)
}

const FORM_BODY: &str = "csrf_token=csrf-0001-7f3a9c&username=alice&password=alice-pass-1";

/// Captured: built, no short credential and nothing the macro would leak.
fn captures(earlier: &[Loaded], login: &Loaded) -> Capture {
    let c = build(login, earlier, options(&[])).expect("built");
    let text = canonical_toml(&c.mac).expect("toml");
    assert!(!c.short_credential(), "{text}");
    assert!(!c.leaks(&c.mac, text.as_bytes()), "refused:\n{text}");
    c
}

/// Refused as the handler refuses it: a short credential, or a leak.
fn refused(earlier: &[Loaded], login: &Loaded) -> bool {
    let c = build(login, earlier, options(&[])).expect("built");
    let text = canonical_toml(&c.mac).expect("toml");
    c.short_credential() || c.leaks(&c.mac, text.as_bytes())
}

/// The proposal `sessions capture` makes for `c` (no later flows).
fn proposal(c: &Capture, earlier: &[Loaded], login: &Loaded) -> crate::sessions::expiry::Proposal {
    use crate::sessions::expiry;
    let marks = expiry::Marks::of(
        login.flow.response.as_ref(),
        &c.login.session_cookies,
        c.bearer.clone(),
    );
    expiry::propose(
        expiry::Input {
            flow: login,
            marks: &marks,
            login_page: Some("/signin"),
            earlier,
            later: &[],
            known: c.seen(),
        },
        |_| None,
    )
}

#[test]
fn a_short_plain_cookie_in_a_step_path_does_not_refuse_the_capture() {
    // `lang=en` sent by both steps, and `/en/` in both paths.
    let (earlier, login) = site(
        "/en/form",
        "/en/signin",
        "lang=en",
        FORM_BODY,
        &["lang=en; Path=/"],
    );
    let c = captures(&earlier, &login);
    assert!(c.seen().iter().all(|v| v.expose_secret() != "en"));
    let p = proposal(&c, &earlier, &login);
    assert_eq!(p.probe.map(|p| p.path).as_deref(), Some("/home2024"));
    assert!(!p.probe_withheld);
}

#[test]
fn a_short_plain_cookie_keeps_the_automatic_probe() {
    // `consent=1`, sent and set: the automatic probe is kept.
    for cookie in ["consent=1", "lang=en; consent=1", "c=a.b"] {
        let (earlier, login) = site(
            "/form",
            "/signin",
            cookie,
            FORM_BODY,
            &["consent=1; Path=/"],
        );
        let c = captures(&earlier, &login);
        let p = proposal(&c, &earlier, &login);
        assert!(!p.probe_withheld, "{cookie}");
        assert_eq!(
            p.probe.map(|p| p.path).as_deref(),
            Some("/home2024"),
            "{cookie}"
        );
    }
    // Every cookie the login sets is a mark when none is session-like: a
    // short plain one is still no secret.
    let (earlier, login) = site("/form", "/signin", "", FORM_BODY, &["consent=1; Path=/"]);
    let c = captures(&earlier, &login);
    let marks = crate::sessions::expiry::Marks::of(login.flow.response.as_ref(), &[], None);
    let values = crate::sessions::expiry::known_values(c.seen(), &marks);
    assert!(!crate::sessions::expiry::any_short(&values));
}

#[test]
fn a_short_cookie_with_a_strict_name_a_short_password_and_a_long_cookie_stay_strict() {
    // A sensitive or session-like name: strict at 1-3 bytes.
    for (cookie, form, action) in [
        ("sid=ab", "/ab/form", "/signin"),
        ("session=en", "/form", "/en/signin"),
        ("token=en", "/en/form", "/signin"),
        ("auth=en", "/en/form", "/signin"),
        ("remember_me=en", "/en/form", "/signin"),
        ("=en", "/en/form", "/signin"),
    ] {
        let (earlier, login) = site(form, action, cookie, FORM_BODY, &[]);
        assert!(refused(&earlier, &login), "{cookie} {form} {action}");
    }
    // ... and it still withholds the probe.
    for (cookie, set) in [
        ("sid=ab", "x=1; Path=/"),
        ("", "sid=ab; Path=/"),
        ("", "auth=1; Path=/"),
    ] {
        let (earlier, login) = site("/form", "/signin", cookie, FORM_BODY, &[set]);
        let c = captures(&earlier, &login);
        let p = proposal(&c, &earlier, &login);
        assert!(
            p.probe.is_none() && p.probe_withheld,
            "{cookie} {set}: {p:?}"
        );
    }
    // A password of 3 bytes (or 1) refuses the capture outright, wherever
    // it is or is not.
    for pw in ["pw1", "p"] {
        let body = format!("csrf_token=csrf-0001-7f3a9c&username=alice&password={pw}");
        let (earlier, login) = site("/form", "/signin", "lang=en", &body, &[]);
        assert!(refused(&earlier, &login), "{pw}");
        let c = build(&login, &earlier, options(&[])).expect("built");
        assert!(c.short_credential(), "{pw}");
    }
    // A short hidden field (`--hide-field`) too.
    let body = "csrf_token=csrf-0001-7f3a9c&username=alice&password=alice-pass-1&tenant=en";
    let (earlier, login) = site("/form", "/signin", "", body, &[]);
    let named = ["tenant".to_owned()];
    let c = build(&login, &earlier, options(&named)).expect("built");
    assert!(c.short_credential());
    // A cookie value of 4 bytes: in the set as before, anywhere in the macro.
    let (earlier, login) = site("/enus/form", "/signin", "lang=enus", FORM_BODY, &[]);
    assert!(refused(&earlier, &login));
    let (earlier, login) = site("/form", "/signin", "lang=enus", FORM_BODY, &[]);
    let c = captures(&earlier, &login);
    assert!(c.seen().iter().any(|v| v.expose_secret() == "enus"));
}

/// A `POST /app/login` with `query` on its target, `extra` request headers
/// and `body` (`content_type`), answered `302` to `/home` with a session
/// cookie: a login on its own.
fn lone_login(query: &str, extra: &[(&str, &str)], content_type: &str, body: &[u8]) -> Loaded {
    let target = if query.is_empty() {
        "/app/login".to_owned()
    } else {
        format!("/app/login?{query}")
    };
    let length = body.len().to_string();
    let mut headers = vec![
        ("Host", "app.example.test:8000"),
        ("Content-Type", content_type),
        ("Content-Length", length.as_str()),
    ];
    headers.extend_from_slice(extra);
    let mut flow = loaded(
        3,
        "POST",
        &target,
        &headers,
        "",
        302,
        &[
            ("Location", "/home"),
            ("Set-Cookie", "sid=sess-0001-9b8c7d6e; Path=/; HttpOnly"),
        ],
        "",
    );
    flow.request_body = body.to_vec();
    flow
}

const FORM: &str = "application/x-www-form-urlencoded";

/// `n` copies of `pair`, joined by `sep`.
fn filler(pair: &str, n: usize, sep: &str) -> String {
    vec![pair; n].join(sep)
}

/// bn-u8x9 (review th-2rxtd5): a kept step whose parameter analysis a limit
/// cut (more than `MAX_PARAMS` parameters) may hold a value past what was
/// read, so the capture is refused, naming the reason and no value,
/// wherever the parameters stand: the body, the query, the cookies, or
/// headers with the query. One parameter fewer, and it is captured.
#[test]
fn a_kept_step_past_the_parameter_limit_refuses_the_capture() {
    let credentials = "username=alice&password=alice-pass-1";
    let at = shape::MAX_PARAMS - 2;
    // A step may send at most 128 headers, so headers fill part of the
    // budget and query pairs the rest.
    let forwarded: Vec<(&str, &str)> = vec![("X-Forwarded-For", "10.0.0.1"); 100];
    let body = |n: usize| format!("{credentials}&{}", filler("f=1", n, "&"));
    // The login's fields come after the query, cookies and headers, so one
    // more field (`tail`) is the 257th parameter.
    let fields = format!("{credentials}&tail=1");
    let fields = fields.as_bytes();
    let cases: Vec<(&str, Loaded, Loaded)> = vec![
        (
            "body",
            lone_login("", &[], FORM, body(at + 1).as_bytes()),
            lone_login("", &[], FORM, body(at).as_bytes()),
        ),
        (
            "query",
            lone_login(&filler("q=1", at, "&"), &[], FORM, fields),
            lone_login(&filler("q=1", at - 1, "&"), &[], FORM, fields),
        ),
        (
            "cookies",
            lone_login("", &[("Cookie", &filler("c=1", at, "; "))], FORM, fields),
            lone_login(
                "",
                &[("Cookie", &filler("c=1", at - 1, "; "))],
                FORM,
                fields,
            ),
        ),
        (
            "headers",
            lone_login(&filler("q=1", at - 100, "&"), &forwarded, FORM, fields),
            lone_login(&filler("q=1", at - 101, "&"), &forwarded, FORM, fields),
        ),
    ];
    for (case, over, under) in cases {
        let err = build(&over, &[], options(&[])).expect_err(case);
        let CaptureError::Unwritable { part, why, .. } = &err else {
            panic!("{case}: {err:?}");
        };
        assert_eq!(part, "request", "{case}");
        assert!(why.contains("parameters"), "{case}: {why}");
        assert!(
            !format!("{err}\n{err:?}").contains("alice-pass-1"),
            "{case}"
        );
        captures(&[], &under);
    }
}

/// bn-u8x9 (review th-2n87x7): a multipart disposition with more fields
/// than the reader reads (16) marks the analysis cut, so a kept step with
/// one refuses the capture. bn-1yqm (review th-361s7r): a part carries
/// only a plain `name` and `filename` now, so two extension fields refuse
/// too (as the multipart body); with none it is captured.
#[test]
fn a_multipart_disposition_read_only_in_part_refuses_the_capture() {
    let body = |extensions: &str| -> Vec<u8> {
        format!(
            "--XyZ\r\nContent-Disposition: form-data; name=\"username\"\r\n\r\nalice\r\n--XyZ\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\nalice-pass-1\r\n--XyZ\r\nContent-Disposition: form-data; {extensions}name=\"note\"\r\n\r\nhello\r\n--XyZ--\r\n"
        )
        .into_bytes()
    };
    let kind = "multipart/form-data; boundary=XyZ";
    let over = lone_login("", &[], kind, &body(&"x=a; ".repeat(16)));
    let err = build(&over, &[], options(&[])).expect_err("cut");
    let CaptureError::Unwritable { part, .. } = &err else {
        panic!("{err:?}");
    };
    assert_eq!(part, "multipart body");
    assert!(!format!("{err}\n{err:?}").contains("alice-pass-1"));
    let two = build(
        &lone_login("", &[], kind, &body(&"x=a; ".repeat(2))),
        &[],
        options(&[]),
    );
    assert!(
        matches!(&two, Err(CaptureError::Unwritable { part, .. }) if part == "multipart body"),
        "{two:?}"
    );
    captures(&[], &lone_login("", &[], kind, &body("")));
}

/// A `POST /signin` answered `200` with `set` as its cookies (no redirect,
/// so the probe can only be a later authenticated page).
fn signin_setting(set: &[&str]) -> Loaded {
    let mut answer = vec![("Content-Type", "text/html")];
    answer.extend(set.iter().map(|c| ("Set-Cookie", *c)));
    loaded(
        3,
        "POST",
        "/signin",
        &[("Host", "app.example.test:8000"), ("Content-Type", FORM)],
        "username=alice&password=alice-pass-1",
        200,
        &answer,
        "<html>welcome</html>",
    )
}

/// A `GET <path>` sending `cookie`, answered `status` (HTML, or a redirect
/// to `/signin`).
fn page_with(id: u64, path: &str, cookie: &str, status: u16) -> Flow {
    let mut answer = vec![("Content-Type", "text/html")];
    if status == 302 {
        answer.push(("Location", "/signin"));
    }
    loaded(
        id,
        "GET",
        path,
        &[("Host", "app.example.test:8000"), ("Cookie", cookie)],
        "",
        status,
        &answer,
        "<html>page</html>",
    )
    .flow
}

/// The proposal for `login` with `earlier` and `later` flows, its marks as
/// `sessions capture` makes them.
fn proposal_with(
    login: &Loaded,
    earlier: &[Loaded],
    later: &[Flow],
) -> (
    crate::sessions::expiry::Marks,
    crate::sessions::expiry::Proposal,
) {
    use crate::sessions::expiry;
    let c = build(login, earlier, options(&[])).expect("built");
    let marks = expiry::Marks::of(
        login.flow.response.as_ref(),
        &c.login.session_cookies,
        c.bearer.clone(),
    );
    let p = expiry::propose(
        expiry::Input {
            flow: login,
            marks: &marks,
            login_page: Some("/signin"),
            earlier,
            later,
            known: c.seen(),
        },
        |_| Some(b"<html>page</html>".to_vec()),
    );
    (marks, p)
}

/// bn-u8x9 (review th-g0o1nx): a cookie `plain_cookie` exempts is never
/// evidence of the session. The login sets `k=<long opaque>` (no
/// session-like name, so every cookie it sets is a mark) and `lang=en`. A
/// public page that sends only `lang=en` is not taken as authenticated: no
/// probe rests on it, and an earlier request that sent only `lang=en` is
/// the logged-out answer. A page sending `k` still is authenticated.
#[test]
fn a_short_plain_cookie_is_no_evidence_of_the_session() {
    use crate::sessions::expiry::{ProbeFrom, RuleFrom};
    const K: &str = "k=Qm9vbGVhbi1vcGFxdWUtOTk4Nw";
    let login = signin_setting(&[&format!("{K}; Path=/"), "lang=en; Path=/"]);
    let public = page_with(4, "/public", "lang=en", 200);
    let (marks, p) = proposal_with(&login, &[], std::slice::from_ref(&public));
    assert!(p.probe.is_none(), "{p:?}");
    assert!(!marks.carried_by(&public.request.headers));
    assert_eq!(
        marks
            .cookies
            .iter()
            .map(|(n, _)| n.as_str())
            .collect::<Vec<_>>(),
        ["k"]
    );
    assert_ne!(p.rule_from, Some(RuleFrom::AnonAnswer), "{p:?}");

    // `k` carried: that page is the probe; the earlier `lang=en`-only
    // request of it is the answer without the session.
    let account = page_with(5, "/account", &format!("{K}; lang=en"), 200);
    let anon = Loaded {
        flow: page_with(2, "/account", "lang=en", 302),
        request_body: Vec::new(),
        request_decoded: false,
        response_body: Vec::new(),
    };
    let (_, p) = proposal_with(&login, std::slice::from_ref(&anon), &[public, account]);
    let probe = p.probe.as_ref().expect("a probe");
    assert_eq!(probe.path, "/account", "{p:?}");
    assert_eq!(probe.from, ProbeFrom::FirstAuthenticatedGet);
    assert_eq!(p.anon_flow, Some(FlowId(2)), "{p:?}");
}

/// bn-u8x9 (review th-g0o1nx): a login whose only cookies are short plain
/// ones has no marks, so no page it sends them to is the probe.
#[test]
fn a_login_with_only_short_plain_cookies_proposes_no_probe_from_them() {
    let login = signin_setting(&["lang=en; Path=/", "consent=1; Path=/"]);
    let later = [page_with(4, "/home", "lang=en; consent=1", 200)]; // skip-guard: test data: a path given to the code under test, never looked up here
    let (marks, p) = proposal_with(&login, &[], &later);
    assert!(p.probe.is_none(), "{p:?}");
    assert!(marks.is_empty(), "{marks:?}");
}

mod redirects;
mod repeated;
mod resent;

/// Each case is refused when `over` (a value past the limit) and captured
/// when `under` (at it); no error or output names the canary or password.
fn assert_limit_cases(cases: Vec<(&str, Loaded, Loaded)>, canary: &str) {
    for (case, over, under) in cases {
        let err = build(&over, &[], options(&[])).expect_err(case);
        let CaptureError::Unwritable { part, .. } = &err else {
            panic!("{case}: {err:?}");
        };
        assert_eq!(part, "request", "{case}");
        let shown = format!("{err}\n{err:?}");
        assert!(
            !shown.contains(canary) && !shown.contains("alice-pass-1"),
            "{case}"
        );
        let c = build(&under, &[], options(&[])).unwrap_or_else(|e| panic!("{case}: {e:?}"));
        let text = canonical_toml(&c.mac).expect("toml");
        assert!(!text.contains("alice-pass-1"), "{case}");
    }
}

/// bn-24zw (review th-3azy80): a name or value past the read limits (1024
/// bytes of value, 256 of name) holds bytes the secret lists never saw, so
/// a kept step with one is refused; at the limit it is captured. No error
/// or output names the canary.
#[test]
fn a_kept_step_with_a_value_or_name_past_the_limit_refuses_the_capture() {
    let credentials = "username=alice&password=alice-pass-1";
    let canary = "CANARY-24zw-tail";
    let long = |n: usize| format!("{}{canary}", "a".repeat(n - canary.len()));
    let exact = |n: usize| "a".repeat(n);
    let cases: Vec<(&str, Loaded, Loaded)> = vec![
        (
            "form value",
            lone_login(
                "",
                &[],
                FORM,
                format!("{credentials}&note={}", long(1025)).as_bytes(),
            ),
            lone_login(
                "",
                &[],
                FORM,
                format!("{credentials}&note={}", exact(1024)).as_bytes(),
            ),
        ),
        (
            "form name",
            lone_login(
                "",
                &[],
                FORM,
                format!("{credentials}&{}=1", long(257)).as_bytes(),
            ),
            lone_login(
                "",
                &[],
                FORM,
                format!("{credentials}&{}=1", exact(255)).as_bytes(),
            ),
        ),
        (
            "percent-encoded form value",
            lone_login(
                "",
                &[],
                FORM,
                format!("{credentials}&note={}", "%41".repeat(1025)).as_bytes(),
            ),
            lone_login(
                "",
                &[],
                FORM,
                format!("{credentials}&note={}", "%41".repeat(1024)).as_bytes(),
            ),
        ),
        (
            "query value",
            lone_login(
                &format!("n={}", long(1025)),
                &[],
                FORM,
                credentials.as_bytes(),
            ),
            lone_login(
                &format!("n={}", exact(1024)),
                &[],
                FORM,
                credentials.as_bytes(),
            ),
        ),
        (
            "cookie value",
            lone_login(
                "",
                &[("Cookie", &format!("c={}", long(1025)))],
                FORM,
                credentials.as_bytes(),
            ),
            lone_login(
                "",
                &[("Cookie", &format!("c={}", exact(1024)))],
                FORM,
                credentials.as_bytes(),
            ),
        ),
        (
            "header value",
            lone_login(
                "",
                &[("X-Api-Key", &long(1025))],
                FORM,
                credentials.as_bytes(),
            ),
            lone_login(
                "",
                &[("X-Api-Key", &exact(1024))],
                FORM,
                credentials.as_bytes(),
            ),
        ),
    ];
    assert_limit_cases(cases, canary);
}

/// bn-26rd (review th-370rrl): two `Content-Type` fields on a kept step are
/// ambiguous (a recipient may route the body by either), so the analysis is
/// cut and the capture refused (or the login not read at all); the error
/// names no value.
#[test]
fn a_kept_step_with_two_content_types_refuses_the_capture() {
    let body = "--XyZ\r\nContent-Disposition: form-data; name=\"username\"\r\n\r\nalice\r\n--XyZ\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\nalice-pass-1\r\n--XyZ--\r\n";
    let multi = "multipart/form-data; boundary=XyZ";
    for (first, second) in [(FORM, multi), (multi, FORM), ("text/plain", multi)] {
        let login = lone_login("", &[("Content-Type", second)], first, body.as_bytes());
        // The body is not read at all, so the login is not recognised, or
        // (as a kept step) the capture is refused as cut: never captured.
        let err = build(&login, &[], options(&[])).expect_err("ambiguous");
        assert!(
            matches!(
                err,
                CaptureError::NotALogin(_) | CaptureError::Unwritable { .. }
            ),
            "{err:?}"
        );
        assert!(!format!("{err}\n{err:?}").contains("alice-pass-1"));
    }
    // One field: captured.
    captures(&[], &lone_login("", &[], multi, body.as_bytes()));
}
