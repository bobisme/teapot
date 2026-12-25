//! The probe page and rule a capture proposes, on built flows.

use std::net::SocketAddr;

use teapot_core::flow::{
    Annotations, ConnectionFacts, Destination, FlowState, HttpVersion, Origin, Provenance, Request,
    RequestLine, Scheme, StatusLine, Timing, WireBytes,
};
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

fn flow(
    id: u64,
    method: &str,
    target: &str,
    request_headers: &[(&str, &str)],
    status: u16,
    response_headers: &[(&str, &str)],
) -> Flow {
    let at = datetime!(2026-12-01 10:00:00 UTC);
    Flow {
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
        request: Request {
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
        },
        request_sent: None,
        response: Some(Response {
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
        }),
        response_sent: None,
        tunnel: None,
        websocket: None,
        error: None,
        annotations: Annotations::default(),
    }
}

fn loaded(flow: Flow, response_body: &str) -> Loaded {
    Loaded {
        flow,
        request_body: Vec::new(),
        request_decoded: false,
        response_body: response_body.as_bytes().to_vec(),
    }
}

const HTML: (&str, &str) = ("Content-Type", "text/html");

fn login(status: u16, location: Option<&str>) -> Loaded {
    let mut answer = vec![("Set-Cookie", "sid=sess-0001-9b8c7d6e; Path=/; HttpOnly")];
    if let Some(l) = location {
        answer.push(("Location", l));
    }
    loaded(flow(3, "POST", "/app/login", &[], status, &answer), "")
}

fn marks(login: &Loaded) -> Marks {
    Marks::of(login.flow.response.as_ref(), &["sid".to_owned()], None)
}

fn authed(id: u64, path: &str) -> Flow {
    flow(
        id,
        "GET",
        path,
        &[("Cookie", "theme=dark; sid=sess-0001-9b8c7d6e")],
        200,
        &[HTML],
    )
}

fn run(input: Input<'_>) -> Proposal {
    propose(input, |f| {
        Some(if f.id == FlowId(5) {
            b"<h1>Account</h1><p>Welcome, alice.</p>".to_vec()
        } else {
            Vec::new()
        })
    })
}

#[test]
fn the_login_redirect_target_is_the_probe_and_the_login_page_the_rule() {
    let login = login(302, Some("/app/account"));
    let marks = marks(&login);
    let later = [authed(4, "/static/app.css"), authed(5, "/app/account")];
    let got = run(Input {
        flow: &login,
        marks: &marks,
        login_page: Some("/app/login"),
        earlier: &[],
        later: &later,
        known: &[],
    });
    let probe = got.probe.expect("a probe");
    assert_eq!(probe.url, "http://app.example.test:8000/app/account");
    assert_eq!(probe.from, ProbeFrom::LoginRedirect);
    assert_eq!(probe.flow, Some(FlowId(5)));
    assert_eq!(
        got.rule.as_deref(),
        Some(
            "(status:401 and method:GET and scheme:http and host~/^app\\.example\\.test$/ and port:8000 and path~/^\\/app\\/account$/) or (status:3xx and res.header:location=\"/app/login\")"
        )
    );
    assert_eq!(got.rule_from, Some(RuleFrom::LoginPage));

    // An absolute Location on the same origin is the same page; one on
    // another origin, or back to the login page, is no probe.
    for (location, want) in [
        (
            "http://app.example.test:8000/app/account?x=1",
            Some("/app/account"),
        ),
        ("https://elsewhere.test/app/account", None),
        ("//elsewhere.test/x", None),
        ("/app/login?error=1", None),
    ] {
        let login = self::login(302, Some(location));
        let marks = self::marks(&login);
        let got = run(Input {
            flow: &login,
            marks: &marks,
            login_page: Some("/app/login"),
            earlier: &[],
            later: &[],
            known: &[],
        });
        assert_eq!(got.probe.map(|p| p.path).as_deref(), want, "{location}");
    }
}

/// bn-39fr: a login redirect that is only a query or a fragment is the login
/// page itself, never its directory: no `/app/` probe, no `/app/` rule.
#[test]
fn a_query_or_fragment_only_login_redirect_never_proposes_the_directory() {
    for location in ["?next=1", "#done", "", "?next=1#done"] {
        for later in [vec![], vec![authed(5, "/app/account")]] {
            let login = self::login(302, Some(location));
            let marks = self::marks(&login);
            let got = run(Input {
                flow: &login,
                marks: &marks,
                login_page: Some("/app/login"),
                earlier: &[],
                later: &later,
                known: &[],
            });
            let probe = got.probe.as_ref().map(|p| p.path.as_str());
            assert_ne!(probe, Some("/app/"), "{location:?}");
            assert_ne!(probe, Some("/app/login"), "{location:?}: the login page");
            if later.is_empty() {
                assert_eq!(probe, None, "{location:?}");
            } else {
                assert_eq!(probe, Some("/app/account"), "{location:?}");
            }
            let rule = got.rule.as_deref().unwrap_or_default();
            assert!(!rule.contains("/app/\""), "{location:?}: {rule}");
            assert!(!rule.contains("\\/app\\/$"), "{location:?}: {rule}");
            assert!(rule.contains("/app/login"), "{location:?}: {rule}");
        }
    }
    // The resolver itself, from the login page.
    for (location, want) in [
        ("?next=1", "/app/login"),
        ("#done", "/app/login"),
        ("", "/app/login"),
    ] {
        let d = Destination {
            scheme: Scheme::Http,
            host: "app.example.test".to_owned(),
            port: 8000,
        };
        assert_eq!(
            redirect_path(location.as_bytes(), &d, "/app/login").as_deref(),
            Some(want),
            "{location:?}"
        );
    }
}

#[test]
fn with_no_redirect_the_first_authenticated_page_is_the_probe() {
    let login = login(200, None);
    let marks = marks(&login);
    let anonymous = flow(4, "GET", "/app/messages", &[], 200, &[HTML]);
    let other_cookie = flow(
        5,
        "GET",
        "/app/settings",
        &[("Cookie", "sid=someone-else")],
        200,
        &[HTML],
    );
    let failed = flow(
        6,
        "GET",
        "/app/admin",
        &[("Cookie", "sid=sess-0001-9b8c7d6e")],
        403,
        &[HTML],
    );
    let asset = flow(
        7,
        "GET",
        "/app/logo.png",
        &[("Cookie", "sid=sess-0001-9b8c7d6e")],
        200,
        &[("Content-Type", "image/png")],
    );
    let later = [
        anonymous,
        other_cookie,
        failed,
        asset,
        authed(8, "/app/account?tab=1"),
    ];
    let got = run(Input {
        flow: &login,
        marks: &marks,
        login_page: Some("/app/login"),
        earlier: &[],
        later: &later,
        known: &[],
    });
    let probe = got.probe.expect("a probe");
    assert_eq!(probe.url, "http://app.example.test:8000/app/account");
    assert_eq!(probe.from, ProbeFrom::FirstAuthenticatedGet);
    assert_eq!(probe.flow, Some(FlowId(8)));

    // Nothing authenticated after it: no probe, still a rule.
    let got = run(Input {
        flow: &login,
        marks: &marks,
        login_page: Some("/app/login"),
        earlier: &[],
        later: &later[..4],
        known: &[],
    });
    assert_eq!(got.probe, None);
    assert_eq!(got.rule_from, Some(RuleFrom::LoginPage));
}

/// bn-fgdv8: a page is one a browser may render, whatever type stands first; a
/// word in a parameter is no type.
#[test]
fn a_page_with_several_types_is_a_probe_when_a_browser_may_render_it() {
    let login = login(200, None);
    let marks = marks(&login);
    let page = |types: &[&str]| {
        let types: Vec<_> = types.iter().map(|t| ("Content-Type", *t)).collect();
        let cookie = [("Cookie", "sid=sess-0001-9b8c7d6e")];
        flow(7, "GET", "/app/account", &cookie, 200, &types)
    };
    for (types, probed) in [
        (&["text/plain, text/html"][..], true),
        (&["text/plain", "text/html"], true),
        (&["application/json"], true),
        (&["text/plain; note=\"a, text/html\""], false),
        (&["text/plain"], false),
    ] {
        let got = run(Input {
            flow: &login,
            marks: &marks,
            login_page: Some("/app/login"),
            earlier: &[],
            later: &[page(types)],
            known: &[],
        });
        assert_eq!(got.probe.is_some(), probed, "{types:?}");
    }
}

#[test]
fn a_stored_logged_out_answer_to_the_probe_page_gives_the_compared_rule() {
    let login = login(302, Some("/app/account"));
    let marks = marks(&login);
    // Before the login, the account page sent the visitor to sign in.
    let before = [loaded(
        flow(
            1,
            "GET",
            "/app/account",
            &[],
            302,
            &[("Location", "/app/login?next=%2Fapp%2Faccount")],
        ),
        "",
    )];
    let later = [authed(5, "/app/account")];
    let got = run(Input {
        flow: &login,
        marks: &marks,
        login_page: Some("/app/login"),
        earlier: &before,
        later: &later,
        known: &[],
    });
    assert_eq!(got.rule_from, Some(RuleFrom::AnonAnswer));
    assert_eq!(got.anon_flow, Some(FlowId(1)));
    assert_eq!(
        got.rule.as_deref(),
        Some("status:3xx and res.header:location=\"/app/login\"")
    );
}

/// bn-39fr's relative `Location`, where a capture proposes: resolved
/// against the page asked, for the probe and for the compared rule.
#[test]
fn a_relative_location_is_resolved_against_the_page_asked() {
    let d = Destination {
        scheme: Scheme::Http,
        host: "app.example.test".to_owned(),
        port: 8000,
    };
    for (location, base, want) in [
        ("index.php", "/dvwa/login.php", Some("/dvwa/index.php")),
        (
            "./index.php?x=1",
            "/dvwa/login.php",
            Some("/dvwa/index.php"),
        ),
        ("../home", "/dvwa/sub/login.php", Some("/dvwa/home")),
        ("../../../x", "/a/login", Some("/x")),
        ("..", "/a/b/login", Some("/a/")),
        ("/abs", "/dvwa/login.php", Some("/abs")),
        ("https://other.test/x", "/dvwa/login.php", None),
        // bn-39fr: the page itself, never its directory.
        ("?next=1", "/app/login", Some("/app/login")),
        ("#done", "/app/login?old=1", Some("/app/login")),
        ("", "/app/login", Some("/app/login")),
        ("?next=1", "/", Some("/")),
        ("x", "/app/", Some("/app/x")),
    ] {
        assert_eq!(
            redirect_path(location.as_bytes(), &d, base).as_deref(),
            want,
            "{location} from {base}"
        );
    }

    // DVWA: a POST to /dvwa/login.php answered `Location: index.php`.
    let mut login = login(302, Some("index.php"));
    if let Some(line) = login.flow.request.line.as_mut() {
        line.target = "/dvwa/login.php".into();
    }
    let marks = marks(&login);
    // Before it, the index sent the visitor to `login.php`, relative.
    let before = [loaded(
        flow(
            1,
            "GET",
            "/dvwa/index.php",
            &[],
            302,
            &[("Location", "login.php")],
        ),
        "",
    )];
    let later = [authed(5, "/dvwa/index.php")];
    let got = run(Input {
        flow: &login,
        marks: &marks,
        login_page: Some("/dvwa/login.php"),
        earlier: &before,
        later: &later,
        known: &[],
    });
    let probe = got.probe.clone().expect("a probe");
    assert_eq!(probe.path, "/dvwa/index.php");
    assert_eq!(probe.from, ProbeFrom::LoginRedirect);
    assert_eq!(got.rule_from, Some(RuleFrom::AnonAnswer), "{got:?}");
    assert_eq!(
        got.rule.as_deref(),
        Some("status:3xx and res.header:location=\"/dvwa/login.php\"")
    );
}

#[test]
fn a_header_session_probes_its_own_page_and_a_generated_login_path_is_no_literal() {
    // bn-oy72: a token that shares no word with the page's path.
    let token = "Bearer tb-7Qz91xK4mWp2";
    let me = loaded(
        flow(
            9,
            "GET",
            "/app/api/bearer/me",
            &[("Authorization", token)],
            200,
            &[("Content-Type", "application/json")],
        ),
        r#"{"user":"alice"}"#,
    );
    let marks = Marks {
        cookies: Vec::new(),
        authorization: Some(Secret::new(token)),
    };
    let got = run(Input {
        flow: &me,
        marks: &marks,
        login_page: None,
        earlier: &[],
        later: &[],
        known: &[],
    });
    let probe = got.probe.expect("a probe");
    assert_eq!(probe.url, "http://app.example.test:8000/app/api/bearer/me");
    assert_eq!(probe.from, ProbeFrom::FirstAuthenticatedGet);
    // bn-39fr: a 401 only for the page the session was answered 2xx at.
    assert_eq!(
        got.rule.as_deref(),
        Some(
            "status:401 and method:GET and scheme:http and host~/^app\\.example\\.test$/ and port:8000 and path~/^\\/app\\/api\\/bearer\\/me$/"
        )
    );
    assert_eq!(got.rule_from, Some(RuleFrom::Status401));

    // The absolute form a proxy is sent is the same page.
    let mut proxied = me;
    if let Some(line) = proxied.flow.request.line.as_mut() {
        line.target = "http://app.example.test:8000/app/api/bearer/me".into();
    }
    let got = run(Input {
        flow: &proxied,
        marks: &marks,
        login_page: None,
        earlier: &[],
        later: &[],
        known: &[],
    });
    assert_eq!(got.probe.map(|p| p.url), Some(probe.url));

    // bn-oy72: a token that holds a segment of the path (`bearer`) keeps
    // the page from being the probe; with no page there is no 401 rule.
    let held = "Bearer testbed-bearer-alice-1";
    let mut sent = proxied;
    sent.flow.request.headers = headers(&[("Authorization", held)]);
    let marks = Marks {
        cookies: Vec::new(),
        authorization: Some(Secret::new(held)),
    };
    let got = run(Input {
        flow: &sent,
        marks: &marks,
        login_page: None,
        earlier: &[],
        later: &[],
        known: &[],
    });
    assert!(got.probe.is_none(), "{:?}", got.probe);
    assert_eq!(got.rule, None);
    assert_eq!(got.rule_from, None);
    assert_eq!(path_of(b"HTTP://h:1?x=1").as_deref(), Some("/"));
    assert_eq!(path_of(b"https://h/a/b?c#d").as_deref(), Some("/a/b"));
    assert_eq!(path_of(b"*"), None);

    for page in ["/", "/login/1234567", "/a\"b", "/app/log in"] {
        assert!(!plain_page(page), "{page}");
    }
    assert!(plain_page("/app/login"));
    assert!(plain_page("/v2/sign-in"));
}

/// bn-oy72 review: a path that may carry a credential is never the probe,
/// in a redirect or a first authenticated GET; the next safe one is.
#[test]
fn a_candidate_path_that_may_carry_a_credential_is_passed_over() {
    let password = Secret::new("alice-pass-1");
    let hidden = Secret::new("hidden-field-value");
    let known = [password, hidden];
    // The login redirects to a page named by the password.
    let login = login(302, Some("/app/welcome/alice-pass-1"));
    let marks = marks(&login);
    let later = [
        authed(4, "/app/welcome/alice-pass-1"),
        // The session cookie's value, then the password percent-encoded,
        // then a hidden field's value after a `;`.
        authed(5, "/app/files/sess-0001-9b8c7d6e"),
        authed(6, "/app/files/alice%2Dpass%2D1"),
        authed(7, "/app/files;hidden-field-value"),
        authed(8, "/app/account"),
    ];
    let got = propose(
        Input {
            flow: &login,
            marks: &marks,
            login_page: Some("/app/login"),
            earlier: &[],
            later: &later,
            known: &known,
        },
        |_| None,
    );
    let probe = got.probe.expect("a probe");
    assert_eq!(probe.path, "/app/account");
    assert_eq!(probe.from, ProbeFrom::FirstAuthenticatedGet);
    assert!(!got.probe_withheld);

    // None left: no probe, and the proposal says why.
    let got = propose(
        Input {
            flow: &login,
            marks: &marks,
            login_page: Some("/app/login"),
            earlier: &[],
            later: &later[..4],
            known: &known,
        },
        |_| None,
    );
    assert_eq!(got.probe, None);
    assert!(got.probe_withheld);
    assert_eq!(got.rule_from, Some(RuleFrom::LoginPage));

    // A login page named by the password is no literal in the rule.
    let mut at = self::login(302, Some("/app/account"));
    if let Some(line) = at.flow.request.line.as_mut() {
        line.target = "/login/alice-pass-1".into();
    }
    let got = propose(
        Input {
            flow: &at,
            marks: &marks,
            login_page: Some("/login/alice-pass-1"),
            earlier: &[],
            later: &[],
            known: &known,
        },
        |_| None,
    );
    assert_eq!(got.rule, None);
}

#[test]
fn a_path_is_safe_only_with_no_known_value_and_nothing_credential_like() {
    let token = Secret::new("Bearer testbed-bearer-alice-1");
    let marks = Marks {
        cookies: vec![("sid".to_owned(), Secret::new("sess-0001-9b8c7d6e"))],
        authorization: Some(token),
    };
    let values = known_values(
        &[
            Secret::new(""),
            Secret::new("correcthorse"),
            Secret::new("split/value"),
        ],
        &marks,
    );
    // An empty value is no value; nothing else is dropped.
    assert!(!values.iter().any(Vec::is_empty));
    assert!(!any_short(&values));
    for unsafe_path in [
        "/download/testbed-bearer-alice-1",
        "/d/testbed%2Dbearer%2Dalice%2D1",
        "/x/sess-0001-9b8c7d6e/y",
        "/reset/correcthorse",
        // A value with a `/` in it spans two segments.
        "/a/split/value/b",
        "/a;correcthorse",
        // Credential-like with no known value.
        "/files/9f86d081884c7d659a2feaa0c55ad015",
        "/magic/k3J9xQ2mLp8vR4tZ",
        "/v/qWeRtYuIoPaSdFgHjK",
        "/v/aGVsbG8gd29ybGQgaGVsbG8=",
        "/t/eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig",
        "/x;jsessionid=0123456789abcdef0123",
    ] {
        assert!(!path_is_safe(unsafe_path, &values), "{unsafe_path}");
    }
    for safe in [
        "/app/account",
        "/app/account-settings-overview",
        "/app/AccountSettingsOverview",
        "/users/1234/profile",
        "/dvwa/index.php",
        "/",
    ] {
        assert!(path_is_safe(safe, &values), "{safe}");
    }
    assert!(url_is_safe(
        "http://app.example.test:8000/app/account",
        &values
    ));
    assert!(!url_is_safe(
        "http://app.example.test:8000/x/sess-0001-9b8c7d6e",
        &values
    ));
}

/// bn-oy72 re-review: a captured value of 1 to 3 bytes is never dropped. It
/// cannot be looked for as a substring, so nothing that holds a path is
/// proposed (fail closed): no probe from the redirect, a later page or
/// anywhere, and no rule that holds a path, whatever the path holds.
#[test]
fn a_short_captured_value_withholds_every_path() {
    for marker in ["Z", "Zq", "Zqx"] {
        let encoded = marker.bytes().fold(String::new(), |mut out, b| {
            use std::fmt::Write as _;
            let _ = write!(out, "%{b:02X}");
            out
        });
        let known = [Secret::new(marker)];
        let values = known_values(&known, &Marks::default());
        assert_eq!(values, [marker.as_bytes().to_vec()], "{marker}");
        assert!(any_short(&values));
        // Even a page that holds no marker at all.
        for path in [
            format!("/app/{marker}"),
            format!("/app/{encoded}"),
            format!("/files;{marker}"),
            "/app/account".to_owned(),
        ] {
            assert!(!path_is_safe(&path, &values), "{marker}: {path}");
        }
        assert!(!url_is_safe(
            "http://app.example.test:8000/app/account",
            &values
        ));
        // Rules: a status-only one passes; any literal does not.
        assert!(rule_is_safe("status:401", &values));
        assert!(rule_is_safe(
            "status:401 or (status:3xx and not status:304)",
            &values
        ));
        for rule in [
            format!("status:401 or (status:3xx and res.header:location=\"/{marker}/login\")"),
            "status:3xx and res.header:location=\"/app/login\"".to_owned(),
            "res.body:\"Sign in\"".to_owned(),
        ] {
            assert!(!rule_is_safe(&rule, &values), "{marker}: {rule}");
        }

        for (redirect, login_path) in [
            (format!("/app/{marker}"), format!("/{marker}/login")),
            (format!("/app/{encoded}"), format!("/{encoded}/login")),
        ] {
            let mut at = login(302, Some(&redirect));
            if let Some(line) = at.flow.request.line.as_mut() {
                line.target = login_path.as_bytes().to_vec().into();
            }
            let marks = marks(&at);
            let later = [
                authed(4, &redirect),
                authed(5, &format!("/files/{marker}")),
                authed(6, &format!("/files/{encoded}")),
                authed(7, "/app/account"),
            ];
            // A stored logged-out answer to the account page: a compared
            // rule would hold a path.
            let before = [loaded(
                flow(
                    1,
                    "GET",
                    "/app/account",
                    &[],
                    302,
                    &[("Location", "/app/login")],
                ),
                "",
            )];
            let got = propose(
                Input {
                    flow: &at,
                    marks: &marks,
                    login_page: Some(&login_path),
                    earlier: &before,
                    later: &later,
                    known: &known,
                },
                |_| None,
            );
            assert_eq!(got.probe, None, "{marker} {redirect}");
            assert!(got.probe_withheld, "{marker} {redirect}");
            assert_eq!(got.rule, None, "{marker} {redirect}");
            assert_eq!(got.rule_from, None);
            assert_eq!(got.anon_flow, None);
        }
    }
}

/// bn-39fr: a 401 rule is for the probe page, and only when the session was
/// answered 2xx there. A login redirect with no stored answer to its target
/// gives the login-page rule alone; with neither, no rule.
#[test]
fn a_401_rule_needs_a_probe_page_the_session_was_answered_2xx_at() {
    let login = login(302, Some("/app/account"));
    let marks = marks(&login);
    let none = |page: Option<&'static str>, later: &[Flow]| {
        run(Input {
            flow: &login,
            marks: &marks,
            login_page: page,
            earlier: &[],
            later,
            known: &[],
        })
    };
    // No stored answer to the probe page: no 401 of any URL is a sign.
    let got = none(Some("/app/login"), &[]);
    assert_eq!(
        got.rule.as_deref(),
        Some("status:3xx and res.header:location=\"/app/login\"")
    );
    assert_eq!(got.rule_from, Some(RuleFrom::LoginPage));
    let got = none(None, &[]);
    assert_eq!((got.rule, got.rule_from), (None, None));
    // With the 2xx answer, the 401 is scoped to that page.
    let later = [authed(5, "/app/account")];
    let got = none(None, &later);
    assert_eq!(
        got.rule.as_deref(),
        Some(
            "status:401 and method:GET and scheme:http and host~/^app\\.example\\.test$/ and port:8000 and path~/^\\/app\\/account$/"
        )
    );
    assert_eq!(got.rule_from, Some(RuleFrom::Status401));
}

/// bn-39fr: DVWA's password is `password`, a word of the page too. A rule
/// that would carry it is refused, and the proposal falls back to one with
/// no value; the word is never printed in a rule.
#[test]
fn a_rule_that_would_carry_a_word_password_is_refused_and_falls_back() {
    let known = [Secret::new("password")];
    let values = known_values(&known, &Marks::default());
    for rule in [
        "res.body:\"Please log in with your password\"",
        "res.body:\"password\"",
        "status:3xx and res.header:location=\"/app/password\"",
    ] {
        assert!(!rule_is_safe(rule, &values), "{rule}");
    }
    assert!(rule_is_safe(
        "status:3xx and res.header:location=\"/dvwa/login.php\"",
        &values
    ));
    let login = login(302, Some("/app/account"));
    let marks = marks(&login);
    // Before the login the account page asked for a password in its body.
    let before = [loaded(
        flow(
            1,
            "GET",
            "/app/account",
            &[],
            200,
            &[("Content-Type", "text/html")],
        ),
        "<p>Please log in with your password</p>",
    )];
    let later = [authed(5, "/app/account")];
    let got = run(Input {
        flow: &login,
        marks: &marks,
        login_page: Some("/app/login"),
        earlier: &before,
        later: &later,
        known: &known,
    });
    let rule = got.rule.expect("a fallback rule");
    assert!(!rule.contains("password"), "{rule}");
    assert_ne!(got.rule_from, Some(RuleFrom::AnonAnswer));
}
