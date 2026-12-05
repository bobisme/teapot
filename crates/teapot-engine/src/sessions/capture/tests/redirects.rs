//! bn-1yqm: redirect fields left out of a captured login, and every way a
//! copy of a removed value could survive, each refused. One test per
//! bypass class of cr-1d934o (bn-u8x9), and the logins still captured.

use super::*;

/// The reviewer's capability link, as a `next` value.
const NEXT: &str = "%2Fredeem%2Fabc123x";

/// The login's credentials as an urlencoded body.
const CREDS: &str = "username=alice&password=alice-pass-1";

/// What no error, note or macro may hold: the capability's pieces and the
/// password.
const NEEDLES: [&str; 3] = ["abc123x", "redeem", "alice-pass-1"];

/// Every place a capture shows or writes: the macro, the steps, the notes,
/// the gaps and the secrets' names.
fn everything(c: &Capture) -> String {
    format!(
        "{}\n{:?}\n{:?}\n{:?}\n{:?}",
        canonical_toml(&c.mac).expect("toml"),
        c.steps,
        c.notes,
        c.gaps,
        c.secrets.iter().map(|s| &s.info).collect::<Vec<_>>()
    )
}

/// `login` (after `earlier`) refused with `Unwritable`: its part and why.
/// No text of the error holds one of `needles`.
fn refusal(case: &str, earlier: &[Loaded], login: &Loaded, needles: &[&str]) -> (String, String) {
    let err = match build(login, earlier, options(&[])) {
        Ok(c) => panic!("{case}: built:\n{}", everything(&c)),
        Err(e) => e,
    };
    let CaptureError::Unwritable { part, why, .. } = &err else {
        panic!("{case}: {err:?}");
    };
    let text = format!("{err}\n{err:?}");
    for needle in needles.iter().chain(&NEEDLES) {
        assert!(!text.contains(needle), "{case}: holds {needle}: {text}");
    }
    (part.clone(), why.clone())
}

/// Captured, and nothing it shows or writes holds a redirect field or one
/// of `needles`; a note names `field`.
fn left_out(case: &str, earlier: &[Loaded], login: &Loaded, field: &str, needles: &[&str]) {
    let c = captures(earlier, login);
    let all = everything(&c);
    for needle in needles.iter().chain(&["next=", "abc123x", "alice-pass-1"]) {
        assert!(!all.contains(needle), "{case}: holds {needle}:\n{all}");
    }
    assert!(
        c.notes
            .iter()
            .any(|n| n.contains(&format!("`{field}`")) && n.contains("left out")),
        "{case}: {:?}",
        c.notes
    );
    let p = proposal(&c, earlier, login);
    for needle in needles {
        assert!(
            p.probe.as_ref().is_none_or(|p| !p.url.contains(needle)),
            "{case}: {p:?}"
        );
    }
}

/// `login` is not taken: refused by `build` (no value in the error), or
/// built and refused by the macro check, as the handler refuses it.
fn not_taken(case: &str, earlier: &[Loaded], login: &Loaded) {
    match build(login, earlier, options(&[])) {
        Err(err) => {
            let text = format!("{err}\n{err:?}");
            for needle in NEEDLES.iter().chain(&[NEXT]) {
                assert!(!text.contains(needle), "{case}: holds {needle}: {text}");
            }
        }
        Ok(c) => {
            let text = canonical_toml(&c.mac).expect("toml");
            assert!(
                c.short_credential() || c.leaks(&c.mac, text.as_bytes()),
                "{case}: taken:\n{text}"
            );
        }
    }
}

/// `GET /app/login?<query>` (the form page with a CSRF token), then
/// `POST /app/login` with `body`, answered `302` to `location`.
fn form_login(query: &str, body: &str, location: &str) -> (Vec<Loaded>, Loaded) {
    let target = if query.is_empty() {
        "/app/login".to_owned()
    } else {
        format!("/app/login?{query}")
    };
    let page = loaded(
        2,
        "GET",
        &target,
        &[("Host", "app.example.test:8000")],
        "",
        200,
        &[("Content-Type", "text/html")],
        r#"<form method="post" action="/app/login"><input type="hidden" name="csrf_token" value="csrf-0001-7f3a9c"><input name="username"><input type="password" name="password"></form>"#,
    );
    let login = loaded(
        3,
        "POST",
        "/app/login",
        &[
            ("Host", "app.example.test:8000"),
            ("Content-Type", FORM),
            ("Content-Length", &body.len().to_string()),
        ],
        body,
        302,
        &[
            ("Location", location),
            ("Set-Cookie", "sid=sess-0001-9b8c7d6e; Path=/; HttpOnly"),
        ],
        "",
    );
    (vec![page], login)
}

/// A form page (`GET /app/login`) sending `body` as `content_type` and
/// answered with the CSRF token the login sends (`FORM_BODY`), so it is a
/// kept step.
fn kept_page(content_type: &str, body: &[u8]) -> Loaded {
    let mut page = loaded(
        1,
        "GET",
        "/app/login",
        &[
            ("Host", "app.example.test:8000"),
            ("Content-Type", content_type),
        ],
        "",
        200,
        &[("Content-Type", "text/html")],
        r#"<input type="hidden" name="csrf_token" value="csrf-0001-7f3a9c">"#,
    );
    page.request_body = body.to_vec();
    page
}

/// A JSON login (`body`) sent to `/app/login?<query>`.
fn json_login(query: &str, body: &str) -> Loaded {
    lone_login(query, &[], "application/json", body.as_bytes())
}

/// The positive cases: `next=/dashboard` in the query of the form page and
/// in the login's urlencoded body (the lead's case, sent as is on main) is
/// captured with no `next=` and no value anywhere, the probe is not the
/// value, and a note names the field. So is every redirect name, in any
/// case, with a capability link, another host or a path; `next=/` and an
/// empty `next=` are captured too. Fields not in the list (`redirect_uri`,
/// `state`) are kept as on main.
#[test]
fn a_redirect_field_in_the_query_or_an_urlencoded_body_is_left_out() {
    let (earlier, login) = form_login(
        "next=%2Fdashboard",
        &format!("{FORM_BODY}&next=%2Fdashboard"),
        "/dashboard",
    );
    left_out("dashboard", &earlier, &login, "next", &["dashboard"]);
    let c = captures(&earlier, &login);
    let text = canonical_toml(&c.mac).expect("toml");
    assert!(text.contains("/app/login"), "{text}");
    assert!(text.contains("username=alice"), "{text}");

    for target in [
        "/app/reports/2024q4",
        "/reset/aB3dE5fG7hJ9kLm",
        "/redeem/abc123x",
        "//evil.example/r2024q4",
    ] {
        for field in [
            "next",
            "NEXT",
            "return",
            "return_to",
            "returnTo",
            "ReturnUrl",
            "return_url",
            "redirect",
            "redirect_to",
        ] {
            let encoded = target.replace('/', "%2F");
            let case = format!("{field}={target}");
            let (earlier, login) = form_login(
                &format!("lang=en&{field}={encoded}&x=1"),
                &format!("{FORM_BODY}&{field}={encoded}"),
                "/home2024",
            );
            let redirect::Name::Redirect(name) = redirect::judge_name(field.as_bytes()) else {
                panic!("{field}: not a redirect name");
            };
            left_out(
                &case,
                &earlier,
                &login,
                name,
                &[target, &encoded, &format!("{field}=")],
            );
            let c = captures(&earlier, &login);
            let text = canonical_toml(&c.mac).expect("toml");
            assert!(text.contains("/app/login?lang=en&x=1"), "{case}: {text}");
        }
    }

    // `/` and an empty value carry nothing: left out and captured.
    for value in ["/", "%2F", ""] {
        let login = lone_login(
            &format!("next={value}"),
            &[],
            FORM,
            format!("{CREDS}&next={value}").as_bytes(),
        );
        left_out(value, &[], &login, "next", &[]);
    }

    // Not redirect fields: kept as on main.
    for field in ["redirect_uri", "redirect_url", "state", "RelayState"] {
        let login = lone_login(&format!("{field}=cb2024"), &[], FORM, CREDS.as_bytes());
        let c = build(&login, &[], options(&[])).expect("built");
        let text = canonical_toml(&c.mac).expect("toml");
        assert!(text.contains(&format!("{field}=")), "{field}: {text}");
    }
}

/// A query and an urlencoded body lose their redirect pairs whole and keep
/// every other byte; `?` goes when no pair is left, and `Content-Length`
/// follows the body.
#[test]
fn a_redirect_pair_is_cut_out_and_the_rest_kept() {
    let body = "a=1&next=%2Fxyzw&b=2&NEXT=3333&c";
    let flow = lone_login(
        "next=%2Fqrst&keep=1&Return=%2Fuvwx",
        &[],
        FORM,
        body.as_bytes(),
    );
    let out =
        redirect::without_redirects(&flow, &redirect::Budget::new(WORK_BUDGET)).expect("budget");
    assert!(out.unchecked.is_none(), "{:?}", out.unchecked);
    assert_eq!(out.flow.request_body, b"a=1&b=2&c");
    assert_eq!(
        out.flow.flow.request.headers.get(b"content-length"),
        Some(&b"9"[..])
    );
    let target = &out.flow.flow.request.line.as_ref().expect("line").target.0;
    assert_eq!(target.as_slice(), b"/app/login?keep=1");
    assert_eq!(out.dropped.len(), 4);

    let flow = lone_login("next=%2Fqrst", &[], FORM, CREDS.as_bytes());
    let out =
        redirect::without_redirects(&flow, &redirect::Budget::new(WORK_BUDGET)).expect("budget");
    let target = &out.flow.flow.request.line.as_ref().expect("line").target.0;
    assert_eq!(target.as_slice(), b"/app/login");

    // A short value on an earlier flow that is not kept refuses nothing.
    let other = loaded(
        1,
        "GET",
        "/static/site.css?next=ab",
        &[("Host", "app.example.test:8000")],
        "",
        200,
        &[("Content-Type", "text/css")],
        "body{}",
    );
    captures(&[other], &lone_login("", &[], FORM, CREDS.as_bytes()));
}

/// Class 1 (parameter-inventory caps): a redirect field past the parameter
/// limit is not read, so it could not be left out. The capture is refused,
/// naming the reason and no value, wherever the filler that uses up the
/// budget stands. One pair fewer, and `next` is read, left out and
/// captured (on main it is kept in the macro).
#[test]
fn class_1_a_redirect_field_past_a_limit_refuses_the_capture() {
    let at = shape::MAX_PARAMS - 2;
    let cookies = |n: usize| filler("c=1", n, "; ");
    let forwarded: Vec<(&str, &str)> = vec![("X-Forwarded-For", "10.0.0.1"); 100];
    let next = format!("{CREDS}&next={NEXT}");
    let body = |n: usize| format!("{CREDS}&{}&next={NEXT}", filler("f=1", n, "&"));
    let cases: Vec<(&str, Loaded, Loaded)> = vec![
        (
            "body",
            lone_login("", &[], FORM, body(at).as_bytes()),
            lone_login("", &[], FORM, body(at - 1).as_bytes()),
        ),
        (
            "query",
            lone_login(&filler("q=1", at, "&"), &[], FORM, next.as_bytes()),
            lone_login(&filler("q=1", at - 1, "&"), &[], FORM, next.as_bytes()),
        ),
        (
            "cookies",
            lone_login("", &[("Cookie", &cookies(at))], FORM, next.as_bytes()),
            lone_login("", &[("Cookie", &cookies(at - 1))], FORM, next.as_bytes()),
        ),
        (
            "headers",
            lone_login(
                &filler("q=1", at - 100, "&"),
                &forwarded,
                FORM,
                next.as_bytes(),
            ),
            lone_login(
                &filler("q=1", at - 100, "&"),
                &forwarded[1..],
                FORM,
                next.as_bytes(),
            ),
        ),
        (
            "query bytes",
            lone_login(
                &format!("pad={}&next={NEXT}", "a".repeat(shape::MAX_QUERY)),
                &[],
                FORM,
                CREDS.as_bytes(),
            ),
            lone_login(
                &format!("pad=aaaa&next={NEXT}"),
                &[],
                FORM,
                CREDS.as_bytes(),
            ),
        ),
    ];
    for (case, over, under) in cases {
        let (part, why) = refusal(case, &[], &over, &[NEXT]);
        assert_eq!(part, "request", "{case}");
        assert!(why.contains("parameters"), "{case}: {why}");
        left_out(case, &[], &under, "next", &[NEXT]);
    }
}

/// Class 2 (copies elsewhere): a removed value is in the secrecy set, so a
/// copy of it anywhere else in a kept step refuses the capture: a
/// `Referer` with it encoded once, twice or three times, or with `+` for a
/// space; an `Origin`; another header; another field; the path. With no
/// other copy, the capture is taken and the value is absent.
#[test]
fn class_2_a_copy_of_a_removed_value_elsewhere_refuses_the_capture() {
    let next = format!("{CREDS}&next={NEXT}");
    let page = "http://app.example.test:8000/app/login?next=";
    let referer = |value: &str| format!("{page}{value}");
    let (once, twice, thrice, plus) = (
        referer(NEXT),
        referer("%252Fredeem%252Fabc123x"),
        referer("%25252Fredeem%25252Fabc123x"),
        referer("%2Fgo+to%2Fabc123x"),
    );
    let refused_logins: Vec<(&str, Loaded)> = vec![
        (
            "referer once",
            lone_login("", &[("Referer", &once)], FORM, next.as_bytes()),
        ),
        (
            "referer twice",
            lone_login("", &[("Referer", &twice)], FORM, next.as_bytes()),
        ),
        (
            "referer three times",
            lone_login("", &[("Referer", &thrice)], FORM, next.as_bytes()),
        ),
        (
            "referer plus",
            lone_login(
                "",
                &[("Referer", &plus)],
                FORM,
                format!("{CREDS}&next=%2Fgo%20to%2Fabc123x").as_bytes(),
            ),
        ),
        (
            "origin",
            lone_login(
                "",
                &[("Origin", "http://app.example.test:8000/redeem/abc123x")],
                FORM,
                next.as_bytes(),
            ),
        ),
        (
            "header twice",
            lone_login(
                "",
                &[("X-Back", "%252Fredeem%252Fabc123x")],
                FORM,
                next.as_bytes(),
            ),
        ),
        (
            "field twice",
            lone_login(
                "",
                &[],
                FORM,
                format!("{next}&back=%252Fredeem%252Fabc123x").as_bytes(),
            ),
        ),
        (
            "query field",
            lone_login("back=%2Fredeem%2Fabc123x", &[], FORM, next.as_bytes()),
        ),
    ];
    for (case, login) in refused_logins {
        not_taken(case, &[], &login);
    }
    // The path of the step holds it.
    let mut in_path = lone_login("", &[], FORM, next.as_bytes());
    if let Some(line) = in_path.flow.request.line.as_mut() {
        line.target = "/app/redeem/abc123x/login".into();
    }
    not_taken("path", &[], &in_path);

    left_out(
        "plain",
        &[],
        &lone_login("", &[], FORM, next.as_bytes()),
        "next",
        &[NEXT],
    );
}

/// Class 3 (lossy UTF-8): a value whose bytes are not UTF-8 (`%FF`) is
/// read lossily, so no copy of it could be found; nor can a value cut at
/// the length a capture reads. The capture is refused, naming the field and
/// no value. Valid multibyte UTF-8 is read exactly, left out and captured.
#[test]
fn class_3_a_value_not_read_exactly_refuses_the_capture() {
    let bad = "%2Fredeem%2F%FFabc123x";
    let referer = format!("http://app.example.test:8000/app/login?next={bad}");
    let long = format!("%2F{}", "a".repeat(shape::MAX_VALUE + 8));
    let cases: Vec<(&str, Loaded, &str)> = vec![
        (
            "body",
            lone_login("", &[], FORM, format!("{CREDS}&next={bad}").as_bytes()),
            "UTF-8",
        ),
        (
            "body and referer",
            lone_login(
                "",
                &[("Referer", &referer)],
                FORM,
                format!("{CREDS}&next={bad}").as_bytes(),
            ),
            "UTF-8",
        ),
        (
            "query",
            lone_login(&format!("next={bad}"), &[], FORM, CREDS.as_bytes()),
            "UTF-8",
        ),
        (
            "raw byte",
            lone_login(
                "",
                &[],
                FORM,
                b"username=alice&password=alice-pass-1&next=/redeem/\xFEabc123x",
            ),
            "UTF-8",
        ),
    ];
    for (case, login, want) in cases {
        let (part, why) = refusal(case, &[], &login, &["%FF", "\u{FFFD}", "aaaa"]);
        assert_eq!(part, "redirect field `next`", "{case}");
        assert!(why.contains(want), "{case}: {why}");
    }
    // A value past `MAX_VALUE` cuts the analysis (bn-24zw), so the step is
    // refused as one a limit cuts, before its value is judged.
    let cut = lone_login("", &[], FORM, format!("{CREDS}&next={long}").as_bytes());
    let (part, why) = refusal("cut", &[], &cut, &["aaaa"]);
    assert_eq!(part, "request");
    assert!(why.contains("every value"), "{why}");
    for (case, login) in [
        (
            "body",
            lone_login(
                "",
                &[],
                FORM,
                format!("{CREDS}&next=%2Fcaf%C3%A9%2Fabc123x").as_bytes(),
            ),
        ),
        (
            "query",
            lone_login("next=%2Fcaf%C3%A9+x%2Fabc123x", &[], FORM, CREDS.as_bytes()),
        ),
    ] {
        left_out(case, &[], &login, "next", &["caf"]);
    }
}

/// Class 4 (short values): a value of 1 to 3 bytes cannot be searched for,
/// so a copy of it (a `Referer`) could not be found: the capture is
/// refused, naming the field and no value, with or without a copy. Only
/// `/` and an empty value are taken (see the positive test).
#[test]
fn class_4_a_short_value_refuses_the_capture() {
    let abc = "http://app.example.test:8000/app/login?next=abc";
    let cases: Vec<(&str, Loaded)> = vec![
        (
            "abc with a referer",
            lone_login(
                "",
                &[("Referer", abc)],
                FORM,
                format!("{CREDS}&next=abc").as_bytes(),
            ),
        ),
        (
            "abc",
            lone_login("", &[], FORM, format!("{CREDS}&next=abc").as_bytes()),
        ),
        (
            "/a",
            lone_login("", &[], FORM, format!("{CREDS}&next=%2Fa").as_bytes()),
        ),
        (
            "//",
            lone_login("", &[], FORM, format!("{CREDS}&next=//").as_bytes()),
        ),
        (
            "query xy",
            lone_login("next=xy", &[], FORM, CREDS.as_bytes()),
        ),
    ];
    for (case, login) in cases {
        let (part, why) = refusal(case, &[], &login, &["abc", "%2Fa", "xy"]);
        assert_eq!(part, "redirect field `next`", "{case}");
        assert!(why.contains("shorter than 4 bytes"), "{case}: {why}");
    }
}

/// Class 5 (nested percent-encoding): the value decoded once is final. One
/// that would decode again (a percent escape or a `+` left in it) is
/// refused, naming the field and no value, so neither a copy of its
/// further-decoded form nor a short value behind a second encoding slips
/// past. A copy encoded four times (past the three rounds the macro check
/// reads) refuses the capture too.
#[test]
fn class_5_a_value_that_would_decode_again_refuses_the_capture() {
    let twice = "%252Fredeem%252Fabc123x";
    let cases: Vec<(&str, Loaded)> = vec![
        (
            "twice with a decoded copy",
            lone_login(
                "",
                &[("X-Back", "/redeem/abc123x")],
                FORM,
                format!("{CREDS}&next={twice}").as_bytes(),
            ),
        ),
        (
            "twice",
            lone_login("", &[], FORM, format!("{CREDS}&next={twice}").as_bytes()),
        ),
        (
            "short twice",
            lone_login("", &[], FORM, format!("{CREDS}&next=%252Fa").as_bytes()),
        ),
        (
            "three times",
            lone_login(
                "",
                &[],
                FORM,
                format!("{CREDS}&next=%25252Fredeem%25252Fabc123x").as_bytes(),
            ),
        ),
        (
            "plus",
            lone_login("", &[], FORM, format!("{CREDS}&next=%2Fa%2Bbcd").as_bytes()),
        ),
        (
            "query twice",
            lone_login(&format!("next={twice}"), &[], FORM, CREDS.as_bytes()),
        ),
    ];
    for (case, login) in cases {
        let (part, why) = refusal(case, &[], &login, &["%25", "%2F", "bcd"]);
        assert_eq!(part, "redirect field `next`", "{case}");
        assert!(why.contains("still encoded"), "{case}: {why}");
    }
    // A copy encoded four times, which the macro check's three rounds do
    // not reach, in a header and in another field.
    let four = "%2525252Fredeem%2525252Fabc123x";
    for (case, login) in [
        (
            "header",
            lone_login(
                "",
                &[("X-Back", four)],
                FORM,
                format!("{CREDS}&next={NEXT}").as_bytes(),
            ),
        ),
        (
            "field",
            lone_login(
                "",
                &[],
                FORM,
                format!("{CREDS}&next={NEXT}&back={four}").as_bytes(),
            ),
        ),
    ] {
        let (part, why) = refusal(case, &[], &login, &[four]);
        assert_eq!(part, "macro", "{case}");
        assert!(why.contains("more deeply"), "{case}: {why}");
    }
    // Four layers of other text, with no redirect field: taken as on main.
    captures(
        &[],
        &lone_login("", &[("X-Back", "%2525252Fzz")], FORM, CREDS.as_bytes()),
    );
}

/// A multipart body of `parts` (name, content), boundary `XyZ`, CRLF lines.
fn multipart_body(parts: &[(&str, &str)]) -> Vec<u8> {
    let mut body = String::new();
    for (name, content) in parts {
        body.push_str("--XyZ\r\nContent-Disposition: form-data; name=\"");
        body.push_str(name);
        body.push_str("\"\r\n\r\n");
        body.push_str(content);
        body.push_str("\r\n");
    }
    body.push_str("--XyZ--\r\n");
    body.into_bytes()
}

/// Class 6 (multipart): a multipart body is never cut. A redirect field in
/// one refuses the capture, whatever its value, and so does a body whose
/// parts teapot cannot delimit or read for certain: a boundary inside a
/// value (bn-26rd's unanchored search), a bare LF, a part with no blank
/// line, raw part headers that name a redirect field anywhere, use RFC 2231
/// `*=`, a backslash or a percent escape, a disposition read only in part,
/// a declared multipart with no boundary read, a boundary named twice. No
/// error holds a value. A multipart login with no redirect field is
/// captured.
#[test]
#[allow(
    clippy::too_many_lines,
    reason = "every multipart case beside the login still captured"
)]
fn class_6_a_multipart_redirect_field_or_an_unreadable_body_refuses_the_capture() {
    let user = ("username", "alice");
    let pass = ("password", "alice-pass-1");
    let kind = "multipart/form-data; boundary=XyZ";
    let head = |disposition: &str| -> Vec<u8> {
        format!(
            "--XyZ\r\nContent-Disposition: form-data; name=\"username\"\r\n\r\nalice\r\n--XyZ\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\nalice-pass-1\r\n--XyZ\r\n{disposition}\r\n\r\n/redeem/abc123x\r\n--XyZ--\r\n"
        )
        .into_bytes()
    };
    let extensions = "x=a; ".repeat(16);
    let cases: Vec<(&str, &str, Vec<u8>, &str)> = vec![
        (
            "named next",
            kind,
            multipart_body(&[user, pass, ("next", "/redeem/abc123x")]),
            "redirect field `next`",
        ),
        (
            "returnTo first",
            kind,
            multipart_body(&[("ReturnTo", "/redeem/abc123x"), user, pass]),
            "redirect field `returnTo`",
        ),
        (
            "boundary inside a value",
            kind,
            multipart_body(&[user, pass, ("note", "/safe--XyZcapability-abc123x")]),
            "multipart body",
        ),
        (
            "a part hidden in a value",
            kind,
            multipart_body(&[
                user,
                pass,
                (
                    "note",
                    "x--XyZ\r\nContent-Disposition: form-data; name=\"note2\"\r\n\r\n/redeem/abc123x",
                ),
            ]),
            "multipart body",
        ),
        (
            "bare LF",
            kind,
            b"--XyZ\nContent-Disposition: form-data; name=\"username\"\n\nalice\n--XyZ\nContent-Disposition: form-data; name=\"password\"\n\nalice-pass-1\n--XyZ\nContent-Disposition: form-data; name=\"note\"\n\n/redeem/abc123x\n--XyZ--\n".to_vec(),
            "multipart body",
        ),
        (
            "named next with another parameter first",
            kind,
            head("Content-Disposition: form-data; x0=a; name=\"next\""),
            "redirect field `next`",
        ),
        (
            "rfc 2231",
            kind,
            head("Content-Disposition: form-data; name*=utf-8''next"),
            "multipart body",
        ),
        (
            "backslash",
            kind,
            head("Content-Disposition: form-data; name=\"ne\\xt\""),
            // The one reader does not read a backslash in a quoted value
            // (bn-26rd, th-s9c2x4), so the part is no field it can name.
            "multipart body",
        ),
        (
            "backslash, another name",
            kind,
            head("Content-Disposition: form-data; name=\"no\\te\""),
            "multipart body",
        ),
        (
            "percent",
            kind,
            head("Content-Disposition: form-data; name=\"n%65xt\""),
            "redirect field `next`",
        ),
        (
            "name in another header",
            kind,
            head("Content-Disposition: form-data; name=\"note\"\r\nX-Field: Redirect_To"),
            "multipart body",
        ),
        (
            "no blank line",
            kind,
            b"--XyZ\r\nContent-Disposition: form-data; name=\"username\"\r\n\r\nalice\r\n--XyZ\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\nalice-pass-1\r\n--XyZ\r\nContent-Disposition: form-data; name=\"note\"\r\n--XyZ--\r\n".to_vec(),
            "multipart body",
        ),
        (
            "disposition read in part",
            kind,
            head(&format!("Content-Disposition: form-data; {extensions}name=\"next\"")),
            "multipart body",
        ),
        (
            "boundary named twice",
            "multipart/form-data; boundary=XyZ; boundary=Other",
            multipart_body(&[user, pass, ("note", "/redeem/abc123x")]),
            // The gate doubts a type that names `boundary` twice, so the
            // body is one teapot cannot read.
            "body",
        ),
    ];
    for (case, content_type, body, want) in cases {
        let login = lone_login("", &[], content_type, &body);
        let (part, _) = refusal(case, &[], &login, &["capability"]);
        assert_eq!(part, want, "{case}");
    }
    // A declared multipart body with no boundary teapot reads is not a
    // login it reads; on a kept earlier step it refuses the capture.
    let page = kept_page(
        "multipart/form-data",
        &multipart_body(&[("next", "/redeem/abc123x")]),
    );
    let login = lone_login("", &[], FORM, FORM_BODY.as_bytes());
    let (part, _) = refusal("declared, no boundary", &[page], &login, &[]);
    // The gate reads no body for a multipart type without a boundary.
    assert_eq!(part, "body");
    let plain = lone_login(
        "",
        &[],
        kind,
        b"--XyZ\r\nContent-Disposition: form-data; name=\"username\"\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nalice\r\n--XyZ\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\nalice-pass-1\r\n--XyZ--\r\n",
    );
    let c = captures(&[], &plain);
    let text = canonical_toml(&c.mac).expect("toml");
    assert!(text.contains("XyZ"), "{text}");
}

/// Class 7 (JSON), the field itself: a JSON body is never cut. A redirect
/// key at any depth, in any case or spelled with escapes, refuses the
/// capture; so does any key a later duplicate would hide from a map, any
/// duplicate key, bytes after the value, a declared JSON body that does not
/// parse, and nesting past what is read. No error holds a value. A plain
/// JSON login is captured, with or without a query `next`.
#[test]
fn class_7_a_json_redirect_field_or_an_unwalkable_body_refuses_the_capture() {
    let creds = r#""username":"alice","password":"alice-pass-1""#;
    let deep = format!("{}1{}", "[".repeat(200), "]".repeat(200));
    let cases: Vec<(&str, Loaded, &str)> = vec![
        (
            "top level",
            json_login("", &format!(r#"{{{creds},"next":"/redeem/abc123x"}}"#)),
            "redirect field `next`",
        ),
        (
            "escaped key",
            json_login("", &format!(r#"{{{creds},"next":"/redeem/abc123x"}}"#)),
            "redirect field `next`",
        ),
        (
            "nested, any case",
            json_login(
                "",
                &format!(r#"{{"user":{{{creds}}},"opts":[{{"ReturnTo":"\/redeem\/abc123x"}}]}}"#),
            ),
            "redirect field `returnTo`",
        ),
        (
            "hidden by a duplicate",
            json_login(
                "",
                &format!(r#"{{{creds},"meta":{{"next":"/redeem/abc123x"}},"meta":{{}}}}"#),
            ),
            "redirect field `next`",
        ),
        (
            "duplicate at top level",
            json_login("", &format!(r#"{{{creds},"lang":"en","lang":"fr"}}"#)),
            "JSON body",
        ),
        (
            "duplicate nested",
            json_login("", &format!(r#"{{{creds},"o":{{"a":1,"a":2}}}}"#)),
            "JSON body",
        ),
        (
            "duplicate after unescaping",
            json_login("", &format!(r#"{{{creds},"lang":"en","lang":"fr"}}"#)),
            "JSON body",
        ),
    ];
    for (case, login, want) in cases {
        let (part, _) = refusal(case, &[], &login, &[]);
        assert_eq!(part, want, "{case}");
    }
    // A body that does not read whole is not a login teapot reads, or it
    // refuses; either way nothing is written and no value is shown.
    for (case, body) in [
        (
            "trailing bytes",
            format!("{{{creds}}} next=/redeem/abc123x"),
        ),
        (
            "unparseable",
            format!(r#"{{{creds},"next":"/redeem/abc123x""#),
        ),
    ] {
        let err = build(&json_login("", &body), &[], options(&[])).expect_err(case);
        let text = format!("{err}\n{err:?}");
        for needle in NEEDLES {
            assert!(!text.contains(needle), "{case}: holds {needle}: {text}");
        }
    }
    // The same on a kept earlier step, which is no login: refused, and so
    // is nesting past what is read.
    let login = lone_login("", &[], FORM, FORM_BODY.as_bytes());
    for (case, body) in [
        (
            "trailing bytes",
            r#"{"a":1} next=/redeem/abc123x"#.to_owned(),
        ),
        ("nested past the depth read", format!(r#"{{"o":{deep}}}"#)),
    ] {
        let page = kept_page("application/json", body.as_bytes());
        let (part, _) = refusal(case, &[page], &login, &[]);
        assert_eq!(part, "JSON body", "{case}");
    }

    let plain = format!(r#"{{{creds},"lang":"en"}}"#);
    for (case, query) in [
        ("no next", "lang=en"),
        ("query next", &format!("next={NEXT}") as &str),
    ] {
        let c = captures(&[], &json_login(query, &plain));
        let all = everything(&c);
        for needle in NEEDLES.iter().chain(&["next="]) {
            assert!(!all.contains(needle), "{case}: holds {needle}:\n{all}");
        }
    }
}

/// Class 7 (JSON), copies: with the field left out of the query, a JSON key
/// or string is read through JSON's escapes and then in the forms the macro
/// check reads. A copy of the removed value in any of them refuses the
/// capture, and so does text still encoded past those rounds; escapes and
/// percent layers combined, in a key, duplicates included. JSON text with
/// ordinary percent signs is captured.
#[test]
fn class_7_a_json_copy_of_a_removed_value_refuses_the_capture() {
    let next = format!("next={NEXT}");
    let login =
        |back: &str| format!(r#"{{"username":"alice","password":"alice-pass-1","back":"{back}"}}"#);
    let cases: Vec<(&str, Loaded)> = vec![
        ("plain", json_login(&next, &login("/redeem/abc123x"))),
        (
            "escaped slash",
            json_login(&next, &login("\\/redeem\\/abc123x")),
        ),
        (
            "unicode escapes",
            json_login(&next, &login("\\u002fredeem\\u002f\\u0061bc123x")),
        ),
        (
            "twice",
            json_login(&next, &login("%252Fredeem%252Fabc123x")),
        ),
        (
            "three times",
            json_login(&next, &login("%25252Fredeem%25252Fabc123x")),
        ),
        (
            "mixed-case hex",
            json_login(&next, &login("%252fredeem%252Fabc123x")),
        ),
        (
            "in a key",
            json_login(
                &next,
                r#"{"username":"alice","password":"alice-pass-1","%252Fredeem%252Fabc123x":1}"#,
            ),
        ),
        (
            "plus",
            json_login(
                "next=%2Fgo%20to%2Fabc123x",
                &login("%252Fgo+t\\u006f%252Fabc123x"),
            ),
        ),
        ("four layers", json_login(&next, &login("%2525252Fzz"))),
        (
            "twice, escaped",
            json_login(&next, &login("%252F\\u0072edeem%252Fabc123x")),
        ),
        (
            "three times, escaped",
            json_login(&next, &login("%25252F\\u0072edeem%25252Fabc123x")),
        ),
        (
            "four layers, escaped",
            json_login(&next, &login("%2525252F\\u0072edeem%2525252Fabc123x")),
        ),
        (
            "in an array of a nested object",
            json_login(
                &next,
                r#"{"username":"alice","password":"alice-pass-1","o":{"l":["x","/redeem/abc123x"]}}"#,
            ),
        ),
    ];
    for (case, login) in cases {
        match build(&login, &[], options(&[])) {
            Ok(c) => {
                // The raw text holds the copy: the macro check refuses it.
                let text = canonical_toml(&c.mac).expect("toml");
                assert!(c.leaks(&c.mac, text.as_bytes()), "{case}: taken:\n{text}");
            }
            Err(err) => {
                let CaptureError::Unwritable { part, .. } = &err else {
                    panic!("{case}: {err:?}");
                };
                assert!(part == "JSON body" || part == "macro", "{case}: {err}");
                let text = format!("{err}\n{err:?}");
                for needle in NEEDLES.iter().chain(&["%25"]) {
                    assert!(!text.contains(needle), "{case}: holds {needle}: {text}");
                }
            }
        }
    }
    let ordinary = login("50%25 off, see %2Fsale");
    for (case, query) in [
        ("no redirect", "lang=en"),
        ("a redirect", "next=%2Fdashboard"),
    ] {
        let c = captures(&[], &json_login(query, &ordinary));
        let text = canonical_toml(&c.mac).expect("toml");
        assert!(!text.contains("dashboard"), "{case}: {text}");
    }
}

/// A body teapot cannot read for certain: two `Content-Type` headers, or a
/// content encoding it did not decode. A kept step with one refuses the
/// capture; it could hide a redirect field.
#[test]
fn a_body_teapot_cannot_read_for_certain_refuses_the_capture() {
    let body = format!("{CREDS}&next={NEXT}");
    let two = lone_login(
        "",
        &[("Content-Type", "application/json")],
        FORM,
        body.as_bytes(),
    );
    let (part, why) = refusal("two content types", &[], &two, &[]);
    assert_eq!(part, "body");
    assert!(why.contains("Content-Type"), "{why}");

    let mut page = kept_page(FORM, b"zz-next=opaque");
    page.flow
        .request
        .headers
        .push(b"Content-Encoding".to_vec(), b"br".to_vec());
    let login = lone_login("", &[], FORM, FORM_BODY.as_bytes());
    let (part, why) = refusal("undecoded", &[page], &login, &[]);
    assert_eq!(part, "body");
    assert!(why.contains("content-encoded"), "{why}");
}

/// A redirect field a server reads where teapot's parser would not: a name
/// PHP rewrites (`redirect.to` is `WordPress`'s `redirect_to`, `next[]`,
/// a leading space) is left out like the plain name; a pair after a `;`
/// (some servers split there), or `next=` in a body teapot does not read as
/// fields, refuses the capture; so does a JSON body behind a byte order
/// mark, which `serde_json` does not read.
#[test]
fn a_redirect_field_another_parser_reads_is_left_out_or_refused() {
    for (case, query, body, field) in [
        (
            "redirect.to",
            "",
            format!("{CREDS}&redirect.to={NEXT}"),
            "redirect_to",
        ),
        (
            "next[]",
            &format!("next[]={NEXT}") as &str,
            CREDS.to_owned(),
            "next",
        ),
        (
            "leading space",
            "",
            format!("{CREDS}&%20return_to={NEXT}"),
            "return_to",
        ),
    ] {
        left_out(
            case,
            &[],
            &lone_login(query, &[], FORM, body.as_bytes()),
            field,
            &[NEXT],
        );
    }
    for (case, login) in [
        (
            "query semicolon",
            lone_login(&format!("a=1;next={NEXT}"), &[], FORM, CREDS.as_bytes()),
        ),
        (
            "body semicolon",
            lone_login("", &[], FORM, format!("{CREDS}&a=1;Next={NEXT}").as_bytes()),
        ),
    ] {
        let (part, why) = refusal(case, &[], &login, &[NEXT]);
        assert_eq!(part, "redirect field `next`", "{case}");
        assert!(why.contains("`;`"), "{case}: {why}");
    }
    let login = lone_login("", &[], FORM, FORM_BODY.as_bytes());
    let xml = kept_page(
        "application/xml",
        br#"<a href="/app?next=/redeem/abc123x"/>"#,
    );
    let (part, why) = refusal("body not read as fields", &[xml], &login, &[]);
    assert_eq!(part, "body");
    assert!(why.contains("cannot read for redirect fields"), "{why}");
    let bom = kept_page(
        "application/json",
        b"\xEF\xBB\xBF{\"next\":\"/redeem/abc123x\"}",
    );
    let (part, _) = refusal("byte order mark", &[bom], &login, &[]);
    assert_eq!(part, "JSON body");
}

/// Review th-ab9o7x: a pair name the parser caps (`MAX_NAME`, or the raw
/// cap before decoding) may hide a redirect name past the cut, so any query
/// or urlencoded pair whose raw or decoded name reaches `MAX_NAME` refuses
/// the capture, naming the part and no value: at, one past and far past
/// the limit, raw and decoded, with `+` and `%20` leading spaces, in the
/// query and the body. A short leading-space name is still left out.
#[test]
fn th_ab9o7x_a_name_at_the_length_limit_refuses_the_capture() {
    let max = shape::MAX_NAME;
    let pad = |unit: &str, n: usize| unit.repeat(n);
    let names: Vec<(&str, String)> = vec![
        ("plus, decoded at", format!("{}next", pad("+", max - 4))),
        (
            "plus, decoded one past",
            format!("{}next", pad("+", max - 3)),
        ),
        ("plus, far past", format!("{}next", pad("+", 4 * max + 10))),
        // `%20` is three raw bytes for one decoded byte.
        ("%20, raw at", format!("{}next", pad("%20", (max - 4) / 3))),
        ("%20, decoded at", format!("{}next", pad("%20", max - 4))),
        ("%20, far past", format!("{}next", pad("%20", 4 * max))),
        ("another name at", "a".repeat(max)),
    ];
    for (case, name) in &names {
        for (place, login) in [
            (
                "query",
                lone_login(&format!("{name}={NEXT}"), &[], FORM, CREDS.as_bytes()),
            ),
            (
                "body",
                lone_login("", &[], FORM, format!("{CREDS}&{name}={NEXT}").as_bytes()),
            ),
        ] {
            let case = format!("{place}, {case}");
            let (part, why) = refusal(&case, &[], &login, &[NEXT]);
            assert!(part == place || part == "request", "{case}: {part}: {why}");
        }
    }
    for name in ["+next", "%20%20next"] {
        let login = lone_login(&format!("{name}={NEXT}"), &[], FORM, CREDS.as_bytes());
        left_out(name, &[], &login, "next", &[NEXT]);
    }
}

/// The spellings one name normaliser reads as a redirect field, and the
/// field each names: case, percent escapes (up to three rounds), `+` and
/// `%20` for a space, leading and trailing spaces, `.` and space as `_`, a
/// `[...]` suffix.
const SPELLINGS: [(&str, &str); 14] = [
    ("NeXt", "next"),
    ("%6eext", "next"),
    ("%256Eext", "next"),
    ("+next", "next"),
    ("%20next+", "next"),
    ("next[]", "next"),
    ("next%5B%5D", "next"),
    ("return_to[x]", "return_to"),
    ("redirect.to", "redirect_to"),
    ("redirect+to", "redirect_to"),
    ("redirect%20to", "redirect_to"),
    ("redirect%2Eto", "redirect_to"),
    ("Return.Url", "return_url"),
    ("redirect[to", "redirect"),
];

/// `login` is refused with no value in the error, or (a body teapot reads
/// as fields after all) captured with the value left out and nothing
/// leaked.
fn kept_out(case: &str, earlier: &[Loaded], login: &Loaded) {
    match build(login, earlier, options(&[])) {
        Err(err) => {
            let text = format!("{err}\n{err:?}");
            for needle in NEEDLES.iter().chain(&[NEXT]) {
                assert!(!text.contains(needle), "{case}: holds {needle}: {text}");
            }
        }
        Ok(c) => {
            let all = everything(&c);
            let text = canonical_toml(&c.mac).expect("toml");
            assert!(
                !all.contains("abc123x") && !c.leaks(&c.mac, text.as_bytes()),
                "{case}: built:\n{all}"
            );
        }
    }
}

/// Review th-2kegf3: every place a field name is judged uses the one
/// normaliser, so each spelling it accepts is a redirect field in every
/// place: left out of the query and an urlencoded body; refused after a
/// `;` in either, in a body teapot does not read as fields (at its start,
/// after `&`, `;` or a line end), as a JSON key and as a multipart part
/// name. A name still encoded after three rounds refuses the capture.
#[test]
fn th_2kegf3_every_spelling_of_a_redirect_name_is_judged_alike_everywhere() {
    let login_only = lone_login("", &[], FORM, FORM_BODY.as_bytes());
    for (spelling, field) in SPELLINGS {
        let case = |place: &str| format!("{place}: {spelling}");
        left_out(
            &case("query"),
            &[],
            &lone_login(&format!("{spelling}={NEXT}"), &[], FORM, CREDS.as_bytes()),
            field,
            &[NEXT],
        );
        left_out(
            &case("body"),
            &[],
            &lone_login(
                "",
                &[],
                FORM,
                format!("{CREDS}&{spelling}={NEXT}").as_bytes(),
            ),
            field,
            &[NEXT],
        );
        let refused_logins: Vec<(String, Vec<Loaded>, Loaded)> = vec![
            (
                case("query after ;"),
                vec![],
                lone_login(
                    &format!("a=1;{spelling}={NEXT}"),
                    &[],
                    FORM,
                    CREDS.as_bytes(),
                ),
            ),
            (
                case("body after ;"),
                vec![],
                lone_login(
                    "",
                    &[],
                    FORM,
                    format!("{CREDS}&a=1;{spelling}={NEXT}").as_bytes(),
                ),
            ),
            (
                case("text body, start"),
                vec![kept_page(
                    "text/plain",
                    format!("{spelling}=/redeem/abc123x").as_bytes(),
                )],
                login_only.clone(),
            ),
            (
                case("text body, after a line end"),
                vec![kept_page(
                    "text/plain",
                    format!("hello\r\n{spelling}=/redeem/abc123x").as_bytes(),
                )],
                login_only.clone(),
            ),
            (
                case("json key"),
                vec![],
                json_login(
                    "",
                    &format!(
                        r#"{{"username":"alice","password":"alice-pass-1","{spelling}":"/redeem/abc123x"}}"#
                    ),
                ),
            ),
            (
                case("multipart name"),
                vec![],
                lone_login(
                    "",
                    &[],
                    "multipart/form-data; boundary=XyZ",
                    &multipart_body(&[
                        ("username", "alice"),
                        ("password", "alice-pass-1"),
                        (spelling, "/redeem/abc123x"),
                    ]),
                ),
            ),
        ];
        for (case, earlier, login) in refused_logins {
            kept_out(&case, &earlier, &login);
        }
    }
    let deep = lone_login(&format!("%2525256eext={NEXT}"), &[], FORM, CREDS.as_bytes());
    let (part, why) = refusal("encoded four times", &[], &deep, &[NEXT]);
    assert_eq!(part, "query");
    assert!(why.contains("encoded"), "{why}");
}

/// Review th-361s7r: an RFC 2231 continued or extended parameter (`name*0=ne;
/// name*1=xt`, `name*=utf-8''next`, `filename*`) lets a MIME reader rebuild
/// a name teapot's reader never sees, so any `*` in a part's header block
/// (or the `Content-Type`) refuses the capture, as does a disposition with
/// two parameters whose name starts with `name`. Every redirect name, split
/// at several bytes, token and quoted, reordered, with an index missing.
#[test]
fn th_361s7r_a_continued_or_doubled_name_parameter_refuses_the_capture() {
    let kind = "multipart/form-data; boundary=XyZ";
    let body = |disposition: &str| -> Vec<u8> {
        format!(
            "--XyZ\r\nContent-Disposition: form-data; name=\"username\"\r\n\r\nalice\r\n--XyZ\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\nalice-pass-1\r\n--XyZ\r\n{disposition}\r\n\r\n/redeem/abc123x\r\n--XyZ--\r\n"
        )
        .into_bytes()
    };
    let mut dispositions: Vec<String> = Vec::new();
    for field in REDIRECT_FIELDS {
        for at in [1, field.len() / 2, field.len() - 1] {
            let (a, b) = field.split_at(at);
            dispositions.extend([
                format!("Content-Disposition: form-data; name*0={a}; name*1={b}"),
                format!("Content-Disposition: form-data; name*0=\"{a}\"; name*1=\"{b}\""),
                format!("Content-Disposition: form-data; name*1={b}; name*0={a}"),
                format!("Content-Disposition: form-data; name*0={a}; name*2={b}"),
                format!("Content-Disposition: form-data; name*0*=utf-8''{a}; name*1={b}"),
            ]);
        }
        dispositions.push(format!(
            "Content-Disposition: form-data; name=\"note\"; filename*=utf-8''{field}"
        ));
    }
    dispositions.extend([
        "Content-Disposition: form-data; name=\"note\"; name=\"next\"".to_owned(),
        "Content-Disposition: form-data; name=\"note\"; NAME =\"other\"".to_owned(),
        "Content-Disposition: form-data; name=\"note\"\r\nContent-Disposition: form-data; name=\"other\"".to_owned(),
    ]);
    for disposition in &dispositions {
        let login = lone_login("", &[], kind, &body(disposition));
        let (part, _) = refusal(disposition, &[], &login, &[]);
        assert!(
            part == "multipart body" || part.starts_with("redirect field"),
            "{disposition}: {part}"
        );
    }
    // A continued boundary parameter.
    let login = lone_login(
        "",
        &[],
        "multipart/form-data; boundary*0=Xy; boundary*1=Z",
        &body("Content-Disposition: form-data; name=\"note\""),
    );
    match build(&login, &[], options(&[])) {
        Ok(c) => panic!("built: {}", everything(&c)),
        Err(e) => assert!(!format!("{e:?}").contains("abc123x"), "{e:?}"),
    }
    // One plain name parameter and a filename are still captured.
    captures(
        &[],
        &lone_login(
            "",
            &[],
            kind,
            &body("Content-Disposition: form-data; name=\"note\"; filename=\"a.txt\""),
        ),
    );
}

/// `/redeem/go+to/abc123x` percent-encoded `layers` times whole.
fn plus_layers(layers: usize) -> String {
    let mut text = "/redeem/go+to/abc123x".to_owned();
    for _ in 0..layers {
        text = text
            .replace('%', "%25")
            .replace('/', "%2F")
            .replace('+', "%2B");
    }
    text
}

/// Review th-3k08yf: the forms read stop after three percent rounds; the
/// transformations left at that frontier (`+` as a space, one more percent
/// round) are read too, for every macro literal and every JSON key and
/// string. A copy of `/redeem/go to/abc123x` spelled with `+`, `%2B`,
/// `%252B` or `%25252B` (and mixed with `%20`) refuses the capture in a URL,
/// a header, a form field, a text body, a base64 body, a JSON string and a
/// JSON key. A literal that merely holds a `+` (base64) is captured.
#[test]
#[allow(clippy::too_many_lines, reason = "each spelling in each place")]
fn th_3k08yf_a_copy_at_the_plus_frontier_refuses_the_capture() {
    let next = "next=%2Fredeem%2Fgo%20to%2Fabc123x";
    let mut copies: Vec<String> = (0..=3).map(plus_layers).collect();
    // Mixed depths, and `%20` beside `%2B`.
    copies.push("%25252Fredeem%2Fgo%25252Bto%2Fabc123x".to_owned());
    copies.push("%2520%25252Fredeem%2Fgo%25252Bto%2Fabc123x".to_owned());
    let login_only = lone_login(next, &[], FORM, FORM_BODY.as_bytes());
    for copy in &copies {
        let case = |place: &str| format!("{place}: {copy}");
        let mut base64 = b"\xFF\x01 ".to_vec();
        base64.extend_from_slice(copy.as_bytes());
        let cases: Vec<(String, Vec<Loaded>, Loaded)> = vec![
            (
                case("url"),
                vec![],
                lone_login(&format!("{next}&back={copy}"), &[], FORM, CREDS.as_bytes()),
            ),
            (
                case("header"),
                vec![],
                lone_login(next, &[("X-Back", copy)], FORM, CREDS.as_bytes()),
            ),
            (
                case("form"),
                vec![],
                lone_login(next, &[], FORM, format!("{CREDS}&back={copy}").as_bytes()),
            ),
            (
                case("text body"),
                vec![kept_page("text/plain", format!("see {copy}").as_bytes())],
                login_only.clone(),
            ),
            (
                case("base64 body"),
                vec![kept_page("application/octet-stream", &base64)],
                login_only.clone(),
            ),
            (
                case("json string"),
                vec![],
                json_login(
                    next,
                    &format!(r#"{{"username":"alice","password":"alice-pass-1","back":"{copy}"}}"#),
                ),
            ),
            (
                case("json key"),
                vec![],
                json_login(
                    next,
                    &format!(r#"{{"username":"alice","password":"alice-pass-1","{copy}":1}}"#),
                ),
            ),
        ];
        for (case, earlier, login) in cases {
            not_taken(&case, &earlier, &login);
        }
    }
    // A literal with `+` and nothing else encoded is no refusal.
    for login in [
        lone_login(
            "next=%2Fdashboard",
            &[("X-Data", "ab+cd/ef+gh==")],
            FORM,
            CREDS.as_bytes(),
        ),
        lone_login(
            "next=%2Fdashboard",
            &[],
            FORM,
            format!("{CREDS}&blob=ab%2Bcd%2Fef%2B%2B%3D%3D").as_bytes(),
        ),
    ] {
        captures(&[], &login);
    }
}

/// The most texts a removed value is tested against in these logins: the
/// macro, and the session's secrets and learned cookies.
const SINKS: usize = 6;

/// Review th-3p9mvf: only the removed values of flows that become steps are
/// searched for, each once, and there are at most `MAX_REMOVED` of them.
/// `MAX_EARLIER_FLOWS` earlier flows that are not kept, each with 250
/// unique long `next` values, add nothing: the work the redirect checks do
/// stays at one value. A login with 65 distinct values refuses the capture
/// (part `redirect fields`, no value); 64 are captured, with at most 64
/// value tests.
#[test]
fn th_3p9mvf_removed_values_are_bounded_and_searched_once() {
    let work = || redirect::WORK.with(std::cell::Cell::get);
    let earlier: Vec<Loaded> = (0..MAX_EARLIER_FLOWS)
        .map(|i| {
            let query: Vec<String> = (0..250)
                .map(|j| format!("next=%2Fz{i:03}x{j:03}{}", "q".repeat(180)))
                .collect();
            loaded(
                10 + i as u64,
                "GET",
                &format!("/static/{i}.css?{}", query.join("&")),
                &[("Host", "app.example.test:8000")],
                "",
                200,
                &[("Content-Type", "text/css")],
                "body{}",
            )
        })
        .collect();
    let mut login = lone_login("next=%2Fdashboard", &[], FORM, CREDS.as_bytes());
    login.flow.id = FlowId(99);
    let before = work();
    let c = captures(&earlier, &login);
    let spent = work() - before;
    // One value, tested once against the macro's prepared forms and once
    // against each session sink (its secrets, cookies, header).
    assert!(spent <= SINKS, "{spent} value tests");
    let all = everything(&c);
    assert!(!all.contains("qqqq") && !all.contains("dashboard"), "{all}");

    let values = |n: usize| -> String {
        (0..n)
            .map(|j| format!("next=%2Fv{j:03}-{}", "w".repeat(8)))
            .collect::<Vec<_>>()
            .join("&")
    };
    let over = lone_login("", &[], FORM, format!("{CREDS}&{}", values(65)).as_bytes());
    let (part, _) = refusal("65 values", &[], &over, &["wwww"]);
    assert_eq!(part, "redirect fields");
    let under = lone_login("", &[], FORM, format!("{CREDS}&{}", values(64)).as_bytes());
    let before = work();
    left_out("64 values", &[], &under, "next", &["wwww"]);
    let spent = work() - before;
    // `left_out` builds twice (`captures` and the proposal's capture).
    assert!(
        spent <= 2 * SINKS * redirect::MAX_REMOVED,
        "{spent} value tests"
    );
}

/// `/redeem/abc123x`, the value of `next=` in [`NEXT`], as sent.
const NEXT_VALUE: &str = "/redeem/abc123x";

/// `build` with `options` refused for a copy of the removed value in the
/// session's `kind` sink (review th-3p9mvf): part `redirect fields`, the
/// sink named, no value.
fn sink_refusal(case: &str, login: &Loaded, hidden: &[String], kind: &str) {
    match build(login, &[], options(hidden)) {
        Ok(c) => panic!("{case}: built:\n{}", everything(&c)),
        Err(err) => {
            let CaptureError::Unwritable { part, why, .. } = &err else {
                panic!("{case}: {err:?}");
            };
            assert_eq!(part, "redirect fields", "{case}: {why}");
            assert!(why.contains(&format!("in a {kind}")), "{case}: {why}");
            let text = format!("{err}\n{err:?}");
            for needle in ["abc123x", "redeem"] {
                assert!(!text.contains(needle), "{case}: holds {needle}: {text}");
            }
        }
    }
}

/// Review th-3p9mvf (session-owned replay state): the session stores and
/// sends more than the macro. A removed redirect value that is also a
/// password, a `--hide-field` value, a sensitive unexplained field, a
/// learned `Set-Cookie` or the bearer `Authorization` header refuses the
/// capture, as it is and percent-encoded, with no secret-reference
/// exemption; each control (another value) is captured.
#[test]
#[allow(clippy::too_many_lines, reason = "one case per sink")]
fn th_3p9mvf_a_removed_value_the_session_would_keep_refuses_the_capture() {
    let enc = NEXT_VALUE.replace('/', "%2F");
    let twice = enc.replace('%', "%25");
    let hide = vec!["tenant".to_owned()];
    for copy in [enc.as_str(), twice.as_str()] {
        // A password.
        let login = lone_login(
            "",
            &[],
            FORM,
            format!("username=alice&password={copy}&next={NEXT}").as_bytes(),
        );
        sink_refusal("password", &login, &[], "secret");
        // A `--hide-field` value.
        let login = lone_login(
            "",
            &[],
            FORM,
            format!("{CREDS}&tenant={copy}&next={NEXT}").as_bytes(),
        );
        sink_refusal("hide-field", &login, &hide, "secret");
        // A sensitive field nothing explains.
        let login = lone_login(
            "",
            &[],
            FORM,
            format!("{CREDS}&api_key={copy}&next={NEXT}").as_bytes(),
        );
        sink_refusal("sensitive field", &login, &[], "secret");
        // A learned cookie.
        let mut login = lone_login("", &[], FORM, format!("{CREDS}&next={NEXT}").as_bytes());
        login
            .flow
            .response
            .as_mut()
            .expect("response")
            .headers
            .push(
                b"set-cookie".to_vec(),
                format!("back={copy}; Path=/").into_bytes(),
            );
        sink_refusal("cookie", &login, &[], "cookie");
    }
    // The bearer `Authorization` header.
    let bearer = |token: &str| {
        loaded(
            9,
            "POST",
            &format!("/api/login?next={NEXT}"),
            &[("Content-Type", "application/json")],
            r#"{"email":"a@b.test","password":"pw-123456"}"#,
            200,
            &[("Content-Type", "application/json")],
            &format!(r#"{{"data":{{"access_token":"eyJhbGciOi.{token}.sig"}}}}"#),
        )
    };
    sink_refusal("bearer", &bearer(&enc), &[], "header");
    sink_refusal("bearer", &bearer(NEXT_VALUE), &[], "header");
    // Controls: the same sinks with another value are captured.
    let other = "%2Fother%2Fzz99";
    let c = build(&bearer("plain-token-77"), &[], options(&[])).expect("bearer control");
    assert!(c.bearer.is_some());
    for (body, hidden) in [
        (
            format!("username=alice&password={other}&next={NEXT}"),
            vec![],
        ),
        (format!("{CREDS}&tenant={other}&next={NEXT}"), hide),
        (format!("{CREDS}&api_key={other}&next={NEXT}"), vec![]),
    ] {
        let login = lone_login("", &[], FORM, body.as_bytes());
        let c = build(&login, &[], options(&hidden)).expect("control");
        assert!(!c.secrets.is_empty(), "{body}");
    }
}

/// Review th-361s7r (nested containers and encodings): a kept step whose
/// multipart part holds another message (`multipart/*`, `message/*`), a
/// declared multipart body with no delimiter at all, a body that is not
/// multipart with a NUL byte or a UTF-16/UTF-32 byte order mark (a UTF-16LE
/// JSON `next` behind `text/plain` among them), or a charset teapot does
/// not read refuses the capture, and nothing of the body is written.
#[test]
#[allow(clippy::too_many_lines, reason = "one case per container and encoding")]
fn th_361s7r_a_nested_or_wide_body_refuses_the_capture() {
    let kind = "multipart/form-data; boundary=XyZ";
    let part = |head: &str| -> Vec<u8> {
        format!(
            "--XyZ\r\nContent-Disposition: form-data; name=\"username\"\r\n\r\nalice\r\n--XyZ\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\nalice-pass-1\r\n--XyZ\r\n{head}\r\n\r\n--In\r\nContent-Disposition: form-data; name=\"next\"\r\n\r\n/redeem/abc123x\r\n--In--\r\n\r\n--XyZ--\r\n"
        )
        .into_bytes()
    };
    let utf16 = |text: &str, bom: bool| -> Vec<u8> {
        let mut out = if bom { vec![0xFF, 0xFE] } else { vec![] };
        out.extend(text.encode_utf16().flat_map(u16::to_le_bytes));
        out
    };
    let json = r#"{"note":"x","next":"/redeem/abc123x"}"#;
    let mut utf32 = vec![0xFF, 0xFE, 0, 0];
    utf32.extend(json.chars().flat_map(|c| u32::from(c).to_le_bytes()));
    let cases: Vec<(&str, String, Vec<u8>)> = vec![
        (
            "multipart/mixed part",
            kind.to_owned(),
            part(
                "Content-Disposition: form-data; name=\"file\"; filename=\"a\"\r\nContent-Type: multipart/mixed; boundary=In",
            ),
        ),
        (
            "multipart/related part",
            kind.to_owned(),
            part(
                "Content-Disposition: form-data; name=\"file\"\r\nContent-Type: Multipart/Related; boundary=In",
            ),
        ),
        (
            "message/rfc822 part",
            kind.to_owned(),
            part("Content-Disposition: form-data; name=\"file\"\r\nContent-Type: message/rfc822"),
        ),
        (
            "part charset",
            kind.to_owned(),
            part(
                "Content-Disposition: form-data; name=\"file\"\r\nContent-Type: text/plain; charset=utf-16",
            ),
        ),
        (
            "no delimiter",
            kind.to_owned(),
            b"username=alice&password=alice-pass-1&next=%2Fredeem%2Fabc123x".to_vec(),
        ),
        (
            "utf-16le json, text/plain",
            "text/plain".to_owned(),
            utf16(json, true),
        ),
        (
            "utf-16le json, no bom",
            "text/plain".to_owned(),
            utf16(json, false),
        ),
        ("utf-16be bom", "text/plain".to_owned(), {
            let mut b = vec![0xFE, 0xFF];
            b.extend(json.encode_utf16().flat_map(u16::to_be_bytes));
            b
        }),
        ("utf-32le json", "application/json".to_owned(), utf32),
        (
            "nul byte",
            "application/octet-stream".to_owned(),
            b"a\0next=%2Fredeem%2Fabc123x".to_vec(),
        ),
        (
            "charset utf-16",
            "text/plain; charset=utf-16".to_owned(),
            b"hello".to_vec(),
        ),
        (
            "charset quoted",
            "text/plain; charset=\"UTF-7\"".to_owned(),
            b"hello".to_vec(),
        ),
        (
            "charset extended",
            "text/plain; charset*=utf-8''x".to_owned(),
            b"hello".to_vec(),
        ),
        (
            "form latin-1",
            format!("{FORM}; charset=iso-8859-1"),
            b"a=b".to_vec(),
        ),
        (
            "json latin-1",
            "application/json; charset=ISO-8859-1".to_owned(),
            b"{}".to_vec(),
        ),
    ];
    for (case, content_type, body) in &cases {
        let page = kept_page(content_type, body);
        let (part, _) = refusal(
            case,
            &[page],
            &lone_login("", &[], FORM, FORM_BODY.as_bytes()),
            &[],
        );
        assert!(
            ["body", "multipart body"].contains(&part.as_str()),
            "{case}: {part}"
        );
    }
    // Charsets teapot reads are captured.
    for (content_type, body) in [
        (format!("{FORM}; charset=UTF-8"), "a=b"),
        (format!("{FORM}; charset=US-ASCII"), "a=b"),
        ("application/json; charset=utf-8".to_owned(), "{}"),
    ] {
        captures(
            &[kept_page(&content_type, body.as_bytes())],
            &lone_login("", &[], FORM, FORM_BODY.as_bytes()),
        );
    }
}

/// Review th-3p9mvf (final leak check): `Capture::leaks` prepares the
/// macro's text view and literal forms once and tests every value against
/// them in one pass, on the most kept steps with 64 removed values: two
/// preparations, and two more per value a secret holds; the bytes searched
/// within the macro's size times those, and within what the capture's work
/// budget was charged for it.
#[test]
fn th_3p9mvf_the_final_leak_check_prepares_the_macro_once() {
    let pages = MAX_EARLIER_FLOWS;
    let earlier: Vec<Loaded> = (0..pages)
        .map(|i| {
            let mut page = loaded(
                10 + i as u64,
                "GET",
                &format!("/app/step{i}?next=%2Fv{i:03}-{}", "w".repeat(20)),
                &[("Host", "app.example.test:8000")],
                "",
                200,
                &[("Content-Type", "text/html")],
                &format!(r#"<input type="hidden" name="tok{i}" value="tok-{i:03}-7f3a9c2e">"#),
            );
            page.request_body = Vec::new();
            page
        })
        .collect();
    let tokens: Vec<String> = (0..pages)
        .map(|i| format!("tok{i}=tok-{i:03}-7f3a9c2e"))
        .collect();
    let nexts: Vec<String> = (0..44)
        .map(|j| format!("next=%2Fl{j:03}-{}", "w".repeat(20)))
        .collect();
    let mut login = lone_login(
        "",
        &[],
        FORM,
        format!("{CREDS}&{}&{}", tokens.join("&"), nexts.join("&")).as_bytes(),
    );
    login.flow.id = FlowId(99);
    let c = captures(&earlier, &login);
    assert_eq!(c.steps.len(), pages + 1, "{:?}", c.steps);
    let text = canonical_toml(&c.mac).expect("toml");
    super::super::LEAK_WORK.with(|w| w.set((0, 0)));
    assert!(!c.leaks(&c.mac, text.as_bytes()));
    let (prepared, bytes) = super::super::LEAK_WORK.with(std::cell::Cell::get);
    let values = c.forbidden.len() + c.seen.len();
    let forms: usize = literal_forms(&c.mac).iter().map(Vec::len).sum();
    assert!(values >= 64, "{values}");
    assert!(
        prepared <= 2 + 2 * c.secrets.len(),
        "{prepared} preparations"
    );
    // Each text scanned once for all values of 4 bytes or more (one
    // automaton), again only per value a secret holds; within what was
    // charged to the capture's budget when it was built.
    let own = 1 + 2 * c.secrets.len();
    assert!(bytes <= (text.len() + forms) * own, "{bytes} bytes");
    assert!(bytes <= c.leak_allowance, "{bytes} > {}", c.leak_allowance);
}

/// Review th-mfkfi6 (b): a sink still encoded past the forms read refuses
/// as the macro and JSON checks do: a password, a hidden field or a learned
/// cookie holding the removed value percent-encoded five times (no copy in
/// any form read). A sink with no removed value is never judged.
#[test]
fn th_mfkfi6_a_sink_encoded_past_the_forms_read_refuses_the_capture() {
    let mut deep = NEXT_VALUE.replace('/', "%2F");
    for _ in 1..5 {
        deep = deep.replace('%', "%25");
    }
    let hide = vec!["tenant".to_owned()];
    let login = lone_login(
        "",
        &[],
        FORM,
        format!("username=alice&password={deep}&next={NEXT}").as_bytes(),
    );
    sink_refusal("password, 5 layers", &login, &[], "secret");
    let login = lone_login(
        "",
        &[],
        FORM,
        format!("{CREDS}&tenant={deep}&next={NEXT}").as_bytes(),
    );
    sink_refusal("hidden field, 5 layers", &login, &hide, "secret");
    let mut login = lone_login("", &[], FORM, format!("{CREDS}&next={NEXT}").as_bytes());
    login
        .flow
        .response
        .as_mut()
        .expect("response")
        .headers
        .push(
            b"set-cookie".to_vec(),
            format!("back={deep}; Path=/").into_bytes(),
        );
    sink_refusal("cookie, 5 layers", &login, &[], "cookie");
    // With nothing removed, the same deep secret is captured.
    let login = lone_login(
        "",
        &[],
        FORM,
        format!("username=alice&password={deep}").as_bytes(),
    );
    captures(&[], &login);
}

/// `text` as one RFC 2047 encoded word: `B` (base64) or `Q`.
fn encoded_word(text: &str, b: bool) -> String {
    use base64::Engine as _;
    if b {
        format!(
            "=?utf-8?B?{}?=",
            base64::engine::general_purpose::STANDARD.encode(text)
        )
    } else {
        let q: String = text
            .bytes()
            .map(|c| {
                if c.is_ascii_alphanumeric() {
                    (c as char).to_string()
                } else {
                    format!("={c:02X}")
                }
            })
            .collect();
        format!("=?UTF-8?q?{q}?=")
    }
}

/// Review th-28jegb (RFC 2047): an encoded word in a part's headers or in
/// the request's `Content-Type` refuses the capture: every redirect name as
/// a Base64 and a Q word, quoted and unquoted, split into adjacent words;
/// an encoded `multipart/mixed` and `message/rfc822` part type; an encoded
/// boundary and an encoded request type.
#[test]
fn th_28jegb_an_encoded_word_in_a_header_that_classifies_the_body_refuses() {
    let kind = "multipart/form-data; boundary=XyZ";
    let body = |head: &str| -> Vec<u8> {
        format!(
            "--XyZ\r\nContent-Disposition: form-data; name=\"username\"\r\n\r\nalice\r\n--XyZ\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\nalice-pass-1\r\n--XyZ\r\n{head}\r\n\r\n/redeem/abc123x\r\n--XyZ--\r\n"
        )
        .into_bytes()
    };
    let mut heads: Vec<String> = Vec::new();
    for field in REDIRECT_FIELDS {
        for b in [true, false] {
            let word = encoded_word(field, b);
            let (x, y) = field.split_at(field.len() / 2);
            let adjacent = format!("{} {}", encoded_word(x, b), encoded_word(y, !b));
            heads.extend([
                format!("Content-Disposition: form-data; name=\"{word}\""),
                format!("Content-Disposition: form-data; name={word}"),
                format!("Content-Disposition: form-data; name=\"{adjacent}\""),
            ]);
        }
    }
    for b in [true, false] {
        heads.extend([
            format!(
                "Content-Disposition: form-data; name=\"file\"\r\nContent-Type: {}; boundary=In",
                encoded_word("multipart/mixed", b)
            ),
            format!(
                "Content-Disposition: form-data; name=\"file\"\r\nContent-Type: {}",
                encoded_word("message/rfc822", b)
            ),
        ]);
    }
    for head in &heads {
        let login = lone_login("", &[], kind, &body(head));
        let (part, _) = refusal(head, &[], &login, &[]);
        assert!(
            ["multipart body", "body"].contains(&part.as_str())
                || part.starts_with("redirect field"),
            "{head}: {part}"
        );
    }
    for content_type in [
        format!(
            "multipart/form-data; boundary={}",
            encoded_word("XyZ", true)
        ),
        format!(
            "{}; boundary=XyZ",
            encoded_word("multipart/form-data", false)
        ),
        format!("text/plain; x={}", encoded_word("next", true)),
    ] {
        let page = kept_page(
            &content_type,
            &body("Content-Disposition: form-data; name=\"note\""),
        );
        let (part, _) = refusal(
            &content_type,
            &[page],
            &lone_login("", &[], FORM, FORM_BODY.as_bytes()),
            &[],
        );
        assert!(
            ["multipart body", "body"].contains(&part.as_str()),
            "{content_type}: {part}"
        );
    }
}

/// Review th-361s7r (allow-list): a multipart part carries only a plain
/// `Content-Disposition: form-data` (`name`, maybe `filename`) and at most a
/// `Content-Type` of `text/plain` (a field) or a flat type (a file). A JSON,
/// `+json`, urlencoded or XML part (field or file), a transfer encoding,
/// a `Content-ID`, an unknown header, a folded line, an extension parameter
/// or no disposition refuses the capture; a plain text field and a binary
/// file are captured.
#[test]
fn th_361s7r_only_flat_form_parts_are_captured() {
    let kind = "multipart/form-data; boundary=XyZ";
    let body = |head: &str, content: &str| -> Vec<u8> {
        format!(
            "--XyZ\r\nContent-Disposition: form-data; name=\"username\"\r\n\r\nalice\r\n--XyZ\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\nalice-pass-1\r\n--XyZ\r\n{head}\r\n\r\n{content}\r\n--XyZ--\r\n"
        )
        .into_bytes()
    };
    let json = r#"{"note":"x","nxt":"/redeem/abc123x"}"#;
    let field = "Content-Disposition: form-data; name=\"payload\"";
    let file = "Content-Disposition: form-data; name=\"payload\"; filename=\"a.bin\"";
    let refused_heads: Vec<(String, &str)> = vec![
        (format!("{field}\r\nContent-Type: application/json"), json),
        (
            format!("{field}\r\nContent-Type: application/vnd.api+json"),
            json,
        ),
        (
            format!("{field}\r\nContent-Type: application/x-www-form-urlencoded"),
            "a=b",
        ),
        (format!("{field}\r\nContent-Type: application/xml"), "<a/>"),
        (format!("{field}\r\nContent-Type: text/xml"), "<a/>"),
        (
            format!("{field}\r\nContent-Type: application/octet-stream"),
            "abc",
        ),
        (
            format!("{field}\r\nContent-Type: text/plain; format=flowed"),
            "abc",
        ),
        (format!("{file}\r\nContent-Type: application/json"), json),
        (
            format!("{file}\r\nContent-Type: application/problem+json"),
            json,
        ),
        (
            format!("{file}\r\nContent-Type: application/x-www-form-urlencoded"),
            "a=b",
        ),
        (format!("{file}\r\nContent-Type: image/svg+xml"), "<svg/>"),
        (
            format!("{field}\r\nContent-Transfer-Encoding: base64"),
            "eyJhIjoxfQ==",
        ),
        (
            format!("{field}\r\nContent-Transfer-Encoding: quoted-printable"),
            "a=3Db",
        ),
        (
            format!(
                "{file}\r\nContent-Type: application/octet-stream\r\nContent-Transfer-Encoding: base64"
            ),
            "AAEC",
        ),
        (format!("{field}\r\nContent-ID: <a@b>"), "abc"),
        (format!("{field}\r\nX-Anything: 1"), "abc"),
        (
            format!("{field}\r\nContent-Type: text/plain\r\nContent-Type: text/plain"),
            "abc",
        ),
        (format!("{field};\r\n x=1"), "abc"),
        (
            "Content-Disposition: form-data; name=\"payload\"; size=3".to_owned(),
            "abc",
        ),
        (
            "Content-Disposition: attachment; name=\"payload\"".to_owned(),
            "abc",
        ),
        ("Content-Type: text/plain".to_owned(), "abc"),
    ];
    for (head, content) in &refused_heads {
        let login = lone_login("", &[], kind, &body(head, content));
        let (part, _) = refusal(head, &[], &login, &[]);
        assert_eq!(part, "multipart body", "{head}");
    }
    for (head, content) in [
        (field.to_owned(), "hello"),
        (
            format!("{field}\r\nContent-Type: text/plain; charset=utf-8"),
            "hello",
        ),
        (
            format!("{file}\r\nContent-Type: application/octet-stream"),
            "\u{1}\u{2}bin",
        ),
        (format!("{file}\r\nContent-Type: image/png"), "png"),
        (file.to_owned(), "raw"),
    ] {
        captures(&[], &lone_login("", &[], kind, &body(&head, content)));
    }
}

/// Review th-361s7r (round 6): a kept step's body is captured only when it
/// is empty, urlencoded, `application/json` or `multipart/form-data` (by its
/// declared type, or by the shared sniffer when none is declared); any
/// other body refuses (part `body`), whatever field it may carry: XML,
/// YAML, CBOR-like and MessagePack-like maps, text, octet-stream, `+json`
/// and vendor types. A multipart file part may declare only an opaque
/// type (none, `application/octet-stream`, `text/plain`, `application/pdf`,
/// `image/*`, `audio/*`, `video/*`): CBOR, YAML, `+json` and `+cbor` file
/// parts refuse, and a PNG file part is captured.
#[test]
#[allow(clippy::too_many_lines, reason = "one case per body and file type")]
fn th_361s7r_only_allow_listed_bodies_are_captured() {
    let login = || lone_login("", &[], FORM, FORM_BODY.as_bytes());
    // CBOR {"next": "/redeem/abc123x"}: a map of one text key.
    let mut cbor = vec![0xA1, 0x64];
    cbor.extend_from_slice(b"next");
    cbor.push(0x6F);
    cbor.extend_from_slice(b"/redeem/abc123x");
    // MessagePack {"next": "/redeem/abc123x"}: a fixmap of one fixstr key.
    let mut msgpack = vec![0x81, 0xA4];
    msgpack.extend_from_slice(b"next");
    msgpack.push(0xAF);
    msgpack.extend_from_slice(b"/redeem/abc123x");
    let xml = b"<login><next>/redeem/abc123x</next></login>".to_vec();
    let yaml = b"next: /redeem/abc123x\n".to_vec();
    let bodies: Vec<(&str, Option<&str>, Vec<u8>)> = vec![
        ("xml", Some("application/xml"), xml.clone()),
        (
            "xml attribute",
            Some("text/xml"),
            br#"<a next="/redeem/abc123x"/>"#.to_vec(),
        ),
        ("xml undeclared", None, xml),
        ("yaml", Some("application/yaml"), yaml.clone()),
        (
            "yaml flow",
            Some("text/yaml"),
            b"{next: /redeem/abc123x}".to_vec(),
        ),
        ("yaml undeclared", None, yaml),
        ("cbor", Some("application/cbor"), cbor.clone()),
        ("cbor undeclared", None, cbor),
        ("msgpack", Some("application/msgpack"), msgpack.clone()),
        ("msgpack undeclared", None, msgpack),
        (
            "text/plain",
            Some("text/plain"),
            b"next: /redeem/abc123x".to_vec(),
        ),
        (
            "octet-stream",
            Some("application/octet-stream"),
            b"abc".to_vec(),
        ),
        (
            "+json",
            Some("application/vnd.api+json"),
            br#"{"a":1}"#.to_vec(),
        ),
        ("vendor", Some("application/vnd.example"), b"abc".to_vec()),
        ("bare graphql", None, b"query { next }".to_vec()),
    ];
    for (case, content_type, body) in &bodies {
        let mut page = kept_page(content_type.unwrap_or_default(), body);
        if content_type.is_none() {
            page.flow.request.headers = Headers::new();
            page.flow
                .request
                .headers
                .push(b"Host".to_vec(), b"app.example.test:8000".to_vec());
        }
        let (part, why) = refusal(case, &[page], &login(), &[]);
        assert_eq!(part, "body", "{case}: {why}");
        assert_eq!(
            why, "a body teapot cannot read for redirect fields",
            "{case}"
        );
    }
    // The allowed bodies, declared and sniffed.
    for (case, content_type, body) in [
        ("empty", Some("text/plain"), &b""[..]),
        ("form", Some(FORM), b"a=b"),
        ("json", Some("application/json"), br#"{"a":"b"}"#),
        ("form sniffed", None, b"a=b&c=d"),
        ("json sniffed", None, br#"{"a":"b"}"#),
    ] {
        let mut page = kept_page(content_type.unwrap_or_default(), body);
        if content_type.is_none() {
            page.flow.request.headers = Headers::new();
            page.flow
                .request
                .headers
                .push(b"Host".to_vec(), b"app.example.test:8000".to_vec());
        }
        let c = captures(&[page], &login());
        assert_eq!(c.steps.len(), 2, "{case}: {:?}", c.steps);
    }
    let kind = "multipart/form-data; boundary=XyZ";
    let multipart = |file_type: &str, content: &[u8]| -> Vec<u8> {
        let mut out = format!(
            "--XyZ\r\nContent-Disposition: form-data; name=\"username\"\r\n\r\nalice\r\n--XyZ\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\nalice-pass-1\r\n--XyZ\r\nContent-Disposition: form-data; name=\"upload\"; filename=\"a\"\r\nContent-Type: {file_type}\r\n\r\n"
        )
        .into_bytes();
        out.extend_from_slice(content);
        out.extend_from_slice(b"\r\n--XyZ--\r\n");
        out
    };
    for file_type in [
        "application/cbor",
        "application/yaml",
        "application/x-yaml",
        "text/yaml",
        "application/msgpack",
        "application/ld+json",
        "application/vnd.example+cbor",
        "image/svg+xml",
        "image/x.custom+cbor",
        "text/html",
        "image/",
    ] {
        let login = lone_login("", &[], kind, &multipart(file_type, b"next: /x"));
        let (part, _) = refusal(file_type, &[], &login, &[]);
        assert_eq!(part, "multipart body", "{file_type}");
    }
    // The login macro holds the body as text (it carries references), so
    // the file's bytes here are text.
    let png = b"PNG IHDR";
    for file_type in [
        "image/png",
        "IMAGE/PNG",
        "application/pdf",
        "application/octet-stream",
        "text/plain",
        "audio/ogg",
        "video/mp4",
    ] {
        captures(&[], &lone_login("", &[], kind, &multipart(file_type, png)));
    }
}

/// Review th-3p9mvf (one budget): every check of a capture is charged to one
/// work budget before it runs, and a capture past it is refused (`work
/// budget`) before the work is done. With a 512 KiB budget, a kept page of
/// 100 KB and 64 absent removed values is refused, and the redirect checks
/// scanned no more than the budget (nothing of the page); with the
/// command's budget the same capture is made, every value searched in one
/// pass of each text.
#[test]
fn th_3p9mvf_one_work_budget_refuses_before_the_work() {
    let nexts: Vec<String> = (0..64)
        .map(|j| format!("next=%2Fz{j:03}-{}", "w".repeat(30)))
        .collect();
    let login = lone_login(
        "",
        &[],
        FORM,
        format!("{FORM_BODY}&{}", nexts.join("&")).as_bytes(),
    );
    // A body no limit cuts (a cut analysis stops the capture before the
    // budget does): 100 pairs of 1,000 bytes, 100 KB, each at most
    // `MAX_VALUE`.
    let big: Vec<String> = (0..100)
        .map(|j| format!("k{j:03}={}", "x".repeat(1000)))
        .collect();
    let page = kept_page(FORM, big.join("&").as_bytes());
    let budget = 512 * 1024;
    let small = Options {
        work_budget: budget,
        ..options(&[])
    };
    redirect::SCANNED.with(|s| s.set(0));
    let err = build(&login, std::slice::from_ref(&page), small).expect_err("over budget");
    let scanned = redirect::SCANNED.with(std::cell::Cell::get);
    let CaptureError::Unwritable { part, why, .. } = &err else {
        panic!("{err:?}");
    };
    assert_eq!(part, "macro", "{why}");
    assert!(why.contains("work budget"), "{why}");
    assert!(scanned <= budget, "{scanned} bytes scanned");
    assert!(
        scanned < page.request_body.len(),
        "{scanned}: the page was scanned"
    );
    // The command's budget: captured; each text scanned once for all 64.
    redirect::WORK.with(|w| w.set(0));
    let c = captures(&[page], &login);
    assert_eq!(c.steps.len(), 2, "{:?}", c.steps);
    let tests = redirect::WORK.with(std::cell::Cell::get);
    assert!(tests <= 2 * (2 + SINKS), "{tests} scans");
}

/// Review th-jfo93b: removing redirect pairs is linear in the body. Every
/// earlier step a capture reads ([`MAX_EARLIER_FLOWS`]) sends 256 `next=/`
/// pairs and then 500,000 one-byte pairs (the parameter cap stops the
/// read) or 500,000 empty pairs (read whole, and cut with one cursor over
/// the sorted offsets): the raw pairs and offsets stepped through stay
/// within a small multiple of the pairs sent, never their product. With a
/// small work budget the first such step is refused before it is read.
#[test]
fn th_jfo93b_removal_is_linear_in_the_body() {
    let nexts = "next=/&".repeat(256);
    let login = lone_login("", &[], FORM, FORM_BODY.as_bytes());
    for (case, tail) in [("one-byte pairs", "a&"), ("empty pairs", "&")] {
        let body = format!("{nexts}{}", tail.repeat(500_000));
        let earlier: Vec<Loaded> = (0..MAX_EARLIER_FLOWS)
            .map(|i| {
                let mut f = loaded(
                    u64::try_from(i).expect("id") + 1,
                    "POST",
                    "/search",
                    &[("Host", "app.example.test:8000"), ("Content-Type", FORM)],
                    "",
                    200,
                    &[("Content-Type", "text/html")],
                    "ok",
                );
                f.request_body = body.clone().into_bytes();
                f
            })
            .collect();
        redirect::PAIRS.with(|p| p.set(0));
        let _ = build(&login, &earlier, options(&[]));
        let pairs = redirect::PAIRS.with(std::cell::Cell::get);
        let sent = 256 + 500_001;
        // Past the cap nothing is read; else each pair a few times.
        let bound = if tail == "a&" {
            100
        } else {
            4 * sent * (MAX_EARLIER_FLOWS + 1)
        };
        assert!(pairs <= bound, "{case}: {pairs} pair steps");
        redirect::PAIRS.with(|p| p.set(0));
        let small = Options {
            work_budget: 1024 * 1024,
            ..options(&[])
        };
        let Err(CaptureError::Unwritable { part, why, .. }) = build(&login, &earlier, small) else {
            panic!("{case}: not refused");
        };
        assert_eq!(part, "macro", "{case}: {why}");
        assert!(why.contains("work budget"), "{case}: {why}");
        let pairs = redirect::PAIRS.with(std::cell::Cell::get);
        assert!(pairs < 100, "{case}: {pairs} pair steps before the refusal");
    }
}

/// Review th-27qsu6: a part header block and a request `Content-Type` are
/// read for charsets in one forward pass that stops at the first value not
/// allowed or a second `charset`, and each is capped (8 KiB, 1 KiB) before
/// it is read. Thousands of `charset=` substrings, up to the cap, are
/// stepped over in at most twice their bytes and refused; past the cap the
/// step is refused unread.
#[test]
fn th_27qsu6_charset_reading_is_linear_and_capped() {
    let kind = "multipart/form-data; boundary=XyZ";
    let multipart = |head: &str| -> Vec<u8> {
        format!(
            "--XyZ\r\nContent-Disposition: form-data; name=\"username\"\r\n\r\nalice\r\n--XyZ\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\nalice-pass-1\r\n--XyZ\r\n{head}\r\n\r\nabc\r\n--XyZ--\r\n"
        )
        .into_bytes()
    };
    let field = "Content-Disposition: form-data; name=\"note\"\r\nContent-Type: text/plain; ";
    let room = redirect::MAX_PART_HEAD - field.len();
    for (case, tail) in [
        ("charset=charset=...", "charset=".repeat(room / 8)),
        ("charset=utf-8;...", "charset=utf-8;".repeat(room / 14)),
        ("charset charset ...", "charset ".repeat(room / 8)),
    ] {
        let head = format!("{field}{tail}");
        assert!(head.len() <= redirect::MAX_PART_HEAD, "{case}");
        redirect::HEAD_STEPS.with(|s| s.set(0));
        let login = lone_login("", &[], kind, &multipart(&head));
        let (part, _) = refusal(case, &[], &login, &[]);
        let steps = redirect::HEAD_STEPS.with(std::cell::Cell::get);
        assert_eq!(part, "multipart body", "{case}");
        assert!(steps <= 2 * head.len() + 1024, "{case}: {steps} steps");
    }
    let over = format!("{field}{}", "charset=".repeat(2 * room / 8));
    redirect::HEAD_STEPS.with(|s| s.set(0));
    let (part, why) = refusal(
        "over 8 KiB",
        &[],
        &lone_login("", &[], kind, &multipart(&over)),
        &[],
    );
    assert_eq!(part, "multipart body");
    assert!(why.contains("longer than"), "{why}");
    let steps = redirect::HEAD_STEPS.with(std::cell::Cell::get);
    assert!(steps < 1024, "{steps} steps past the cap");
    // The request Content-Type, under and over its cap.
    let base = format!("{FORM}; ");
    let room = redirect::MAX_CONTENT_TYPE - base.len();
    for (case, tail) in [
        ("charset=charset=...", "charset=".repeat(room / 8)),
        ("charset=utf-8;...", "charset=utf-8;".repeat(room / 14)),
    ] {
        let content_type = format!("{base}{tail}");
        redirect::HEAD_STEPS.with(|s| s.set(0));
        let login = lone_login("", &[], &content_type, FORM_BODY.as_bytes());
        let (part, _) = refusal(case, &[], &login, &[]);
        let steps = redirect::HEAD_STEPS.with(std::cell::Cell::get);
        assert_eq!(part, "body", "{case}");
        assert!(steps <= 4 * content_type.len(), "{case}: {steps} steps");
    }
    let content_type = format!("{base}{}", "charset=".repeat(2 * room / 8));
    redirect::HEAD_STEPS.with(|s| s.set(0));
    let login = lone_login("", &[], &content_type, FORM_BODY.as_bytes());
    let (part, why) = refusal("over 1 KiB", &[], &login, &[]);
    assert_eq!(part, "body");
    assert!(why.contains("longer than"), "{why}");
    assert_eq!(redirect::HEAD_STEPS.with(std::cell::Cell::get), 0);
    // One allowed charset is still read.
    captures(
        &[],
        &lone_login(
            "",
            &[],
            &format!("{FORM}; charset=utf-8"),
            FORM_BODY.as_bytes(),
        ),
    );
}

/// Review th-2qegkn: a field name holding a control byte (NUL, tab, DEL)
/// as sent or after one, two or three rounds of percent-decoding, or a
/// JSON `\u0000` escape, refuses the capture wherever the name stands: the
/// query, an urlencoded body, a `;`-separated piece, a JSON key at any
/// depth, a multipart part name. The refusal names the part and no value.
/// A normal name is still captured.
#[test]
fn th_2qegkn_a_field_name_with_a_control_character_refuses_the_capture() {
    let names = [
        "next%00ignored",
        "next%2500ignored",
        "next%252500ignored",
        "next%09x",
        "next%2509x",
        "next%7Fx",
        "next%257Fx",
        "next%FFx",
    ];
    let control = "a field name with a control character";
    let value = "v-tp-9a1c";
    for name in names {
        for (case, login, part) in [
            (
                "query",
                lone_login(&format!("{name}={value}"), &[], FORM, FORM_BODY.as_bytes()),
                "query",
            ),
            (
                "body",
                lone_login(
                    "",
                    &[],
                    FORM,
                    format!("{FORM_BODY}&{name}={value}").as_bytes(),
                ),
                "body",
            ),
            (
                "semicolon",
                lone_login(
                    &format!("a=1;{name}={value}"),
                    &[],
                    FORM,
                    FORM_BODY.as_bytes(),
                ),
                "query",
            ),
            (
                "json",
                json_login(
                    "",
                    &format!(
                        r#"{{"username":"alice","password":"alice-pass-1","a":{{"b":[{{"{name}":"{value}"}}]}}}}"#
                    ),
                ),
                "JSON body",
            ),
        ] {
            let (got, why) = refusal(&format!("{case} {name}"), &[], &login, &[value]);
            assert_eq!(got, part, "{case} {name}: {why}");
            assert_eq!(why, control, "{case} {name}");
        }
    }
    // JSON's own escapes, at depth.
    for key in [r"next\u0000ignored", r"next\tx", r"next\u007fx", r"x\u0000"] {
        let login = json_login(
            "",
            &format!(
                r#"{{"username":"alice","password":"alice-pass-1","a":{{"{key}":"{value}"}}}}"#
            ),
        );
        let (part, why) = refusal(key, &[], &login, &[value]);
        assert_eq!(part, "JSON body", "{key}");
        assert_eq!(why, control, "{key}");
    }
    // A multipart part name (its headers are refused before it is parsed
    // when they hold a redirect stem or an escape; a NUL is refused too).
    let kind = "multipart/form-data; boundary=XyZ";
    for name in [&b"next\0ignored"[..], b"next%00ignored", b"x\x7f"] {
        let mut body = b"--XyZ\r\nContent-Disposition: form-data; name=\"username\"\r\n\r\nalice\r\n--XyZ\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\nalice-pass-1\r\n--XyZ\r\nContent-Disposition: form-data; name=\"".to_vec();
        body.extend_from_slice(name);
        body.extend_from_slice(b"\"\r\n\r\nv-tp-9a1c\r\n--XyZ--\r\n");
        let login = lone_login("", &[], kind, &body);
        let (part, _) = refusal("multipart", &[], &login, &[value]);
        assert_eq!(part, "multipart body", "{name:?}");
    }
    // The control: a normal extra field is captured.
    captures(
        &[],
        &lone_login("note=hello", &[], FORM, FORM_BODY.as_bytes()),
    );
}

/// Review th-2qegkn (round 11): every name `judge_name` reads is raw
/// bytes, and a part header block must be printable ASCII and CRLF, since
/// the parser reads a part's name through lossy UTF-8. A part name or
/// filename with 0xFF, a cut sequence (`next\xC0`), an overlong encoding
/// (`\xC1\xAE` for `n`) or an encoded surrogate (`\xED\xA0\x80`) refuses
/// (multipart body), as does UTF-8 past ASCII (`ÿ`, a fullwidth `ｎ`) and a
/// tab; so does a raw byte 0x80 to 0xFF in a query or body
/// name, and in a JSON key. A normal part name is still captured.
#[test]
fn th_2qegkn_a_name_that_is_not_ascii_or_utf_8_refuses_the_capture() {
    let kind = "multipart/form-data; boundary=XyZ";
    let multipart = |disposition: &[u8]| -> Vec<u8> {
        let mut body = b"--XyZ\r\nContent-Disposition: form-data; name=\"username\"\r\n\r\nalice\r\n--XyZ\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\nalice-pass-1\r\n--XyZ\r\nContent-Disposition: form-data; ".to_vec();
        body.extend_from_slice(disposition);
        body.extend_from_slice(b"\r\n\r\nv-tp-9a1c\r\n--XyZ--\r\n");
        body
    };
    // The last three are text (so the macro would keep them): UTF-8 past
    // ASCII and a tab, read by nothing as `next` but refused all the same.
    let names: [&[u8]; 7] = [
        b"ne\xC3\xBFxt",
        b"\xEF\xBD\x8Eext",
        b"ne\txt",
        b"ne\xFFxt",
        b"next\xC0",
        b"\xC1\xAEext",
        b"ne\xED\xA0\x80xt",
    ];
    for name in names {
        for disposition in [
            [&b"name=\""[..], name, b"\""].concat(),
            [&b"name=\"upload\"; filename=\""[..], name, b"\""].concat(),
        ] {
            // In a kept earlier step, whose bytes the macro keeps as they are.
            let page = kept_page(kind, &multipart(&disposition));
            let login = lone_login("", &[], FORM, FORM_BODY.as_bytes());
            let (part, why) = refusal(&format!("page {disposition:?}"), &[page], &login, &[]);
            assert_eq!(part, "multipart body", "page {disposition:?}: {why}");
            let login = lone_login("", &[], kind, &multipart(&disposition));
            let (part, why) = refusal(&format!("{disposition:?}"), &[], &login, &[]);
            assert_eq!(part, "multipart body", "{disposition:?}: {why}");
        }
    }
    for high in [0x80_u8, 0xC3, 0xFF] {
        // A query name with the raw byte.
        let mut login = lone_login("", &[], FORM, FORM_BODY.as_bytes());
        let line = login.flow.request.line.as_mut().expect("line");
        line.target = [&b"/app/login?ne"[..], &[high], b"xt=v-tp-9a1c"]
            .concat()
            .into();
        let (part, why) = refusal("query", &[], &login, &[]);
        assert_eq!(part, "query", "{high:#x}: {why}");
        assert_eq!(why, "a field name with a control character", "{high:#x}");
        // A body name with the raw byte.
        let body = [FORM_BODY.as_bytes(), b"&ne", &[high], b"xt=v-tp-9a1c"].concat();
        let login = lone_login("", &[], FORM, &body);
        let (part, why) = refusal("body", &[], &login, &[]);
        assert_eq!(part, "body", "{high:#x}: {why}");
        assert_eq!(why, "a field name with a control character", "{high:#x}");
        // A JSON key with the raw byte, in a kept step: serde refuses it,
        // and so does the capture (it is never skipped).
        let body = [&br#"{"a":1,"ne"#[..], &[high], br#"xt":"v"}"#].concat();
        let page = kept_page("application/json", &body);
        let login = lone_login("", &[], FORM, FORM_BODY.as_bytes());
        let (part, _) = refusal("json", &[page], &login, &[]);
        assert_eq!(part, "JSON body", "{high:#x}");
    }
    captures(
        &[],
        &lone_login("", &[], kind, &multipart(b"name=\"note\"")),
    );
    captures(
        &[],
        &lone_login(
            "",
            &[],
            kind,
            &multipart(b"name=\"upload\"; filename=\"a.png\""),
        ),
    );
}

/// Round 15 (th-1g2rmg): only the canonical multipart shape is read, the
/// capture included. Every hostile type or frame refuses a login that
/// carries it; what browsers and clients send is captured.
mod canonical_multipart {
    use super::*;
    include!("../../../../../teapot-core/src/sniff/php_cases.in");

    #[test]
    fn a_hostile_multipart_type_or_frame_refuses_the_capture() {
        for (what, ct, body) in hostile_raw() {
            let login = lone_login("", &[], &ct, body.as_bytes());
            let err = build(&login, &[], options(&[]));
            assert!(
                matches!(err, Err(CaptureError::Unwritable { .. })),
                "{what}: {err:?}"
            );
        }
    }

    #[test]
    fn what_browsers_and_clients_send_is_captured() {
        for (what, ct, body, _) in real_clients() {
            let login = lone_login("", &[], &ct, body.as_bytes());
            let built = build(&login, &[], options(&[]));
            assert!(built.is_ok(), "{what}: {:?}", built.err());
        }
    }
}
