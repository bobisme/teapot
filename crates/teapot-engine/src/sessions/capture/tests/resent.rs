//! bn-373o: correlation reports a value nothing explains once, at the first
//! request that sends it. When that request is a flow the capture leaves
//! out, a later send of the same value by a kept step is judged all the
//! same: a gap of that step, in the secrecy set, so a literal copy refuses
//! the capture and a sensitive name is stored as a secret.

use super::*;

/// A value no response holds (text tier: correlation would explain it if
/// any response held it).
const VALUE: &str = "Qx5Ty8Wv2Np6Js4Hk1";

/// A flow the capture leaves out: an earlier `GET` that sends `VALUE` in
/// its query, `extra` headers too, and explains nothing the login sends.
fn dropped(extra: &[(&str, &str)]) -> Loaded {
    let mut sent = vec![("Host", "app.example.test:8000")];
    sent.extend_from_slice(extra);
    loaded(
        1,
        "GET",
        &format!("/api/ping?device={VALUE}"),
        &sent,
        "",
        200,
        &[("Content-Type", "text/plain")],
        "ok",
    )
}

/// The gaps of `c` as `(step, location, name, why)`.
fn gaps(c: &Capture) -> Vec<(u32, &str, &str, &str)> {
    c.gaps
        .iter()
        .map(|g| (g.step, g.location.as_str(), g.name.as_str(), g.why.as_str()))
        .collect()
}

/// The login resends `VALUE` in each place correlation reads: a form
/// field, the query, a JSON member, a multipart part and a path segment.
fn logins() -> Vec<(&'static str, Loaded)> {
    let credentials = "username=alice&password=alice-pass-1";
    let multipart = format!(
        "--XyZ\r\nContent-Disposition: form-data; name=\"username\"\r\n\r\nalice\r\n--XyZ\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\nalice-pass-1\r\n--XyZ\r\nContent-Disposition: form-data; name=\"device\"\r\n\r\n{VALUE}\r\n--XyZ--\r\n"
    );
    let mut path = lone_login("", &[], FORM, credentials.as_bytes());
    if let Some(line) = path.flow.request.line.as_mut() {
        line.target = format!("/app/login/{VALUE}").as_str().into();
    }
    vec![
        (
            "form",
            lone_login(
                "",
                &[],
                FORM,
                format!("{credentials}&device={VALUE}").as_bytes(),
            ),
        ),
        (
            "query",
            lone_login(
                &format!("device={VALUE}"),
                &[],
                FORM,
                credentials.as_bytes(),
            ),
        ),
        (
            "json",
            lone_login(
                "",
                &[],
                "application/json",
                format!(r#"{{"username":"alice","password":"alice-pass-1","device":"{VALUE}"}}"#)
                    .as_bytes(),
            ),
        ),
        (
            "multipart",
            lone_login(
                "",
                &[],
                "multipart/form-data; boundary=XyZ",
                multipart.as_bytes(),
            ),
        ),
        ("path", path),
    ]
}

#[test]
fn a_value_first_sent_by_a_dropped_step_and_resent_by_the_login_is_refused() {
    let earlier = [dropped(&[])];
    for (location, login) in logins() {
        let c = build(&login, &earlier, options(&[])).expect(location);
        // Only the login is kept: the earlier flow explains nothing.
        assert_eq!(c.steps.len(), 1, "{location}: {:?}", c.steps);
        // The reason is recorded: a gap of the login, by place.
        let found = gaps(&c);
        assert_eq!(found.len(), 1, "{location}: {found:?}");
        let (step, at, name, why) = found[0];
        assert_eq!((step, at, why), (1, location, "not-found"), "{name}");
        assert!(
            c.seen().iter().any(|v| v.expose_secret() == VALUE),
            "{location}"
        );
        // The macro would hold it literally: the capture is refused.
        assert!(refused(&earlier, &login), "{location}");
        // As it is when the login is the first to send it.
        assert!(refused(&[], &login), "{location}");
    }
}

#[test]
fn a_value_first_sent_by_a_dropped_step_and_resent_by_a_kept_page_is_refused() {
    // The form page is kept (it hands out the CSRF token) and resends
    // `VALUE` in its query.
    let (mut earlier, login) = site(
        &format!("/form?device={VALUE}"),
        "/signin",
        "",
        FORM_BODY,
        &[],
    );
    earlier.insert(0, dropped(&[]));
    let c = build(&login, &earlier, options(&[])).expect("built");
    assert_eq!(c.steps.len(), 2, "{:?}", c.steps);
    assert_eq!(gaps(&c), [(1, "query", "device", "not-found")]);
    assert!(refused(&earlier, &login));
}

#[test]
fn a_sensitive_value_resent_by_a_kept_page_is_stored_as_a_secret() {
    // The same, under a sensitive name: stored as a secret and referred
    // to, never written.
    let (mut earlier, login) = site(
        &format!("/form?api_key={VALUE}"),
        "/signin",
        "",
        FORM_BODY,
        &[],
    );
    let mut first = dropped(&[]);
    if let Some(line) = first.flow.request.line.as_mut() {
        line.target = format!("/api/ping?api_key={VALUE}").as_str().into();
    }
    earlier.insert(0, first);
    let c = captures(&earlier, &login);
    assert_eq!(gaps(&c), [(1, "query", "api_key", "not-found")]);
    let text = canonical_toml(&c.mac).expect("toml");
    assert!(!text.contains(VALUE), "{text}");
    assert!(
        c.secrets.iter().any(|s| s.info.field == "api_key"
            && s.info.why == "unexplained"
            && s.value.expose_secret() == VALUE),
        "{:?}",
        c.secrets.iter().map(|s| &s.info).collect::<Vec<_>>()
    );
}

#[test]
fn a_credential_header_and_a_cookie_resent_by_the_login_stay_out_of_the_macro() {
    // Headers and cookies are judged on every kept step by their own
    // rules (a credential header is a secret, a cookie is the jar's), not
    // by first send: unchanged, checked here.
    let cookie = "Lm3wXa7Kp2Wd9Zq1Rt";
    let sent = [
        ("X-Api-Token", VALUE),
        ("Cookie", "tracker=Lm3wXa7Kp2Wd9Zq1Rt"),
    ];
    let earlier = [dropped(&sent)];
    let login = lone_login("", &sent, FORM, b"username=alice&password=alice-pass-1");
    let c = captures(&earlier, &login);
    let text = canonical_toml(&c.mac).expect("toml");
    assert!(!text.contains(VALUE) && !text.contains(cookie), "{text}");
    assert!(c.seen().iter().any(|v| v.expose_secret() == cookie));
}

#[test]
fn a_value_a_dropped_step_sends_and_no_kept_step_sends_is_no_gap() {
    // Only kept steps are judged: the dropped flow's own value is never
    // written, so it is no gap and does not refuse the capture.
    let login = lone_login("", &[], FORM, b"username=alice&password=alice-pass-1");
    let c = captures(&[dropped(&[])], &login);
    assert!(c.gaps.is_empty(), "{:?}", c.gaps);
}

// bn-373o (review th-38n06q) and bn-1y09: a stored reference resolves to
// the exact value of the parameter it replaces. Each distinct value has its
// own secret; the same value sent again reuses its secret.

/// Another value no response holds.
const OTHER: &str = "Mx7Uv4Aa9Bp2Cc5Dd1";

/// Resolves a capture's references as a replay would: each secret to the
/// value stored under its name, a variable to a placeholder.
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

/// Step `step` (0-based) of the macro as a replay sends it.
fn replayed(c: &Capture, step: usize) -> teapot_core::macros::RenderedRequest {
    c.mac.steps[step]
        .request
        .render(step, &Stored(c))
        .expect("renders")
}

/// The capture's secrets as `(name, value)`.
fn stored(c: &Capture) -> Vec<(&str, &str)> {
    c.secrets
        .iter()
        .map(|s| (s.name.as_str(), s.value.expose_secret()))
        .collect()
}

/// A kept form page (`page`, `page_headers`) that hands out the CSRF token,
/// then a login POST to `action` (`login_headers`, `body`).
fn page_and_login(
    page: &str,
    page_headers: &[(&str, &str)],
    action: &str,
    login_headers: &[(&str, &str)],
    body: &str,
) -> (Vec<Loaded>, Loaded) {
    let mut sent = vec![("Host", "app.example.test:8000")];
    sent.extend_from_slice(page_headers);
    let html = r#"<html><body><form method="post" action="/signin">
<input type="hidden" name="csrf_token" value="csrf-0001-7f3a9c">
<input name="username"><input type="password" name="password">
</form></body></html>"#;
    let form = loaded(
        2,
        "GET",
        page,
        &sent,
        "",
        200,
        &[("Content-Type", "text/html")],
        html,
    );
    let mut login_sent = vec![
        ("Host", "app.example.test:8000"),
        ("Content-Type", "application/x-www-form-urlencoded"),
    ];
    login_sent.extend_from_slice(login_headers);
    let login = loaded(
        3,
        "POST",
        action,
        &login_sent,
        body,
        302,
        &[
            ("Location", "/home"), // skip-guard: test data: a path given to the code under test, never looked up here
            ("Set-Cookie", "sid=sess-0001-9b8c7d6e; Path=/; HttpOnly"),
        ],
        "",
    );
    (vec![form], login)
}

#[test]
fn two_distinct_values_under_one_name_each_replay_their_own() {
    // The reviewer's case: a dropped flow sends `VALUE` first; the kept
    // page sends `api_key=OTHER&api_key=VALUE` (a first send, then a
    // resend).
    let (mut earlier, login) = page_and_login(
        &format!("/form?api_key={OTHER}&api_key={VALUE}"),
        &[],
        "/signin",
        &[],
        FORM_BODY,
    );
    earlier.insert(0, dropped(&[]));
    let c = captures(&earlier, &login);
    assert_eq!(c.steps.len(), 2, "{:?}", c.steps);
    let url = String::from_utf8(replayed(&c, 0).url).expect("utf-8");
    assert!(
        url.ends_with(&format!("/form?api_key={OTHER}&api_key={VALUE}")),
        "{url}"
    );
    assert_eq!(
        stored(&c)
            .into_iter()
            .filter(|(n, _)| n.starts_with("api_key"))
            .collect::<Vec<_>>(),
        [("api_key", OTHER), ("api_key_2", VALUE)]
    );
}

#[test]
fn the_same_value_sent_again_reuses_one_secret() {
    // Twice on the kept page, and again by the login (a typed credential).
    let (earlier, login) = page_and_login(
        &format!("/form?api_key={VALUE}&api_key={VALUE}"),
        &[],
        &format!("/signin?api_key={VALUE}"),
        &[],
        FORM_BODY,
    );
    let c = captures(&earlier, &login);
    let with_value = stored(&c).into_iter().filter(|(_, v)| *v == VALUE).count();
    assert_eq!(with_value, 1, "{:?}", stored(&c));
    let page = String::from_utf8(replayed(&c, 0).url).expect("utf-8");
    assert!(
        page.ends_with(&format!("?api_key={VALUE}&api_key={VALUE}")),
        "{page}"
    );
    let signin = String::from_utf8(replayed(&c, 1).url).expect("utf-8");
    assert!(signin.ends_with(&format!("?api_key={VALUE}")), "{signin}");
}

#[test]
fn two_kept_steps_with_one_name_and_different_values_each_replay_their_own() {
    // bn-1y09: the page sends `api_key=OTHER`, the login `api_key=VALUE`
    // (a typed credential, stored first); before, the page referred to the
    // login's secret.
    let (earlier, login) = page_and_login(
        &format!("/form?api_key={OTHER}"),
        &[],
        &format!("/signin?api_key={VALUE}"),
        &[],
        FORM_BODY,
    );
    let c = captures(&earlier, &login);
    let page = String::from_utf8(replayed(&c, 0).url).expect("utf-8");
    assert!(page.ends_with(&format!("/form?api_key={OTHER}")), "{page}");
    let signin = String::from_utf8(replayed(&c, 1).url).expect("utf-8");
    assert!(
        signin.ends_with(&format!("/signin?api_key={VALUE}")),
        "{signin}"
    );
}

#[test]
fn a_credential_header_with_two_values_in_two_kept_steps_replays_each() {
    // The header site (`write_request`): one name, two values.
    let (earlier, login) = page_and_login(
        "/form",
        &[("X-Api-Token", OTHER)],
        "/signin",
        &[("X-Api-Token", VALUE)],
        FORM_BODY,
    );
    let c = captures(&earlier, &login);
    let header = |step: usize| {
        replayed(&c, step)
            .headers
            .into_iter()
            .find(|(n, _)| n.eq_ignore_ascii_case("x-api-token"))
            .map(|(_, v)| String::from_utf8(v).expect("utf-8"))
    };
    assert_eq!(header(0).as_deref(), Some(OTHER));
    assert_eq!(header(1).as_deref(), Some(VALUE));
}

#[test]
fn a_typed_field_sent_twice_with_two_values_replays_each() {
    // The typed login field site: every occurrence refers to its own value
    // (before, every occurrence referred to the first value's secret). In a
    // form body and in multipart parts.
    let body =
        "csrf_token=csrf-0001-7f3a9c&username=alice&password=alice-pass-1&password=alice-pass-2";
    let (earlier, login) = page_and_login("/form", &[], "/signin", &[], body);
    let c = captures(&earlier, &login);
    let sent = String::from_utf8(replayed(&c, 1).body).expect("utf-8");
    assert!(
        sent.ends_with("password=alice-pass-1&password=alice-pass-2"),
        "{sent}"
    );
    let multipart = "--XyZ\r\nContent-Disposition: form-data; name=\"username\"\r\n\r\nalice\r\n--XyZ\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\nalice-pass-1\r\n--XyZ\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\nalice-pass-2\r\n--XyZ--\r\n";
    let login = lone_login(
        "",
        &[],
        "multipart/form-data; boundary=XyZ",
        multipart.as_bytes(),
    );
    let c = captures(&[], &login);
    let sent = String::from_utf8(replayed(&c, 0).body).expect("utf-8");
    let first = sent.find("alice-pass-1").expect("first value");
    let second = sent.find("alice-pass-2").expect("second value");
    assert!(first < second, "{sent}");
}
