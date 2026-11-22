//! Tests for `classify`: the bone's table, the order of decisions, the odd
//! cases and a property test. Built from literal bytes; no I/O.

use proptest::prelude::*;

use super::*;

fn headers(pairs: &[(&str, &str)]) -> Headers {
    let mut h = Headers::new();
    for (n, v) in pairs {
        h.push(*n, *v);
    }
    h
}

fn reply<'a>(status: u16, h: &'a Headers, body: &'a [u8]) -> Reply<'a> {
    Reply {
        status: Some(status),
        headers: h,
        body,
    }
}

fn order(id: u32, fetched: u32, req: u32) -> Vec<u8> {
    format!(
        "{{\"fetched_at\":\"2026-11-21T10:00:{fetched:02}Z\",\"id\":{id},\"item\":\"teapot\",\"owner\":\"bob\",\"qty\":2,\"request_id\":\"req-{req:04}\",\"total_cents\":4598}}"
    )
    .into_bytes()
}

fn reason(v: &Verdict) -> Option<Reason> {
    match &v.class {
        Class::Denied { why } | Class::Blocked { why } => Some(why.reason),
        _ => None,
    }
}

fn facts<'a>(
    session: &'a str,
    class: &'a str,
    anon_same: bool,
    seen_in: Option<&'a [String]>,
) -> CellFacts<'a> {
    CellFacts {
        session,
        class,
        reference: Some("alice"),
        anon_same,
        seen_in,
    }
}

/// bn-10kq: the one rule behind the compare's notes and the matrix flag.
#[test]
fn a_same_of_another_session_is_surprising_and_the_code_says_why() {
    let alice = vec!["alice".to_owned()];
    let both = vec!["alice".to_owned(), "bob".to_owned()];
    let with_anon = vec!["alice".to_owned(), "anon".to_owned()];
    // Not same, or the reference itself: never.
    for class in ["different", "denied", "blocked", "skipped", "untested"] {
        assert_eq!(surprise(&facts("bob", class, true, Some(&alice))), None);
    }
    assert_eq!(surprise(&facts("alice", "same", false, None)), None);
    // Seen only as alice, bob gets it: seen-only-as.
    assert_eq!(
        surprise(&facts("bob", "same", false, Some(&alice))),
        Some(Surprise::SeenOnlyAs)
    );
    // Seen as bob too, seen anonymously, or nothing known: check.
    assert_eq!(
        surprise(&facts("bob", "same", false, Some(&both))),
        Some(Surprise::Check)
    );
    assert_eq!(
        surprise(&facts("bob", "same", false, Some(&with_anon))),
        Some(Surprise::Check)
    );
    assert_eq!(
        surprise(&facts("bob", "same", false, None)),
        Some(Surprise::Check)
    );
    assert_eq!(
        surprise(&facts("bob", "same", false, Some(&[]))),
        Some(Surprise::Check)
    );
    // Anonymous got it too: public, for anon's own cell and for bob's.
    assert_eq!(
        surprise(&facts("anon", "same", true, Some(&alice))),
        Some(Surprise::Public)
    );
    assert_eq!(
        surprise(&facts("bob", "same", true, Some(&alice))),
        Some(Surprise::Public)
    );
    // bn-32pm: each note starts with the code the matrix shows.
    for s in [Surprise::Public, Surprise::SeenOnlyAs, Surprise::Check] {
        assert!(
            s.compare_note().starts_with(&format!("{}:", s.as_str())),
            "{s:?}"
        );
    }
    assert_eq!(
        serde_json::to_value(Surprise::SeenOnlyAs).expect("json"),
        serde_json::json!(Surprise::SeenOnlyAs.as_str())
    );
}

fn classify_plain(r: Reply<'_>, c: Reply<'_>) -> Verdict {
    classify(r, c, &Context::default())
}

// ---- the bone's table -------------------------------------------------------

#[test]
fn idor_same_body_for_another_user_is_same() {
    let h = headers(&[("content-type", "application/json")]);
    let a = order(1003, 1, 1);
    let a2 = order(1003, 2, 2);
    let cand = order(1003, 3, 3);
    let ctx = Context {
        second_reference: Some(reply(200, &h, &a2)),
        ..Context::default()
    };
    let v = classify(reply(200, &h, &a), reply(200, &h, &cand), &ctx);
    assert_eq!(v.class, Class::Same);
    assert!(v.masked);
}

#[test]
fn idor_without_second_reference_is_not_masked() {
    let h = headers(&[]);
    let a = order(1003, 1, 1);
    let cand = order(1003, 3, 3);
    let v = classify_plain(reply(200, &h, &a), reply(200, &h, &cand));
    assert!(!v.masked);
    // Two of the seven fields differ and the rest of the tokens match: a
    // plain comparison cannot tell the rotation from a real difference.
    assert!(matches!(v.class, Class::Different { .. }));
}

#[test]
fn correct_denial_403_is_denied() {
    let h = headers(&[]);
    let a = order(1003, 1, 1);
    let v = classify_plain(
        reply(200, &h, &a),
        reply(403, &h, b"{\"error\":\"forbidden\"}"),
    );
    let Class::Denied { why } = &v.class else {
        panic!("{v:?}")
    };
    assert_eq!(why.reason, Reason::Forbidden);
    assert_eq!(why.status, Some(403));
    assert_eq!(why.candidate_bytes, 21);
    assert_eq!(why.reference_bytes, a.len() as u64);
}

#[test]
fn soft_denial_200_with_a_short_not_allowed_body_is_denied() {
    let h = headers(&[]);
    let a = order(1003, 1, 1);
    let v = classify_plain(
        reply(200, &h, &a),
        reply(200, &h, b"{\"error\":\"not allowed\"}"),
    );
    assert_eq!(reason(&v), Some(Reason::SoftDenial));
}

#[test]
fn rotating_token_page_is_same_after_masking() {
    let h = headers(&[]);
    let page = |token: &str, csrf: &str| {
        format!(
            "<html><body><h1>Checkout</h1><form><input type=\"hidden\" name=\"csrf_token\" value=\"{csrf}\"><input type=\"hidden\" name=\"checkout_token\" value=\"{token}\"><label>Item</label><label>Quantity</label></form></body></html>"
        )
        .into_bytes()
    };
    let (a, a2, c) = (
        page("chk0001", "k1"),
        page("chk0002", "k2"),
        page("chk0003", "k3"),
    );
    let ctx = Context {
        second_reference: Some(reply(200, &h, &a2)),
        ..Context::default()
    };
    let masked = classify(reply(200, &h, &a), reply(200, &h, &c), &ctx);
    assert_eq!(masked.class, Class::Same);
    assert!(masked.masked);
    // Without masking the same pair is not Same (the rotation costs tokens).
    let plain = classify_plain(reply(200, &h, &a), reply(200, &h, &c));
    assert!(!plain.masked);
    assert!(matches!(plain.class, Class::Different { similarity } if similarity < 0.95));
}

#[test]
fn challenge_is_blocked_never_denied_or_different() {
    let h = headers(&[("cf-mitigated", "challenge")]);
    let plain = headers(&[]);
    let a = order(1003, 1, 1);
    let v = classify_plain(
        reply(200, &plain, &a),
        reply(403, &h, b"<html>Just a moment...</html>"),
    );
    let Class::Blocked { why } = &v.class else {
        panic!("{v:?}")
    };
    assert_eq!(why.reason, Reason::Challenge);
    assert_eq!(why.vendor.as_deref(), Some("cloudflare"));
}

// ---- order of decisions, as a table ----------------------------------------

#[test]
#[allow(clippy::too_many_lines, reason = "one table, one row per decision")]
fn order_of_decisions() {
    let plain = headers(&[]);
    let chal = headers(&[("cf-mitigated", "challenge")]);
    let login = headers(&[("location", "/login")]);
    let long = order(1, 1, 1);
    let ok = |status: u16| reply(status, &plain, &long);
    let rows: Vec<(&str, Reply, Reply, Context, Option<Reason>)> = vec![
        (
            "egress-blocked beats everything",
            ok(200),
            reply(403, &chal, b""),
            Context {
                egress_blocked: true,
                logged_out: Some("status 401"),
                ..Context::default()
            },
            Some(Reason::EgressBlocked),
        ),
        (
            "challenge beats logged-out and 403",
            ok(200),
            reply(403, &chal, b""),
            Context {
                logged_out: Some("status 403"),
                ..Context::default()
            },
            Some(Reason::Challenge),
        ),
        (
            "challenged reference",
            reply(403, &chal, b""),
            ok(200),
            Context::default(),
            Some(Reason::ReferenceChallenge),
        ),
        (
            "logged-out beats status",
            ok(200),
            reply(200, &plain, &long),
            Context {
                logged_out: Some("status 401"),
                ..Context::default()
            },
            Some(Reason::LoggedOut),
        ),
        (
            "401",
            ok(200),
            reply(401, &plain, b"x"),
            Context::default(),
            Some(Reason::Unauthorized),
        ),
        (
            "403",
            ok(200),
            reply(403, &plain, b"x"),
            Context::default(),
            Some(Reason::Forbidden),
        ),
        (
            "404",
            ok(200),
            reply(404, &plain, b"x"),
            Context::default(),
            Some(Reason::NotFound),
        ),
        (
            "redirect",
            ok(200),
            reply(302, &login, b""),
            Context::default(),
            Some(Reason::Redirect),
        ),
        (
            "redirect without location is not a denial",
            ok(200),
            reply(302, &plain, b""),
            Context::default(),
            None,
        ),
        (
            "304 is not a denial",
            ok(200),
            reply(304, &plain, b""),
            Context::default(),
            None,
        ),
        (
            "500 is not a denial",
            ok(200),
            reply(500, &plain, b"oops"),
            Context::default(),
            None,
        ),
        (
            "reference 403, candidate 403: no denial test",
            reply(403, &plain, b"{\"error\":\"forbidden\"}"),
            reply(403, &plain, b"{\"error\":\"forbidden\"}"),
            Context::default(),
            None,
        ),
        (
            "reference 404, candidate 404",
            reply(404, &plain, b"nope"),
            reply(404, &plain, b"nope"),
            Context::default(),
            None,
        ),
    ];
    for (name, r, c, ctx, want) in rows {
        let v = classify(r, c, &ctx);
        assert_eq!(reason(&v), want, "{name}: {v:?}");
    }
}

#[test]
fn redirect_to_the_location_the_reference_also_had_is_not_a_denial() {
    let login = headers(&[("location", "/done")]);
    let r = reply(201, &login, b"created");
    let c = reply(302, &login, b"created");
    assert_eq!(reason(&classify_plain(r, c)), None);
}

#[test]
fn candidate_304_is_different_with_zero_similarity() {
    let h = headers(&[]);
    let long = order(1, 1, 1);
    let v = classify_plain(reply(200, &h, &long), reply(304, &h, b""));
    assert_eq!(v.class, Class::Different { similarity: 0.0 });
}

#[test]
fn both_bodies_empty_is_same() {
    let h = headers(&[]);
    assert_eq!(
        classify_plain(reply(200, &h, b""), reply(200, &h, b"")).class,
        Class::Same
    );
    assert_eq!(
        classify_plain(reply(204, &h, b""), reply(204, &h, b"")).class,
        Class::Same
    );
}

#[test]
fn reference_403_with_a_different_candidate_is_different_not_denied() {
    let h = headers(&[]);
    let v = classify_plain(
        reply(403, &h, b"{\"error\":\"forbidden\"}"),
        reply(200, &h, &order(1, 1, 1)),
    );
    assert!(matches!(v.class, Class::Different { .. }), "{v:?}");
}

#[test]
fn short_body_equal_to_a_short_reference_is_same() {
    let h = headers(&[]);
    let body = b"{\"ok\":true}";
    assert_eq!(
        classify_plain(reply(200, &h, body), reply(200, &h, body)).class,
        Class::Same
    );
}

#[test]
fn different_status_class_is_different_even_with_equal_bodies() {
    let h = headers(&[]);
    let long = order(1, 1, 1);
    let v = classify_plain(reply(200, &h, &long), reply(500, &h, &long));
    assert!(matches!(v.class, Class::Different { .. }));
}

#[test]
fn threshold_is_a_parameter() {
    let h = headers(&[]);
    let a = order(1003, 1, 1);
    let c = order(1003, 3, 3);
    let loose = Context {
        same_similarity: 0.5,
        ..Context::default()
    };
    assert_eq!(
        classify(reply(200, &h, &a), reply(200, &h, &c), &loose).class,
        Class::Same
    );
    let nan = Context {
        same_similarity: f64::NAN,
        ..Context::default()
    };
    assert!(matches!(
        classify(reply(200, &h, &a), reply(200, &h, &c), &nan).class,
        Class::Different { .. }
    ));
}

#[test]
fn binary_bodies_compare_by_bytes() {
    let h = headers(&[]);
    let a = [0u8, 159, 146, 150, 0, 1, 2, 3];
    let mut b = a;
    b[7] = 9;
    assert_eq!(
        classify_plain(reply(200, &h, &a), reply(200, &h, &a)).class,
        Class::Same
    );
    let v = classify_plain(reply(200, &h, &a), reply(200, &h, &b));
    assert_eq!(v.class, Class::Different { similarity: 0.0 });
}

#[test]
fn two_mib_body_is_bounded_and_counted() {
    let h = headers(&[]);
    let big: Vec<u8> = "word ".repeat(2 * 1024 * 1024 / 5).into_bytes();
    let mut other = big.clone();
    other.extend_from_slice(b"tail");
    let ctx = Context {
        second_reference: Some(reply(200, &h, &big)),
        ..Context::default()
    };
    let v = classify(reply(200, &h, &big), reply(200, &h, &other), &ctx);
    assert!(v.partial);
    let total = (big.len() + other.len() + big.len()) as u64;
    assert!(v.steps <= ctx.limits.step_bound(total), "{}", v.steps);
    assert!(v.steps > 0);
}

#[test]
fn why_never_carries_response_text() {
    let h = headers(&[]);
    let secret = b"SECRET-BODY-TEXT";
    let v = classify_plain(reply(200, &h, &order(1, 1, 1)), reply(403, &h, secret));
    let json = serde_json::to_string(&v).unwrap_or_default();
    assert!(!json.contains("SECRET"), "{json}");
    assert!(
        json.starts_with(
            r#"{"class":"denied","why":{"reason":"forbidden","status":403,"candidate_bytes":16,"#
        ),
        "{json}"
    );
}

#[test]
fn serialized_names_are_stable() {
    let same = serde_json::to_value(Verdict::early(Class::Same)).unwrap_or_default();
    assert_eq!(same["class"], "same");
    let diff = serde_json::to_value(Class::Different { similarity: 0.25 }).unwrap_or_default();
    assert_eq!(diff["class"], "different");
    assert_eq!(diff["similarity"], 0.25);
    for (r, s) in [
        (Reason::LoggedOut, "logged-out"),
        (Reason::SoftDenial, "soft-denial"),
        (Reason::EgressBlocked, "egress-blocked"),
        (Reason::ReferenceChallenge, "reference-challenge"),
    ] {
        assert_eq!(serde_json::to_value(r).unwrap_or_default(), s);
        assert_eq!(r.as_str(), s);
    }
}

// ---- property --------------------------------------------------------------

fn arb_headers() -> impl Strategy<Value = Headers> {
    prop::collection::vec(
        (
            prop::collection::vec(any::<u8>(), 0..12),
            prop::collection::vec(any::<u8>(), 0..40),
        ),
        0..6,
    )
    .prop_map(|pairs| {
        let mut h = Headers::new();
        for (n, v) in pairs {
            h.push(n, v);
        }
        h
    })
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    #[test]
    fn never_panics_deterministic_and_self_is_same(
        status in prop::option::of(any::<u16>()),
        status2 in prop::option::of(any::<u16>()),
        h in arb_headers(),
        body in prop::collection::vec(any::<u8>(), 0..2048),
        body2 in prop::collection::vec(any::<u8>(), 0..2048),
        second in any::<bool>(),
        logged_out in any::<bool>(),
        egress in any::<bool>(),
        threshold in any::<f64>(),
    ) {
        let ctx = Context {
            logged_out: logged_out.then_some("status 401"),
            egress_blocked: egress,
            second_reference: second.then_some(Reply { status: status2, headers: &h, body: &body2 }),
            same_similarity: threshold,
            ..Context::default()
        };
        let a = Reply { status, headers: &h, body: &body };
        let b = Reply { status: status2, headers: &h, body: &body2 };
        let first = classify(a, b, &ctx);
        prop_assert_eq!(&first, &classify(a, b, &ctx));

        let me = classify(a, a, &ctx);
        let challenged = crate::challenge::classify(status.unwrap_or(0), &h, &body).is_some();
        match me.class {
            Class::Same => {}
            Class::Blocked { .. } => prop_assert!(egress || challenged),
            Class::Denied { why } => {
                prop_assert!(logged_out);
                prop_assert_eq!(why.reason, Reason::LoggedOut);
            }
            Class::Different { similarity } => {
                prop_assert!(false, "classify(a, a) was Different({similarity})");
            }
        }
    }
}
