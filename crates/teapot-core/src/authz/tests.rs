//! Tests for `classify`: the bone's table, the order of decisions, the odd
//! cases and a property test. Built from literal bytes; no I/O.

use proptest::prelude::*;

use super::*;

/// Values the operator declared (the only ones that prove own data).
fn declared<I: IntoIterator<Item = &'static str>>(values: I) -> Identity {
    Identity::of(values, Vec::<&str>::new())
}

fn declared_owned(values: &[String]) -> Identity {
    Identity::of(values, Vec::<&str>::new())
}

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
        other_identity: false,
        identity_partial: false,
        owner_evidence: false,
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
    for s in [
        Surprise::OtherIdentity,
        Surprise::Public,
        Surprise::SeenOnlyAs,
        Surprise::Check,
    ] {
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
            Class::Different { similarity } | Class::OwnData { similarity } => {
                prop_assert!(false, "classify(a, a) was {:?} ({similarity})", me.class);
            }
        }
    }
}

/// A profile page naming `user` and showing their e-mail, with a long
/// fixed text so one name is a small part of it (Juice Shop's `/profile`:
/// similarity 0.99, bn-28z2).
fn profile(signed_in: &str, user: &str) -> Vec<u8> {
    let filler = "Your profile lists what this shop knows about you. ".repeat(12);
    format!(
        "<nav>Signed in as {signed_in}</nav><h1>Profile</h1><p>{filler}</p><p>Name: {user}</p><p>Email: {user}@shop.test</p>"
    )
    .into_bytes()
}

/// bn-28z2: a page that differs only in each user's own identity is
/// `own-data`, not `same`; one user's identity in the other's answer is
/// still `same` and says so; without identities nothing changes.
#[test]
fn own_identity_is_own_data_and_another_users_identity_is_still_flagged() {
    let h = headers(&[("content-type", "text/html")]);
    let jim = declared(["jim", "jim@shop.test"]);
    let bender = declared(["bender", "bender@shop.test"]);
    let ids = Identities {
        reference: &jim,
        candidate: &bender,
    };
    let (r1, r2) = (profile("jim", "jim"), profile("jim", "jim"));
    let ctx = |with: bool| Context {
        second_reference: Some(reply(200, &h, &r2)),
        identities: with.then_some(ids),
        ..Context::default()
    };

    // The bug: one name and one e-mail apart reads as same.
    let own = profile("bender", "bender");
    let before = classify(reply(200, &h, &r1), reply(200, &h, &own), &ctx(false));
    assert_eq!(before.class, Class::Same, "{before:?}");
    let v = classify(reply(200, &h, &r1), reply(200, &h, &own), &ctx(true));
    assert!(
        matches!(v.class, Class::OwnData { similarity } if similarity < 1.0),
        "{v:?}"
    );
    assert!(!v.other_identity);
    let json = serde_json::to_value(&v).expect("json");
    assert_eq!(json["class"], "own-data", "{json}");

    // A leak: bender sees jim's profile, under his own header.
    let leak = profile("bender", "jim");
    let v = classify(reply(200, &h, &r1), reply(200, &h, &leak), &ctx(true));
    assert_eq!(v.class, Class::Same, "{v:?}");
    assert!(v.other_identity, "{v:?}");
    // The same leak on a page too short to be same unmasked is same too.
    let short_ref = b"<p>Signed in as jim</p><p>jim@shop.test</p>".to_vec();
    let short_leak = b"<p>Signed in as bender</p><p>jim@shop.test</p>".to_vec();
    let v = classify(
        reply(200, &h, &short_ref),
        reply(200, &h, &short_leak),
        &Context {
            second_reference: Some(reply(200, &h, &short_ref)),
            identities: Some(ids),
            ..Context::default()
        },
    );
    assert_eq!(v.class, Class::Same, "{v:?}");
    assert!(v.other_identity);
    // The reference's own answer naming the candidate (a list of users)
    // is a leak too.
    let list_ref = b"<li>jim@shop.test</li><li>bender@shop.test</li>".to_vec();
    let v = classify(
        reply(200, &h, &list_ref),
        reply(200, &h, &list_ref),
        &Context {
            second_reference: Some(reply(200, &h, &list_ref)),
            identities: Some(ids),
            ..Context::default()
        },
    );
    assert_eq!(v.class, Class::Same, "{v:?}");
    assert!(v.other_identity);

    // Another difference beside the name stays different.
    let mut other = profile("bender", "bender");
    other.extend_from_slice(b"<p>Address: 1 Robot Way, Unit 22</p>".repeat(8).as_slice());
    let v = classify(reply(200, &h, &r1), reply(200, &h, &other), &ctx(true));
    assert!(matches!(v.class, Class::Different { .. }), "{v:?}");
    // Only one side known: no own-data (the candidate's name is unknown).
    let nobody = Identity::default();
    let v = classify(
        reply(200, &h, &r1),
        reply(200, &h, &own),
        &Context {
            second_reference: Some(reply(200, &h, &r2)),
            identities: Some(Identities {
                reference: &jim,
                candidate: &nobody,
            }),
            ..Context::default()
        },
    );
    assert_ne!(
        std::mem::discriminant(&v.class),
        std::mem::discriminant(&Class::OwnData { similarity: 0.0 }),
        "{v:?}"
    );
    // A denial is a denial whatever the identities.
    let v = classify(reply(200, &h, &r1), reply(403, &h, b"no"), &ctx(true));
    assert_eq!(reason(&v), Some(Reason::Forbidden));
}

/// Review cr-2htawl of bn-28z2: one session's e-mail `a@b.test` is also
/// matched as `a%40b.test`, and that is the other session's literal value.
/// The byte form is both sessions': in either order, and whichever answer
/// holds it, the comparison is never clean and never `other-identity` on
/// that form alone. A form only the other session owns keeps its meaning.
#[test]
fn a_byte_form_two_identities_own_is_ambiguous_never_first_wins() {
    let h = headers(&[("content-type", "text/plain")]);
    let mail = declared(["a@b.test"]);
    let literal = declared(["a%40b.test"]);
    let judge = |reference: &Identity, candidate: &Identity, r: &[u8], c: &[u8]| {
        classify(
            reply(200, &h, r),
            reply(200, &h, c),
            &Context {
                second_reference: Some(reply(200, &h, r)),
                identities: Some(Identities {
                    reference,
                    candidate,
                }),
                ..Context::default()
            },
        )
    };
    let holds = b"<p>account a%40b.test, 3 orders, 2 returns</p>".to_vec();
    let plain = b"<p>account someone, 3 orders, 2 returns</p>".to_vec();
    for (order, reference, candidate) in [
        ("mail first", &mail, &literal),
        ("literal first", &literal, &mail),
    ] {
        for (place, r, c) in [
            ("in the reference", &holds, &plain),
            ("in the candidate", &plain, &holds),
            ("in both", &holds, &holds),
        ] {
            let v = judge(reference, candidate, r, c);
            assert!(v.identity_partial, "{order}, {place}: {v:?}");
            assert!(!v.other_identity, "{order}, {place}: {v:?}");
        }
    }
    // The form only the reference owns, in the candidate's answer: a leak.
    let unrelated = declared(["c%40d.test"]);
    let v = judge(&mail, &unrelated, &plain, &holds);
    assert!(v.other_identity && !v.identity_partial, "{v:?}");
}

/// Lead review of bn-28z2: a candidate that fills the match cap with a
/// longer value of its own hides a shorter reference value behind it. A
/// partial mask is never own-data: the unmasked class stays, and the verdict
/// says the identity check was incomplete.
#[test]
fn a_capped_identity_mask_is_never_own_data_and_says_so() {
    use super::identity::MAX_HITS;
    let h = headers(&[("content-type", "text/plain")]);
    let jim = declared(["jim"]);
    let bender = declared(["bender-robot"]);
    // The reference names itself past the cap; the candidate fills the cap
    // with its own longer value, then names jim.
    let mut r = "jim ".repeat(MAX_HITS);
    r.push_str("jim");
    let mut c = "bender-robot ".repeat(MAX_HITS);
    c.push_str("jim");
    let (r, c) = (r.into_bytes(), c.into_bytes());
    let ctx = Context {
        second_reference: Some(reply(200, &h, &r)),
        identities: Some(Identities {
            reference: &jim,
            candidate: &bender,
        }),
        ..Context::default()
    };
    let v = classify(reply(200, &h, &r), reply(200, &h, &c), &ctx);
    assert!(matches!(v.class, Class::Different { .. }), "{v:?}");
    assert!(v.identity_partial, "{v:?}");
    assert!(!v.other_identity, "{v:?}");
}

/// Lead review of bn-28z2: binary bodies are compared by their bytes and
/// never identity-masked, so two unequal binary answers that differ in
/// their identity bytes stay Different. The identity pass could not judge
/// them, so it says it was cut (review cr-2htawl: never nothing).
#[test]
fn binary_answers_are_not_identity_masked() {
    let h = headers(&[("content-type", "application/octet-stream")]);
    let jim = declared(["jim"]);
    let bender = declared(["bender"]);
    let blob = |name: &str| {
        let mut b = vec![0_u8, 1, 2, 3, 0, 0, 7, 0];
        b.extend_from_slice(name.as_bytes());
        b.extend_from_slice(&[0, 9, 0, 0, 4, 0, 2, 0]);
        b
    };
    let (r, c) = (blob("jim"), blob("bender"));
    assert!(crate::filter::eval::is_binary_body(&r));
    let v = classify(
        reply(200, &h, &r),
        reply(200, &h, &c),
        &Context {
            second_reference: Some(reply(200, &h, &r)),
            identities: Some(Identities {
                reference: &jim,
                candidate: &bender,
            }),
            ..Context::default()
        },
    );
    assert!(
        matches!(v.class, Class::Different { similarity } if similarity == 0.0),
        "{v:?}"
    );
    assert!(v.identity_partial && !v.other_identity, "{v:?}");
}

/// Lead review of bn-28z2: an answer that is not whole (the caller says
/// so, or it is longer than what is read) decides no class from the
/// identity pass, even when the part read differs only in each user's own
/// identity.
#[test]
fn an_incomplete_answer_is_never_own_data() {
    let h = headers(&[("content-type", "text/html")]);
    let jim = declared(["jim", "jim@shop.test"]);
    let bender = declared(["bender", "bender@shop.test"]);
    let ids = Identities {
        reference: &jim,
        candidate: &bender,
    };
    let (r, c) = (profile("jim", "jim"), profile("bender", "bender"));
    let judge = |r: &[u8], c: &[u8], incomplete: bool| {
        classify(
            reply(200, &h, r),
            reply(200, &h, c),
            &Context {
                second_reference: Some(reply(200, &h, r)),
                identities: Some(ids),
                incomplete,
                ..Context::default()
            },
        )
    };
    assert!(matches!(judge(&r, &c, false).class, Class::OwnData { .. }));
    let v = judge(&r, &c, true);
    assert_eq!(v.class, Class::Same, "{v:?}");
    assert!(v.identity_partial && !v.other_identity, "{v:?}");
    // Longer than what is read: the rest is unseen.
    let mut long_r = r;
    long_r.resize(MAX_COMPARE_BODY + 10, b' ');
    let mut long_c = c;
    long_c.resize(MAX_COMPARE_BODY + 10, b' ');
    let v = judge(&long_r, &long_c, false);
    assert!(!matches!(v.class, Class::OwnData { .. }), "{v:?}");
    assert!(v.identity_partial, "{v:?}");
}

/// Review cr-uxh733 of bn-28z2: the replacement is a sentinel found in no
/// compared body, so a target's own bytes never pass for a masked value.
#[test]
fn a_masked_value_never_collides_with_the_targets_own_bytes() {
    let h = headers(&[("content-type", "application/json")]);
    let judge = |a: &Identity, b: &Identity, r: &[u8], c: &[u8]| {
        classify(
            reply(200, &h, r),
            reply(200, &h, c),
            &Context {
                second_reference: Some(reply(200, &h, r)),
                identities: Some(Identities {
                    reference: a,
                    candidate: b,
                }),
                ..Context::default()
            },
        )
    };
    let not_own = |v: &Verdict| !matches!(v.class, Class::OwnData { .. });
    // A number and a literal zero.
    let (a, b) = (declared(["12345"]), declared(["67890"]));
    let v = judge(
        &a,
        &b,
        br#"{"user_id":12345,"owner":12345,"slot":0}"#,
        br#"{"user_id":0,"owner":0,"slot":67890}"#,
    );
    assert!(not_own(&v), "{v:?}");
    // Text and the old placeholder's own bytes.
    let (a, b) = (declared(["jim"]), declared(["bender"]));
    let v = judge(
        &a,
        &b,
        b"name: jim, by: jim, note: teapot-identity",
        b"name: teapot-identity, by: teapot-identity, note: bender",
    );
    assert!(not_own(&v), "{v:?}");
    // Every sentinel taken by the target: no identity class, and it says so.
    let mut taken = String::from("name: jim.");
    for n in 0..identity::MAX_SENTINELS {
        taken.push_str(&String::from_utf8_lossy(&identity::sentinel(n)));
        taken.push(' ');
    }
    let other = taken.replace("jim", "bender");
    let v = judge(&a, &b, taken.as_bytes(), other.as_bytes());
    assert!(not_own(&v), "{v:?}");
    assert!(v.identity_partial, "{v:?}");
}

/// Review cr-uxh733 of bn-28z2: another session's identity in an answer is
/// surprising whatever the class, before every other code; never on the
/// reference's own cell.
#[test]
fn another_sessions_identity_is_surprising_whatever_the_class() {
    let leak = |class, anon_same| CellFacts {
        other_identity: true,
        identity_partial: false,
        ..facts("bob", class, anon_same, None)
    };
    for class in ["same", "different", "denied", "blocked"] {
        assert_eq!(
            surprise(&leak(class, false)),
            Some(Surprise::OtherIdentity),
            "{class}"
        );
    }
    assert_eq!(surprise(&leak("same", true)), Some(Surprise::OtherIdentity));
    let own = CellFacts {
        other_identity: true,
        identity_partial: false,
        ..facts("alice", "same", false, None)
    };
    assert_eq!(surprise(&own), None);
}

/// Review cr-uxh733 of bn-28z2 (lead decision): `own-data` needs the masked
/// answers to be byte for byte the same; a similarity of the rest cannot
/// tell that an identity value moved to another field.
#[test]
#[allow(
    clippy::many_single_char_names,
    reason = "the same judge, identities and verdict names as the tests above"
)]
fn own_data_needs_the_masked_answers_to_be_identical() {
    use std::fmt::Write as _;
    let h = headers(&[("content-type", "application/json")]);
    let judge = |a: &Identity, b: &Identity, r: &[u8], c: &[u8]| {
        classify(
            reply(200, &h, r),
            reply(200, &h, c),
            &Context {
                second_reference: Some(reply(200, &h, r)),
                identities: Some(Identities {
                    reference: a,
                    candidate: b,
                }),
                ..Context::default()
            },
        )
    };
    let own = |v: &Verdict| matches!(v.class, Class::OwnData { .. });
    // The reviewer's case: the two ids sit in different fields.
    let (a, b) = (declared(["12345"]), declared(["67890"]));
    let v = judge(
        &a,
        &b,
        br#"{"user_id":12345,"slot":0}"#,
        br#"{"user_id":0,"slot":67890}"#,
    );
    assert!(!own(&v), "{v:?}");
    // Swapped fields: the name moves from the owner to the viewer.
    let (a, b) = (declared(["jim"]), declared(["bender"]));
    let v = judge(
        &a,
        &b,
        br#"{"owner":"jim","viewer":"guest","plan":"gold"}"#,
        br#"{"owner":"guest","viewer":"bender","plan":"gold"}"#,
    );
    assert!(!own(&v), "{v:?}");
    // The re-review's case: the same move under a hundred unchanged fields,
    // where any similarity of the rest stays above the threshold.
    let mut filler = String::new();
    for n in 0..100 {
        let _ = write!(filler, r#","k{n}":"v{n}""#);
    }
    let theirs = format!(r#"{{"owner":"jim","viewer":"guest"{filler}}}"#);
    let mine = format!(r#"{{"owner":"guest","viewer":"bender"{filler}}}"#);
    let v = judge(&a, &b, theirs.as_bytes(), mine.as_bytes());
    assert!(!own(&v), "{v:?}");
    // The ordinary class stands: `same` by the unmasked bag, which the
    // compare flags for review.
    assert!(matches!(v.class, Class::Same), "{v:?}");
    // The same shape, only the identity differs: still own data.
    let (a, b) = (
        declared(["jim", "jim@juice-sh.op", "12345"]),
        declared(["bender", "bender@juice-sh.op", "67890"]),
    );
    let v = judge(
        &a,
        &b,
        br#"{"id":12345,"user":"jim","email":"jim@juice-sh.op","plan":"gold","orders":3}"#,
        br#"{"id":67890,"user":"bender","email":"bender@juice-sh.op","plan":"gold","orders":3}"#,
    );
    assert!(own(&v), "{v:?}");
}

/// Re-review of bn-28z2 (cr-uxh733): a value both sessions share proves
/// nothing, so the own-data proof masks only each side's own values. A
/// shared value that moves between fields, alone or with an own value, is
/// not own data; one that stays in its field is.
#[test]
#[allow(
    clippy::many_single_char_names,
    reason = "the same judge, identities and verdict names as the tests above"
)]
fn a_shared_value_that_moves_is_not_own_data() {
    let h = headers(&[("content-type", "application/json")]);
    let judge = |a: &Identity, b: &Identity, r: &[u8], c: &[u8]| {
        classify(
            reply(200, &h, r),
            reply(200, &h, c),
            &Context {
                second_reference: Some(reply(200, &h, r)),
                identities: Some(Identities {
                    reference: a,
                    candidate: b,
                }),
                ..Context::default()
            },
        )
    };
    let own = |v: &Verdict| matches!(v.class, Class::OwnData { .. });
    // The reviewer's case: the shared tenant and the own name swap fields.
    let (a, b) = (declared(["alice", "acme"]), declared(["bob", "acme"]));
    let v = judge(
        &a,
        &b,
        br#"{"owner":"acme","viewer":"alice","secret":"victim"}"#,
        br#"{"owner":"bob","viewer":"acme","secret":"victim"}"#,
    );
    assert!(!own(&v), "{v:?}");
    assert!(
        !v.other_identity,
        "a shared value is never the other's: {v:?}"
    );
    // A shared tenant id moved between fields.
    let (a, b) = (declared(["12345", "99999"]), declared(["67890", "99999"]));
    let v = judge(
        &a,
        &b,
        br#"{"tenant":99999,"user":12345,"plan":"gold"}"#,
        br#"{"tenant":67890,"user":99999,"plan":"gold"}"#,
    );
    assert!(!own(&v), "{v:?}");
    // A shared name moved between fields.
    let (a, b) = (
        declared(["jim", "acme-corp"]),
        declared(["bender", "acme-corp"]),
    );
    let v = judge(
        &a,
        &b,
        b"<p>Company: acme-corp</p><p>User: jim</p>",
        b"<p>Company: bender</p><p>User: acme-corp</p>",
    );
    assert!(!own(&v), "{v:?}");
    // The shared tenant in the same field on both sides, only the own
    // values differ: own data.
    let (a, b) = (
        declared(["jim", "12345", "acme-corp"]),
        declared(["bender", "67890", "acme-corp"]),
    );
    let v = judge(
        &a,
        &b,
        br#"{"tenant":"acme-corp","user":"jim","id":12345,"plan":"gold"}"#,
        br#"{"tenant":"acme-corp","user":"bender","id":67890,"plan":"gold"}"#,
    );
    assert!(own(&v), "{v:?}");
}

/// Re-review of bn-28z2 (cr-uxh733, th-2mu6t8): a value the target can set
/// (a token cookie it sent the candidate, a "who am I" answer) never proves
/// own data. It can still make a leak: one the reference declared, in the
/// candidate's answer, is the reference's.
#[test]
fn a_derived_value_never_proves_own_data_but_still_shows_a_leak() {
    let h = headers(&[("content-type", "application/json")]);
    let judge = |a: &Identity, b: &Identity, r: &[u8], c: &[u8]| {
        classify(
            reply(200, &h, r),
            reply(200, &h, c),
            &Context {
                second_reference: Some(reply(200, &h, r)),
                identities: Some(Identities {
                    reference: a,
                    candidate: b,
                }),
                ..Context::default()
            },
        )
    };
    let own = |v: &Verdict| matches!(v.class, Class::OwnData { .. });
    let reference = br#"{"user":"alice","secret":"victim-data"}"#;
    let candidate = br#"{"user":"victim-90001","secret":"victim-data"}"#;
    // The target set bob a token cookie whose subject is the victim.
    let alice = declared(["alice"]);
    let poisoned = Identity::of(["bob"], ["victim-90001"]);
    let v = judge(&alice, &poisoned, reference, candidate);
    assert!(!own(&v), "{v:?}");
    assert!(
        v.identity_undeclared,
        "own data no declaration proves: {v:?}"
    );
    // The same from a "who am I" answer naming the victim, with nothing
    // declared for bob.
    let whoami = Identity::of(Vec::<&str>::new(), ["victim-90001"]);
    let v = judge(&alice, &whoami, reference, candidate);
    assert!(!own(&v), "{v:?}");
    // The victim is alice's declared id: bob's answer holds it, a leak,
    // although bob's token says it too.
    let victim = declared(["alice", "victim-90001"]);
    let v = judge(&victim, &poisoned, reference, candidate);
    assert!(!own(&v), "{v:?}");
    assert!(v.other_identity, "{v:?}");
    assert_eq!(
        surprise(&CellFacts {
            other_identity: v.other_identity,
            identity_partial: v.identity_partial,
            ..facts("bob", "different", false, None)
        }),
        Some(Surprise::OtherIdentity)
    );
    // Declared on both sides, only the declared values differ: own data.
    let bob = declared(["bob"]);
    let v = judge(
        &alice,
        &bob,
        br#"{"user":"alice","plan":"gold"}"#,
        br#"{"user":"bob","plan":"gold"}"#,
    );
    assert!(own(&v), "{v:?}");
    assert!(!v.identity_undeclared, "{v:?}");
    // Nothing declared: never own data, and the verdict says why.
    let (a, b) = (
        Identity::of(Vec::<&str>::new(), ["alice"]),
        Identity::of(Vec::<&str>::new(), ["bob"]),
    );
    let v = judge(
        &a,
        &b,
        br#"{"user":"alice","plan":"gold"}"#,
        br#"{"user":"bob","plan":"gold"}"#,
    );
    assert!(!own(&v), "{v:?}");
    assert!(v.identity_undeclared, "{v:?}");
}

/// Review cr-uxh733 of bn-28z2: masking explains a cell, it never clears
/// one. A viewer envelope around alice's balance and secret, and a
/// "Signed in as" banner around a constant payload, are `own-data` with
/// declared identities, and an `own-data` cell is surprising whatever its
/// reason (a legacy row has none).
#[test]
fn own_data_is_surprising_for_a_viewer_envelope_and_a_banner() {
    let alice = declared(["alice"]);
    let bob = declared(["bobby"]);
    for (kind, reference, candidate) in [
        (
            "application/json",
            r#"{"viewer":"alice","balance":100000,"secret":"victim"}"#.to_owned(),
            r#"{"viewer":"bobby","balance":100000,"secret":"victim"}"#.to_owned(),
        ),
        (
            "text/html",
            "<html><body><p>Signed in as alice</p><p>Balance 100000, secret victim</p></body></html>"
                .to_owned(),
            "<html><body><p>Signed in as bobby</p><p>Balance 100000, secret victim</p></body></html>"
                .to_owned(),
        ),
    ] {
        let h = headers(&[("content-type", kind)]);
        let v = classify(
            reply(200, &h, reference.as_bytes()),
            reply(200, &h, candidate.as_bytes()),
            &Context {
                second_reference: Some(reply(200, &h, reference.as_bytes())),
                identities: Some(Identities {
                    reference: &alice,
                    candidate: &bob,
                }),
                ..Context::default()
            },
        );
        assert!(matches!(v.class, Class::OwnData { .. }), "{kind}: {v:?}");
        assert_eq!(
            surprise(&facts("bob", "own-data", false, None)),
            Some(Surprise::OwnData),
            "{kind}"
        );
    }
    // The reference's own cell is never surprising.
    assert_eq!(surprise(&facts("alice", "own-data", false, None)), None);
}

/// Review cr-uxh733 of bn-28z2: a 500 candidate that holds alice's declared
/// identity is a leak although the status classes differ: `different` (no
/// class promotion across status classes) with `other-identity`, and
/// surprising.
#[test]
fn a_500_holding_the_references_identity_is_a_leak_across_status_classes() {
    let alice = declared(["alice@shop.test"]);
    let bob = declared(["bobby@shop.test"]);
    let json = headers(&[("content-type", "application/json")]);
    let text = headers(&[("content-type", "text/plain")]);
    let reference = br#"{"email":"alice@shop.test","orders":[1001,1002]}"#;
    let candidate = b"Internal error while rendering the order of alice@shop.test (order 1001)";
    let v = classify(
        reply(200, &json, reference),
        reply(500, &text, candidate),
        &Context {
            second_reference: Some(reply(200, &json, reference)),
            identities: Some(Identities {
                reference: &alice,
                candidate: &bob,
            }),
            ..Context::default()
        },
    );
    assert!(matches!(v.class, Class::Different { .. }), "{v:?}");
    assert!(v.other_identity, "{v:?}");
    assert_eq!(
        surprise(&CellFacts {
            other_identity: v.other_identity,
            identity_partial: v.identity_partial,
            ..facts("bob", "different", false, None)
        }),
        Some(Surprise::OtherIdentity)
    );
    // Without alice's value in it, the 500 is an ordinary `different`.
    let v = classify(
        reply(200, &json, reference),
        reply(500, &text, b"Internal error"),
        &Context {
            second_reference: Some(reply(200, &json, reference)),
            identities: Some(Identities {
                reference: &alice,
                candidate: &bob,
            }),
            ..Context::default()
        },
    );
    assert!(!v.other_identity, "{v:?}");
}

/// Review cr-uxh733 of bn-28z2: a denial that holds the reference's
/// declared identity is a leak. 401, 403, 404, a logged-out answer and a
/// redirect, each carrying alice's identity to bob, keep their `denied`
/// class with `other_identity` set; the same denials without it do not.
#[test]
fn a_denial_that_names_the_reference_user_is_a_leak_and_keeps_its_class() {
    let alice = declared(["alice@shop.test"]);
    let bob = declared(["bobby@shop.test"]);
    let json = headers(&[("content-type", "application/json")]);
    let away = headers(&[
        ("content-type", "text/html"),
        ("location", "/login?next=/orders/1001"),
    ]);
    let reference = br#"{"email":"alice@shop.test","orders":[1001,1002],"total_cents":2500}"#;
    let leaky: &[u8] = br#"{"error":"not yours","owner":"alice@shop.test","secret":"victim"}"#;
    let plain: &[u8] = br#"{"error":"not yours"}"#;
    let judge = |status: u16, h: &Headers, body: &[u8], logged_out: Option<&str>| {
        classify(
            reply(200, &json, reference),
            reply(status, h, body),
            &Context {
                second_reference: Some(reply(200, &json, reference)),
                logged_out,
                identities: Some(Identities {
                    reference: &alice,
                    candidate: &bob,
                }),
                ..Context::default()
            },
        )
    };
    for (what, status, h, logged_out) in [
        ("401", 401, &json, None),
        ("403", 403, &json, None),
        ("404", 404, &json, None),
        (
            "logged out",
            200,
            &json,
            Some("status:200 and body:not yours"),
        ),
        ("redirect", 302, &away, None),
    ] {
        let v = judge(status, h, leaky, logged_out);
        assert!(matches!(v.class, Class::Denied { .. }), "{what}: {v:?}");
        assert!(v.other_identity, "{what}: {v:?}");
        assert_eq!(
            surprise(&CellFacts {
                other_identity: v.other_identity,
                identity_partial: v.identity_partial,
                ..facts("bob", "denied", false, None)
            }),
            Some(Surprise::OtherIdentity),
            "{what}"
        );
        // The control: the same denial with no identity in it.
        let v = judge(status, h, plain, logged_out);
        assert!(matches!(v.class, Class::Denied { .. }), "{what}: {v:?}");
        assert!(!v.other_identity, "{what}: {v:?}");
    }
}

/// Review cr-uxh733 of bn-28z2: an early return keeps the whole identity
/// pass, not only its leak. A 403 that fills the match cap with the
/// candidate's own longer value before it names alice is `identity-partial`
/// (the cap hid the leak); a cut or partial capture of a denial is
/// `identity-partial` when the part read holds no leak, and
/// `other-identity` when it does. Each keeps its class and is surprising.
#[test]
fn a_capped_or_cut_denial_says_its_identity_pass_was_cut() {
    use super::identity::MAX_HITS;
    let alice = declared(["alice@shop.test"]);
    let bob = declared(["bobby.tables@shop.test"]);
    let json = headers(&[("content-type", "application/json")]);
    let reference = br#"{"email":"alice@shop.test","orders":[1001,1002]}"#;
    let judge = |body: &[u8], incomplete: bool| {
        classify(
            reply(200, &json, reference),
            reply(403, &json, body),
            &Context {
                second_reference: Some(reply(200, &json, reference)),
                identities: Some(Identities {
                    reference: &alice,
                    candidate: &bob,
                }),
                incomplete,
                ..Context::default()
            },
        )
    };
    let flagged = |v: &Verdict| {
        surprise(&CellFacts {
            other_identity: v.other_identity,
            identity_partial: v.identity_partial,
            ..facts("bob", "denied", false, None)
        })
    };
    // The cap: 4,096 of bob's longer value, then alice's.
    let mut capped = String::from(r#"{"error":"forbidden","seen":""#);
    capped.push_str(&"bobby.tables@shop.test ".repeat(MAX_HITS));
    capped.push_str(r#"","owner":"alice@shop.test"}"#);
    let v = judge(capped.as_bytes(), false);
    assert!(matches!(v.class, Class::Denied { .. }), "{v:?}");
    assert!(v.identity_partial && !v.other_identity, "{v:?}");
    assert_eq!(flagged(&v), Some(Surprise::IdentityPartial));
    // A capture that stopped early, nothing in the part read.
    let plain: &[u8] = br#"{"error":"forbidden"}"#;
    let v = judge(plain, true);
    assert!(matches!(v.class, Class::Denied { .. }), "{v:?}");
    assert!(v.identity_partial && !v.other_identity, "{v:?}");
    assert_eq!(flagged(&v), Some(Surprise::IdentityPartial));
    // A body past the limit, alice's value after the cut.
    let mut long = br#"{"error":"forbidden","pad":""#.to_vec();
    long.resize(MAX_COMPARE_BODY + 10, b'x');
    long.extend_from_slice(br#"","owner":"alice@shop.test"}"#);
    let v = judge(&long, false);
    assert!(matches!(v.class, Class::Denied { .. }), "{v:?}");
    assert!(v.identity_partial && !v.other_identity, "{v:?}");
    assert_eq!(flagged(&v), Some(Surprise::IdentityPartial));
    // Cut too, but the leak is in the part read: still a leak.
    let leaky: &[u8] = br#"{"error":"forbidden","owner":"alice@shop.test"}"#;
    let v = judge(leaky, true);
    assert!(matches!(v.class, Class::Denied { .. }), "{v:?}");
    assert!(v.other_identity && v.identity_partial, "{v:?}");
    assert_eq!(flagged(&v), Some(Surprise::OtherIdentity));
    // The control: a whole 403 with no identity in it clears nothing and
    // flags nothing.
    let v = judge(plain, false);
    assert!(!v.identity_partial && !v.other_identity, "{v:?}");
    assert_eq!(flagged(&v), None);
}

/// Review cr-2htawl of bn-28z2: a binary optional reference (the second, or
/// a further one) is left out of the identity pass, as the comparison
/// leaves it out; it never turns the pass off. A text candidate that holds
/// the owner's identity is a leak, denied or different, with the identity
/// declared or derived. A binary candidate cannot be judged: the pass is
/// partial, never nothing.
#[test]
fn a_binary_reference_sample_never_turns_the_identity_pass_off() {
    let json = headers(&[("content-type", "application/json")]);
    let octets = headers(&[("content-type", "application/octet-stream")]);
    let reference: &[u8] =
        br#"{"email":"alice@shop.test","orders":[1001,1002],"total_cents":2500}"#;
    let mut octet_body = vec![0_u8, 1, 2, 0, 0, 7];
    octet_body.extend_from_slice(b"alice@shop.test");
    octet_body.extend_from_slice(&[0, 9, 0, 0]);
    let denied: &[u8] = br#"{"error":"not yours","owner":"alice@shop.test"}"#;
    let different: &[u8] = br#"{"kind":"audit","entries":[{"by":"alice@shop.test","at":"x"},{"by":"system","at":"y"}],"page":3,"of":9}"#;
    let bob = declared(["bobby@shop.test"]);
    let declared_alice = declared(["alice@shop.test"]);
    let derived_alice = Identity::of(Vec::<&str>::new(), ["alice@shop.test"]);
    let judge = |alice: &Identity, second: Reply<'_>, more: &[Reply<'_>], candidate: Reply<'_>| {
        classify(
            reply(200, &json, reference),
            candidate,
            &Context {
                second_reference: Some(second),
                more_references: more,
                identities: Some(Identities {
                    reference: alice,
                    candidate: &bob,
                }),
                ..Context::default()
            },
        )
    };
    let text = reply(200, &json, reference);
    let bin = reply(200, &octets, &octet_body);
    for (who, alice) in [("declared", &declared_alice), ("derived", &derived_alice)] {
        for (status, body, class) in [(403, denied, "denied"), (200, different, "different")] {
            let candidate = reply(status, &json, body);
            for (where_, second, more) in [("third", text, vec![bin]), ("second", bin, vec![text])]
            {
                let what = format!("{who} {class} binary {where_}");
                let v = judge(alice, second, &more, candidate);
                let got = match v.class {
                    Class::Denied { .. } => "denied",
                    Class::Different { .. } => "different",
                    _ => "other",
                };
                assert_eq!(got, class, "{what}: {v:?}");
                assert!(v.other_identity, "{what}: {v:?}");
                assert!(!v.identity_partial, "{what}: {v:?}");
                assert_eq!(
                    surprise(&CellFacts {
                        other_identity: v.other_identity,
                        identity_partial: v.identity_partial,
                        ..facts("bob", class, false, None)
                    }),
                    Some(Surprise::OtherIdentity),
                    "{what}"
                );
            }
        }
        // A binary candidate: the pass cannot judge it, and says so.
        let v = judge(alice, text, &[text], reply(200, &octets, &octet_body));
        assert!(v.identity_partial && !v.other_identity, "{who}: {v:?}");
        assert_eq!(
            surprise(&CellFacts {
                other_identity: v.other_identity,
                identity_partial: v.identity_partial,
                ..facts("bob", "different", false, None)
            }),
            Some(Surprise::IdentityPartial),
            "{who}"
        );
        let v = judge(alice, text, &[text], reply(403, &octets, &octet_body));
        assert!(matches!(v.class, Class::Denied { .. }), "{who}: {v:?}");
        assert!(v.identity_partial && !v.other_identity, "{who}: {v:?}");
        // A binary owner reference: partial, and the leak in the text
        // candidate is still a leak.
        let v = classify(
            reply(200, &octets, &octet_body),
            reply(403, &json, denied),
            &Context {
                second_reference: Some(text),
                identities: Some(Identities {
                    reference: alice,
                    candidate: &bob,
                }),
                ..Context::default()
            },
        );
        assert!(v.identity_partial && v.other_identity, "{who}: {v:?}");
    }
}

/// Review cr-2htawl of bn-28z2: identity matching is bounded by work. With
/// 32 values (64 patterns with the `%40` forms) and 1 MiB answers full of
/// near misses of every pattern, each body is scanned once per
/// comparison, and the pass costs exactly `scan_steps` per body on top of
/// the comparison's own steps.
#[test]
fn every_body_is_scanned_once_whatever_the_patterns() {
    use super::identity::{scan_steps, scans_on_this_thread};
    let values = |who: &str| -> Vec<String> {
        (0..16)
            .map(|i| format!("{who}.k{i}@shop{i}.test"))
            .collect()
    };
    let alice = declared_owned(&values("alice"));
    let bob = declared_owned(&values("bob"));
    let near = |who: &str, shift: usize| {
        let mut misses: Vec<String> = Vec::new();
        for v in values(who) {
            for form in [v.clone(), v.replace('@', "%40")] {
                misses.push(form[..form.len() - 1].to_owned());
            }
        }
        let count = misses.len();
        misses.rotate_left(shift % count);
        let mut body = String::new();
        'fill: loop {
            for m in &misses {
                if body.len() + m.len() + 1 > MAX_COMPARE_BODY - 64 {
                    break 'fill;
                }
                body.push_str(m);
                body.push(' ');
            }
        }
        body.into_bytes()
    };
    let h = headers(&[("content-type", "text/plain")]);
    let reference = near("alice", 0);
    let judge = |candidate: &[u8], ids: Option<Identities<'_>>| {
        classify(
            reply(200, &h, &reference),
            reply(200, &h, candidate),
            &Context {
                second_reference: Some(reply(200, &h, &reference)),
                identities: ids,
                ..Context::default()
            },
        )
    };
    for (n, candidate) in [near("bob", 1), near("bob", 7), near("alice", 3)]
        .iter()
        .enumerate()
    {
        let plain = judge(candidate, None);
        let before = scans_on_this_thread();
        let v = judge(
            candidate,
            Some(Identities {
                reference: &alice,
                candidate: &bob,
            }),
        );
        assert_eq!(scans_on_this_thread() - before, 3, "candidate {n}");
        let scans = 2 * scan_steps(reference.len()) + scan_steps(candidate.len());
        assert_eq!(v.steps, plain.steps + scans, "candidate {n}");
        assert!(
            !v.other_identity && !v.identity_partial,
            "candidate {n}: {v:?}"
        );
        assert_eq!(v.class, plain.class, "candidate {n}");
    }
}

/// Review cr-2htawl: when the comparison's budget cannot cover a scan, the
/// body is not scanned and the cell is `identity-partial`, never clean,
/// for a 200 and for a 403 that would name alice.
#[test]
fn an_identity_scan_the_budget_cannot_cover_is_partial() {
    let alice = declared(["alice@shop.test"]);
    let bob = declared(["bobby@shop.test"]);
    let json = headers(&[("content-type", "application/json")]);
    let reference = br#"{"email":"alice@shop.test","orders":[1001,1002]}"#;
    for (status, body) in [
        (
            200,
            &br#"{"email":"alice@shop.test","orders":[1001,1002]}"#[..],
        ),
        (
            403,
            &br#"{"error":"forbidden","owner":"alice@shop.test"}"#[..],
        ),
    ] {
        let judge = |max_steps: u64, ids: Option<Identities<'_>>| {
            classify(
                reply(200, &json, reference),
                reply(status, &json, body),
                &Context {
                    second_reference: Some(reply(200, &json, reference)),
                    identities: ids,
                    limits: crate::diff::DiffLimits {
                        max_steps,
                        ..crate::diff::DiffLimits::default()
                    },
                    ..Context::default()
                },
            )
        };
        let ids = Identities {
            reference: &alice,
            candidate: &bob,
        };
        let roomy = judge(crate::diff::DiffLimits::default().max_steps, Some(ids));
        assert!(
            roomy.other_identity && !roomy.identity_partial,
            "{status}: {roomy:?}"
        );
        // Exactly what the comparison itself takes: no room for a scan.
        let plain = judge(crate::diff::DiffLimits::default().max_steps, None);
        let tight = judge(plain.steps, Some(ids));
        assert_eq!(tight.class, plain.class, "{status}");
        assert!(
            tight.identity_partial && !tight.other_identity,
            "{status}: {tight:?}"
        );
        assert_eq!(
            surprise(&CellFacts {
                other_identity: tight.other_identity,
                identity_partial: tight.identity_partial,
                ..facts(
                    "bob",
                    if status == 403 { "denied" } else { "same" },
                    false,
                    None
                )
            }),
            Some(if status == 403 {
                Surprise::IdentityPartial
            } else {
                Surprise::Check
            }),
            "{status}"
        );
    }
}

/// Review cr-2htawl of bn-28z2: a comparison with a truncated identity (a
/// value past the cap or a size bound may be the one that names the user)
/// is `identity-partial`, never clean, whether a value was found or not;
/// a leak it finds is still a leak.
#[test]
fn a_truncated_identity_makes_the_pass_partial_and_keeps_a_leak() {
    let json = headers(&[("content-type", "application/json")]);
    let reference = br#"{"email":"alice@shop.test","orders":[1001,1002]}"#;
    let alice = declared(["alice@shop.test"]);
    let mut bob =
        Identity::new((0..super::identity::MAX_VALUES).map(|n| format!("decoy-{n}@x.test")));
    assert_eq!(bob.push("bobby@shop.test"), Added::Capped);
    assert!(bob.truncated());
    let mut marked = Identity::default();
    marked.mark_truncated();
    let judge = |status: u16, body: &[u8], candidate: &Identity| {
        classify(
            reply(200, &json, reference),
            reply(status, &json, body),
            &Context {
                second_reference: Some(reply(200, &json, reference)),
                identities: Some(Identities {
                    reference: &alice,
                    candidate,
                }),
                ..Context::default()
            },
        )
    };
    let quiet: &[u8] = br#"{"orders":[7,8],"note":"nothing here"}"#;
    for (who, id) in [("capped", &bob), ("marked", &marked)] {
        for status in [200, 403] {
            let v = judge(status, quiet, id);
            assert!(
                v.identity_partial && !v.other_identity,
                "{who} {status}: {v:?}"
            );
        }
        let leak = judge(403, br#"{"error":"no","owner":"alice@shop.test"}"#, id);
        assert!(
            leak.identity_partial && leak.other_identity,
            "{who}: {leak:?}"
        );
    }
    // Never own data either: the masked proof cannot hold.
    let own = judge(200, reference, &bob);
    assert!(!matches!(own.class, Class::OwnData { .. }), "{own:?}");
    assert!(own.identity_partial, "{own:?}");
}

// ---- bn-2xgm: structured owner evidence -----------------------------------------------------

/// A JSON account page as `user` (e-mail `mail`) gets it: the owner object
/// `data.owner`, the user's own `orders`, a large shared catalog, and a
/// request id and a clock that change on every answer. `extra` goes into
/// `data` as it is (a JSON fragment that starts with a comma, or empty).
fn account(user: &str, mail: &str, orders: &[(u32, u32)], n: u32, extra: &str) -> Vec<u8> {
    use std::fmt::Write as _;
    let mut catalog = String::new();
    for i in 0..60 {
        if i > 0 {
            catalog.push(',');
        }
        let _ = write!(
            catalog,
            r#"{{"sku":"tea-{i}","name":"Teapot model {i}","price_cents":{}}}"#,
            1000 + i * 25
        );
    }
    let orders: Vec<String> = orders
        .iter()
        .map(|(id, total)| format!(r#"{{"id":"o-{id}","total_cents":{total}}}"#))
        .collect();
    format!(
        r#"{{"request_id":"req-{n:04}","fetched_at":"2026-11-21T10:00:{n:02}Z","data":{{"owner":{{"name":"{user}","email":"{mail}"}},"plan":"gold","orders":[{}]{extra}}},"catalog":[{catalog}]}}"#,
        orders.join(",")
    )
    .into_bytes()
}

/// Classifies `candidate` against two reference answers with identities.
fn owner_judge(
    h: &Headers,
    ids: Option<Identities<'_>>,
    references: [&[u8]; 2],
    candidate: &[u8],
) -> Verdict {
    classify(
        reply(200, h, references[0]),
        reply(200, h, candidate),
        &Context {
            second_reference: Some(reply(200, h, references[1])),
            identities: ids,
            ..Context::default()
        },
    )
}

fn gap(v: &Verdict) -> Option<OwnerGap> {
    v.owner.as_ref().and_then(OwnerCheck::gap)
}

/// No identity value in a verdict as JSON.
fn assert_no_value(v: &Verdict, values: &[&str]) {
    let shown = serde_json::to_string(v).expect("json");
    for value in values {
        assert!(!shown.contains(value), "{value} in {shown}");
    }
}

/// bn-2xgm: a true own-data answer. The owner object `data.owner` follows
/// each session's identity, and the protected fields (bob's own orders)
/// differ from alice's: the cell is cleared as `own-data`, with the owner
/// path and the counts as evidence. Without the owner evidence the same
/// answers are `same` (the large shared catalog keeps them above the
/// threshold), a cell the compare flags for review.
#[test]
fn an_owner_path_that_follows_the_identity_with_changed_protected_fields_clears_the_cell() {
    let h = headers(&[("content-type", "application/json")]);
    let alice = declared(["alice", "alice@shop.test"]);
    let bob = declared(["bob", "bob@shop.test"]);
    let ids = Identities {
        reference: &alice,
        candidate: &bob,
    };
    let r1 = account("alice", "alice@shop.test", &[(1001, 4598)], 1, "");
    let r2 = account("alice", "alice@shop.test", &[(1001, 4598)], 2, "");
    let mine = account("bob", "bob@shop.test", &[(2002, 1299)], 3, "");
    // Without identities (as before bn-28z2): `same`.
    let before = owner_judge(&h, None, [&r1, &r2], &mine);
    assert_eq!(before.class, Class::Same, "{before:?}");
    assert_eq!(before.owner, None);

    let v = owner_judge(&h, Some(ids), [&r1, &r2], &mine);
    assert!(matches!(v.class, Class::OwnData { .. }), "{v:?}");
    assert!(!v.other_identity && !v.identity_partial, "{v:?}");
    let evidence = v
        .owner
        .as_ref()
        .and_then(OwnerCheck::evidence)
        .expect("owner evidence");
    assert_eq!(evidence.path, "$[key][key]", "{evidence:?}");
    assert_eq!(
        evidence.fields,
        ["$[key][key][key]", "$[key][key][key]"],
        "{evidence:?}"
    );
    assert_eq!(evidence.following, 2);
    // The order id and total; the request id and the clock are left out.
    assert_eq!(evidence.changed, 2, "{evidence:?}");
    assert!(evidence.protected > 100, "{evidence:?}");
    let json = serde_json::to_value(&v).expect("json");
    assert_eq!(json["owner"]["evidence"], "found", "{json}");
    assert_eq!(json["owner"]["path"], "$[key][key]", "{json}");
    assert_no_value(&v, &["alice", "bob"]);
    // Cleared: not surprising, unlike every other `own-data` cell.
    let cleared = CellFacts {
        owner_evidence: true,
        ..facts("bob", "own-data", false, None)
    };
    assert_eq!(surprise(&cleared), None);
    assert_eq!(
        surprise(&facts("bob", "own-data", false, None)),
        Some(Surprise::OwnData)
    );
    // A cut identity pass still flags it.
    let cut = CellFacts {
        identity_partial: true,
        ..cleared
    };
    assert_eq!(surprise(&cut), Some(Surprise::IdentityPartial));
}

/// bn-2xgm: a top-level `viewer` envelope (bob's own e-mail) around a
/// record whose protected fields are the reference's is not own data: the
/// only fields that follow the identity are in the envelope. The cell
/// stays `own-data` (masking explains it) and surprising, and says why.
/// With a field outside the envelope that names the viewer too, the
/// protected fields are still the reference's: not cleared either.
#[test]
fn a_viewer_envelope_around_another_users_record_is_never_cleared() {
    let h = headers(&[("content-type", "application/json")]);
    let alice = declared(["alice", "alice@shop.test"]);
    let bob = declared(["bob", "bob@shop.test"]);
    let ids = Some(Identities {
        reference: &alice,
        candidate: &bob,
    });
    let wallet = |mail: &str| {
        format!(
            r#"{{"viewer":{{"email":"{mail}"}},"record":{{"holder":"carol","account":"4111-0001","balance_cents":100000}}}}"#
        )
        .into_bytes()
    };
    let (r, mine) = (wallet("alice@shop.test"), wallet("bob@shop.test"));
    let v = owner_judge(&h, ids, [&r, &r], &mine);
    assert!(matches!(v.class, Class::OwnData { .. }), "{v:?}");
    assert_eq!(gap(&v), Some(OwnerGap::EnvelopeOnly), "{v:?}");
    assert_eq!(
        surprise(&facts("bob", "own-data", false, None)),
        Some(Surprise::OwnData)
    );
    let json = serde_json::to_value(&v).expect("json");
    assert_eq!(json["owner"]["evidence"], "missing", "{json}");
    assert_eq!(json["owner"]["reason"], "envelope-only", "{json}");
    assert_no_value(&v, &["alice", "bob"]);

    // The viewer also written into the record's owner field: one owner
    // outside the envelope, but the protected fields did not change.
    let copied = |mail: &str| {
        format!(
            r#"{{"viewer":{{"email":"{mail}"}},"record":{{"owner":"{mail}","account":"4111-0001","balance_cents":100000}}}}"#
        )
        .into_bytes()
    };
    let (r, mine) = (copied("alice@shop.test"), copied("bob@shop.test"));
    let v = owner_judge(&h, ids, [&r, &r], &mine);
    assert!(matches!(v.class, Class::OwnData { .. }), "{v:?}");
    assert_eq!(gap(&v), Some(OwnerGap::ProtectedUnchanged), "{v:?}");

    // An envelope with protected fields that change, beside a large
    // shared catalog: `same`, and the envelope still proves nothing.
    let changed = |mail: &str, balance: u32| {
        let page = account("x", "x", &[(1, 1)], 1, "");
        let text = String::from_utf8(page).expect("utf-8");
        let text = text.replacen(
            r#""data":{"owner":{"name":"x","email":"x"},"#,
            &format!(r#""viewer":{{"email":"{mail}"}},"data":{{"balance":{balance},"#),
            1,
        );
        text.into_bytes()
    };
    let r = changed("alice@shop.test", 100);
    let mine = changed("bob@shop.test", 250);
    let v = owner_judge(&h, ids, [&r, &r], &mine);
    assert_eq!(v.class, Class::Same, "{v:?}");
    assert_eq!(gap(&v), Some(OwnerGap::EnvelopeOnly), "{v:?}");
}

/// bn-2xgm: a "Signed in as" banner around another user's data is not a
/// structured answer: no owner evidence (`not-json`), the cell stays
/// `own-data` and surprising.
#[test]
fn a_signed_in_as_banner_is_never_cleared() {
    let h = headers(&[("content-type", "text/html")]);
    let jim = declared(["jim", "jim@shop.test"]);
    let bender = declared(["bender", "bender@shop.test"]);
    let ids = Some(Identities {
        reference: &jim,
        candidate: &bender,
    });
    let page = |who: &str| {
        format!(
            "<p>Signed in as {who}</p><p>Account 4111-0001: balance 1000.00; recovery hint: first pet Biscuit</p>"
        )
        .into_bytes()
    };
    let (r, mine) = (page("jim"), page("bender"));
    let v = owner_judge(&h, ids, [&r, &r], &mine);
    assert!(matches!(v.class, Class::OwnData { .. }), "{v:?}");
    assert_eq!(gap(&v), Some(OwnerGap::NotJson), "{v:?}");
    assert_no_value(&v, &["jim", "bender"]);
}

/// bn-2xgm: what keeps the owner check from reading everything gives no
/// evidence: the cell keeps its class (`same` here) and says why. A
/// truncated identity, an ambiguous byte form, two competing owner
/// objects, a cut body, and a single reference answer.
#[test]
fn a_bounded_or_ambiguous_owner_check_never_clears_and_says_why() {
    let h = headers(&[("content-type", "application/json")]);
    let alice = declared(["alice", "alice@shop.test"]);
    let bob = declared(["bob", "bob@shop.test"]);
    let r1 = account("alice", "alice@shop.test", &[(1001, 4598)], 1, "");
    let r2 = account("alice", "alice@shop.test", &[(1001, 4598)], 2, "");
    let mine = account("bob", "bob@shop.test", &[(2002, 1299)], 3, "");
    let not_cleared = |v: &Verdict, why: OwnerGap, what: &str| {
        assert_eq!(v.class, Class::Same, "{what}: {v:?}");
        assert_eq!(gap(v), Some(why), "{what}: {v:?}");
    };

    // The owner path inside a truncated identity.
    let mut cut_bob = bob.clone();
    cut_bob.mark_truncated();
    let v = owner_judge(
        &h,
        Some(Identities {
            reference: &alice,
            candidate: &cut_bob,
        }),
        [&r1, &r2],
        &mine,
    );
    not_cleared(&v, OwnerGap::IdentityTruncated, "truncated");
    assert!(v.identity_partial, "{v:?}");

    // An ambiguous byte form: alice's `a@b.test` is also matched as
    // `a%40b.test`, bob's literal value, and the answers hold it.
    let alice_ab = declared(["alice", "alice@shop.test", "a@b.test"]);
    let bob_ab = declared(["bob", "bob@shop.test", "a%40b.test"]);
    let contact = r#","contact":"a%40b.test""#;
    let r1_ambiguous = account("alice", "alice@shop.test", &[(1001, 4598)], 1, contact);
    let r2_ambiguous = account("alice", "alice@shop.test", &[(1001, 4598)], 2, contact);
    let mine_ambiguous = account("bob", "bob@shop.test", &[(2002, 1299)], 3, contact);
    let v = owner_judge(
        &h,
        Some(Identities {
            reference: &alice_ab,
            candidate: &bob_ab,
        }),
        [&r1_ambiguous, &r2_ambiguous],
        &mine_ambiguous,
    );
    not_cleared(&v, OwnerGap::Ambiguous, "ambiguous");

    // Two competing owner objects: the order's creator follows the
    // identity too.
    let ids = Some(Identities {
        reference: &alice,
        candidate: &bob,
    });
    let creator = |mail: &str| format!(r#","creator":{{"email":"{mail}"}}"#);
    let r1_competing = account(
        "alice",
        "alice@shop.test",
        &[(1001, 4598)],
        1,
        &creator("alice@shop.test"),
    );
    let r2_competing = account(
        "alice",
        "alice@shop.test",
        &[(1001, 4598)],
        2,
        &creator("alice@shop.test"),
    );
    let mine_competing = account(
        "bob",
        "bob@shop.test",
        &[(2002, 1299)],
        3,
        &creator("bob@shop.test"),
    );
    let v = owner_judge(&h, ids, [&r1_competing, &r2_competing], &mine_competing);
    not_cleared(&v, OwnerGap::SeveralOwnerPaths, "competing");

    // A body the capture did not hold whole.
    let v = classify(
        reply(200, &h, &r1),
        reply(200, &h, &mine),
        &Context {
            second_reference: Some(reply(200, &h, &r2)),
            identities: ids,
            incomplete: true,
            ..Context::default()
        },
    );
    not_cleared(&v, OwnerGap::CutBody, "cut");

    // One reference answer: what varies on its own is unknown.
    let v = classify(
        reply(200, &h, &r1),
        reply(200, &h, &mine),
        &Context {
            identities: ids,
            ..Context::default()
        },
    );
    not_cleared(&v, OwnerGap::Unmasked, "one reference");

    // A body that looks like JSON and does not parse.
    let mut broken = mine.clone();
    broken.pop();
    let v = owner_judge(&h, ids, [&r1, &r2], &broken);
    not_cleared(&v, OwnerGap::Unparseable, "unparseable");

    // The whole set again with the identities whole: evidence.
    let v = owner_judge(&h, ids, [&r1, &r2], &mine);
    assert!(
        v.owner.as_ref().and_then(OwnerCheck::evidence).is_some(),
        "{v:?}"
    );
}

/// bn-2xgm: an owner field that follows the identity proves nothing when
/// only what varies on its own changed (a clock the references agreed on,
/// a request id): the protected fields are the same data.
#[test]
fn only_volatile_fields_changing_is_not_owner_evidence() {
    let h = headers(&[("content-type", "application/json")]);
    let alice = declared(["alice", "alice@shop.test"]);
    let bob = declared(["bob", "bob@shop.test"]);
    let ids = Some(Identities {
        reference: &alice,
        candidate: &bob,
    });
    let r = account("alice", "alice@shop.test", &[(1001, 4598)], 1, "");
    let mine = account("bob", "bob@shop.test", &[(1001, 4598)], 7, "");
    let v = owner_judge(&h, ids, [&r, &r], &mine);
    assert_eq!(gap(&v), Some(OwnerGap::ProtectedUnchanged), "{v:?}");
    assert!(!matches!(v.class, Class::OwnData { .. }), "{v:?}");
}

/// Values the target vouches for (derived: a token's claims, a login
/// macro's literal, a "who am I" answer), none declared.
fn derived<I: IntoIterator<Item = &'static str>>(values: I) -> Identity {
    Identity::of(Vec::<&str>::new(), values)
}

fn cleared(v: &Verdict) -> bool {
    matches!(v.class, Class::OwnData { .. })
        && v.owner.as_ref().and_then(OwnerCheck::evidence).is_some()
}

/// Review cr-2jh1ud of bn-2xgm: owner evidence counts only declared
/// values. With identities only derived on both sides, or declared on one
/// side and derived on the other, or an owner object that holds a derived
/// field beside a declared one, the account page that clears with declared
/// identities keeps its class (`same`) and says why.
#[test]
fn a_derived_identity_value_never_proves_an_owner() {
    let h = headers(&[("content-type", "application/json")]);
    let r1 = account("alice", "alice@shop.test", &[(1001, 4598)], 1, "");
    let r2 = account("alice", "alice@shop.test", &[(1001, 4598)], 2, "");
    let mine = account("bob", "bob@shop.test", &[(2002, 1299)], 3, "");
    let judge = |reference: &Identity, candidate: &Identity| {
        owner_judge(
            &h,
            Some(Identities {
                reference,
                candidate,
            }),
            [&r1, &r2],
            &mine,
        )
    };
    let (alice, bob) = (
        declared(["alice", "alice@shop.test"]),
        declared(["bob", "bob@shop.test"]),
    );
    let (alice_d, bob_d) = (
        derived(["alice", "alice@shop.test"]),
        derived(["bob", "bob@shop.test"]),
    );
    // Declared on both sides: cleared (the bn-2xgm case).
    assert!(cleared(&judge(&alice, &bob)));
    // An owner object with a derived field beside a declared one.
    let (alice_m, bob_m) = (
        Identity::of(["alice@shop.test"], ["alice"]),
        Identity::of(["bob@shop.test"], ["bob"]),
    );
    for (what, reference, candidate) in [
        ("derived on both sides", &alice_d, &bob_d),
        ("candidate derived", &alice, &bob_d),
        ("reference derived", &alice_d, &bob),
        ("a derived field in the owner", &alice_m, &bob_m),
    ] {
        let v = judge(reference, candidate);
        assert!(!cleared(&v), "{what}: {v:?}");
        assert_eq!(v.class, Class::Same, "{what}: {v:?}");
        assert_eq!(gap(&v), Some(OwnerGap::IdentityDerived), "{what}: {v:?}");
    }
}

/// Review cr-2jh1ud of bn-2xgm: around another user's unchanged data, an
/// owner field that names each viewer (declared) and one per-viewer field
/// that changes is not own data. A flag (a boolean, a null, a field named
/// as a permission or a role) never counts as a change, and one changed
/// field is too few.
#[test]
fn one_per_viewer_field_around_unchanged_data_is_not_owner_evidence() {
    let h = headers(&[("content-type", "application/json")]);
    let ids = Identities {
        reference: &declared(["alice", "alice@shop.test"]),
        candidate: &declared(["bob", "bob@shop.test"]),
    };
    // The victim's one order, as both read it.
    let page = |user: &str, mail: &str, n: u32, extra: &str| {
        account(user, mail, &[(1001, 4598)], n, extra)
    };
    for (what, theirs, mine, why) in [
        (
            "a boolean",
            r#","can_edit":true"#,
            r#","can_edit":false"#,
            OwnerGap::ProtectedUnchanged,
        ),
        (
            "a role",
            r#","role":"owner""#,
            r#","role":"reader""#,
            OwnerGap::ProtectedUnchanged,
        ),
        (
            "a permissions object",
            r#","permissions":{"level":"write"}"#,
            r#","permissions":{"level":"read"}"#,
            OwnerGap::ProtectedUnchanged,
        ),
        (
            "one other field",
            r#","greeting":"good morning""#,
            r#","greeting":"good evening""#,
            OwnerGap::FewChanges,
        ),
    ] {
        let r1 = page("alice", "alice@shop.test", 1, theirs);
        let r2 = page("alice", "alice@shop.test", 2, theirs);
        let c = page("bob", "bob@shop.test", 3, mine);
        let v = owner_judge(&h, Some(ids), [&r1, &r2], &c);
        assert!(!cleared(&v), "{what}: {v:?}");
        assert_eq!(gap(&v), Some(why), "{what}: {v:?}");
    }
}

/// A JSON page around `top` (top-level fields, each followed by a comma)
/// and `data`: a request id and a clock that change on every answer and a
/// large shared catalog, so that answers that differ only in a few fields
/// stay `same`.
fn shaped(top: &str, data: &str, n: u32) -> Vec<u8> {
    use std::fmt::Write as _;
    let mut catalog = String::new();
    for i in 0..60 {
        if i > 0 {
            catalog.push(',');
        }
        let _ = write!(
            catalog,
            r#"{{"sku":"tea-{i}","name":"Teapot model {i}","price_cents":{}}}"#,
            1000 + i * 25
        );
    }
    format!(
        r#"{{{top}"request_id":"req-{n:04}","fetched_at":"2026-11-21T10:00:{n:02}Z","data":{data},"catalog":[{catalog}]}}"#
    )
    .into_bytes()
}

/// Review cr-2jh1ud of bn-2xgm (th-1q6ybl): every leaf under the selected
/// owner object is left out of the protected fields, not only the fields
/// that follow the identity. Two per-viewer siblings inside the owner
/// (a display name, a greeting; nested in a profile object; in the one
/// record of an array of owner records) around the victim's unchanged
/// secret are not own data. The same answers with two changed leaves
/// outside the owner are.
#[test]
fn changes_inside_the_owner_object_are_never_protected_changes() {
    let h = headers(&[("content-type", "application/json")]);
    let ids = Identities {
        reference: &declared(["alice@shop.test"]),
        candidate: &declared(["bob@shop.test"]),
    };
    let judge = |data: &dyn Fn(&str, &str, &str, &str) -> String,
                 theirs: (&str, &str, &str),
                 mine: (&str, &str, &str)| {
        let r1 = shaped(
            "",
            &data("alice@shop.test", theirs.0, theirs.1, theirs.2),
            1,
        );
        let r2 = shaped(
            "",
            &data("alice@shop.test", theirs.0, theirs.1, theirs.2),
            2,
        );
        let c = shaped("", &data("bob@shop.test", mine.0, mine.1, mine.2), 3);
        owner_judge(&h, Some(ids), [&r1, &r2], &c)
    };
    let flat = |mail: &str, display: &str, greeting: &str, secret: &str| {
        format!(
            r#"{{"owner":{{"email":"{mail}","display":"{display}","greeting":"{greeting}"}},"secret":"{secret}","note":"{secret} note"}}"#
        )
    };
    let nested = |mail: &str, display: &str, greeting: &str, secret: &str| {
        format!(
            r#"{{"owner":{{"email":"{mail}","profile":{{"display":"{display}","locale":"{greeting}"}}}},"secret":"{secret}","note":"{secret} note"}}"#
        )
    };
    let records = |mail: &str, display: &str, greeting: &str, secret: &str| {
        format!(
            r#"{{"records":[{{"email":"{mail}","display":"{display}","greeting":"{greeting}"}}],"secret":"{secret}","note":"{secret} note"}}"#
        )
    };
    for (what, data, path) in [
        (
            "siblings",
            &flat as &dyn Fn(&str, &str, &str, &str) -> String,
            "$[key][key]",
        ),
        ("a nested owner object", &nested, "$[key][key]"),
        ("an array of owner records", &records, "$[key][key][0]"),
    ] {
        // The reviewer's example: two owner siblings change, the victim's
        // secret does not.
        let v = judge(
            data,
            ("Alice Liddell", "good morning", "victim-secret"),
            ("Bob Builder", "good evening", "victim-secret"),
        );
        assert!(!cleared(&v), "{what}: {v:?}");
        assert_eq!(gap(&v), Some(OwnerGap::ProtectedUnchanged), "{what}: {v:?}");
        assert_eq!(v.class, Class::Same, "{what}: {v:?}");
        // Two leaves outside the owner change: own data.
        let v = judge(
            data,
            ("Alice Liddell", "good morning", "alice-secret"),
            ("Bob Builder", "good evening", "bob-secret"),
        );
        assert!(cleared(&v), "{what}: {v:?}");
        let found = v
            .owner
            .as_ref()
            .and_then(OwnerCheck::evidence)
            .expect("evidence");
        assert_eq!(found.path, path, "{what}");
        assert_eq!(found.changed, 2, "{what}: {found:?}");
    }
    // Two owner records for the one identity compete: no evidence.
    let two = |mail: &str, display: &str, greeting: &str, secret: &str| {
        format!(
            r#"{{"records":[{{"email":"{mail}","display":"{display}"}},{{"email":"{mail}","greeting":"{greeting}"}}],"secret":"{secret}","note":"{secret} note"}}"#
        )
    };
    let v = judge(
        &two,
        ("Alice Liddell", "good morning", "alice-secret"),
        ("Bob Builder", "good evening", "bob-secret"),
    );
    assert!(!cleared(&v), "{v:?}");
    assert_eq!(gap(&v), Some(OwnerGap::SeveralOwnerPaths), "{v:?}");
}

/// Review cr-2jh1ud of bn-2xgm (th-1q6ybl): when the owner object is the
/// document root, no leaf is outside the owner, so nothing is protected:
/// no evidence (`owner-is-root`), even when the rest of the answer
/// changes.
#[test]
fn an_owner_at_the_document_root_is_never_owner_evidence() {
    let h = headers(&[("content-type", "application/json")]);
    let ids = Identities {
        reference: &declared(["alice@shop.test"]),
        candidate: &declared(["bob@shop.test"]),
    };
    let data = |secret: &str| format!(r#"{{"secret":"{secret}","note":"{secret} note"}}"#);
    let r1 = shaped(r#""email":"alice@shop.test","#, &data("alice-secret"), 1);
    let r2 = shaped(r#""email":"alice@shop.test","#, &data("alice-secret"), 2);
    let c = shaped(r#""email":"bob@shop.test","#, &data("bob-secret"), 3);
    let v = owner_judge(&h, Some(ids), [&r1, &r2], &c);
    assert!(!cleared(&v), "{v:?}");
    assert_eq!(gap(&v), Some(OwnerGap::OwnerIsRoot), "{v:?}");
}

/// Review cr-2jh1ud of bn-2xgm (th-29xdd4): the owner must be a JSON
/// object on every side. A members list (one element or several) or a
/// root array that holds the viewer's identity is not an owner, even with
/// two changed fields around the victim's unchanged secret. A record
/// object inside nested arrays still qualifies.
#[test]
fn an_array_that_holds_the_identity_is_never_an_owner_object() {
    let h = headers(&[("content-type", "application/json")]);
    let ids = Identities {
        reference: &declared(["alice@shop.test"]),
        candidate: &declared(["bob@shop.test"]),
    };
    let judge = |theirs: &[u8], theirs2: &[u8], mine: &[u8]| {
        owner_judge(&h, Some(ids), [theirs, theirs2], mine)
    };
    let members = |list: &str, label: &str, locale: &str| {
        format!(
            r#"{{"members":[{list}],"label":"{label}","locale":"{locale}","secret":"victim-secret"}}"#
        )
    };
    for (what, theirs, mine) in [
        ("one member", r#""alice@shop.test""#, r#""bob@shop.test""#),
        (
            "several members",
            r#""alice@shop.test","carol@shop.test""#,
            r#""bob@shop.test","carol@shop.test""#,
        ),
    ] {
        let v = judge(
            &shaped("", &members(theirs, "Team A", "en"), 1),
            &shaped("", &members(theirs, "Team A", "en"), 2),
            &shaped("", &members(mine, "Team B", "fr"), 3),
        );
        assert!(!cleared(&v), "{what}: {v:?}");
        assert_eq!(gap(&v), Some(OwnerGap::OwnerNotObject), "{what}: {v:?}");
        assert_eq!(v.class, Class::Same, "{what}: {v:?}");
    }
    // A root array: the identity, then the rest of the answer.
    let root = |mail: &str, secret: &str, n: u32| {
        let data = format!(r#"{{"secret":"{secret}","note":"{secret} note"}}"#);
        let rest = String::from_utf8(shaped("", &data, n)).expect("utf-8");
        format!(r#"["{mail}",{rest}]"#).into_bytes()
    };
    let v = judge(
        &root("alice@shop.test", "alice-secret", 1),
        &root("alice@shop.test", "alice-secret", 2),
        &root("bob@shop.test", "bob-secret", 3),
    );
    assert!(!cleared(&v), "root array: {v:?}");
    assert_eq!(v.class, Class::Same, "root array: {v:?}");
    assert_eq!(gap(&v), Some(OwnerGap::OwnerNotObject), "root array: {v:?}");
    // A record object inside nested arrays qualifies.
    let nested = |mail: &str, secret: &str| {
        format!(
            r#"{{"groups":[{{"records":[{{"email":"{mail}","display":"x"}}]}}],"secret":"{secret}","note":"{secret} note"}}"#
        )
    };
    let v = judge(
        &shaped("", &nested("alice@shop.test", "alice-secret"), 1),
        &shaped("", &nested("alice@shop.test", "alice-secret"), 2),
        &shaped("", &nested("bob@shop.test", "bob-secret"), 3),
    );
    assert!(cleared(&v), "nested records: {v:?}");
    let found = v
        .owner
        .as_ref()
        .and_then(OwnerCheck::evidence)
        .expect("evidence");
    assert_eq!(found.path, "$[key][key][0][key][0]");
}

/// Review cr-2jh1ud of bn-2xgm (th-ilgkr9): a path counts as a protected
/// field only when no side holds a flag there. Two reference strings that
/// the candidate answers as `true` and `null` around the victim's
/// unchanged secret are not own data, and one real change beside one
/// flag change is too few.
#[test]
fn a_candidate_side_flag_is_never_a_protected_change() {
    let h = headers(&[("content-type", "application/json")]);
    let ids = Identities {
        reference: &declared(["alice@shop.test"]),
        candidate: &declared(["bob@shop.test"]),
    };
    let data = |mail: &str, a: &str, b: &str, secret: &str| {
        format!(r#"{{"owner":{{"email":"{mail}"}},"status":{a},"stage":{b},"secret":"{secret}"}}"#)
    };
    for (what, mine, secret, why) in [
        (
            "true and null",
            (r"true", r"null"),
            "alice-secret",
            OwnerGap::ProtectedUnchanged,
        ),
        (
            "one real change and one flag",
            (r"true", r#""pending""#),
            "bob-secret",
            OwnerGap::FewChanges,
        ),
    ] {
        let r1 = shaped(
            "",
            &data(
                "alice@shop.test",
                r#""open""#,
                r#""pending""#,
                "alice-secret",
            ),
            1,
        );
        let r2 = shaped(
            "",
            &data(
                "alice@shop.test",
                r#""open""#,
                r#""pending""#,
                "alice-secret",
            ),
            2,
        );
        let c = shaped("", &data("bob@shop.test", mine.0, mine.1, secret), 3);
        let v = owner_judge(&h, Some(ids), [&r1, &r2], &c);
        assert!(!cleared(&v), "{what}: {v:?}");
        assert_eq!(gap(&v), Some(why), "{what}: {v:?}");
    }
}

/// Review cr-2jh1ud of bn-2xgm (th-233e2r): keys masked as identities can
/// bring two containers to one path (`{"alice":{..},"alice@x":{..}}` both
/// become `["{identity}"]`). Any such collision, on any side, gives no
/// evidence (`container-collision`), before an owner is chosen: two
/// objects with disjoint or overlapping fields, an object and an array, a
/// collision on the candidate's side only, a nested identity-keyed map.
/// One identity-keyed object still clears.
#[test]
fn containers_that_meet_at_one_masked_path_are_never_one_owner() {
    type People = fn(&str, &str) -> String;
    let h = headers(&[("content-type", "application/json")]);
    let ids = Identities {
        reference: &declared(["alice", "alice@shop.test"]),
        candidate: &declared(["bob", "bob@shop.test"]),
    };
    let page = |people: &str, label: &str, locale: &str, n: u32| {
        shaped(
            "",
            &format!(
                r#"{{"people":{people},"label":"{label}","locale":"{locale}","secret":"victim-secret"}}"#
            ),
            n,
        )
    };
    let judge = |theirs: People, mine: People| {
        let r1 = page(&theirs("alice", "alice@shop.test"), "Team A", "en", 1);
        let r2 = page(&theirs("alice", "alice@shop.test"), "Team A", "en", 2);
        let c = page(&mine("bob", "bob@shop.test"), "Team B", "fr", 3);
        owner_judge(&h, Some(ids), [&r1, &r2], &c)
    };
    let disjoint: People =
        |user, mail| format!(r#"{{"{user}":{{"name":"{user}"}},"{mail}":{{"email":"{mail}"}}}}"#);
    let overlapping: People = |user, mail| {
        format!(
            r#"{{"{user}":{{"name":"{user}","plan":"gold"}},"{mail}":{{"email":"{mail}","plan":"gold"}}}}"#
        )
    };
    let with_array: People =
        |user, mail| format!(r#"{{"{user}":{{"name":"{user}"}},"{mail}":["x","y"]}}"#);
    let single: People =
        |user, mail| format!(r#"{{"{mail}":{{"name":"{user}","email":"{mail}"}}}}"#);
    let nested: People = |user, mail| {
        format!(
            r#"{{"teams":{{"{user}":{{"members":{{"{user}":{{"name":"{user}"}},"{mail}":{{"email":"{mail}"}}}}}}}}}}"#
        )
    };
    for (what, theirs, mine) in [
        ("two objects, disjoint fields", disjoint, disjoint),
        ("two objects, overlapping fields", overlapping, overlapping),
        ("an object and an array", with_array, with_array),
        ("the candidate's side only", single, disjoint),
        ("a nested identity-keyed map", nested, nested),
    ] {
        let v = judge(theirs, mine);
        assert!(!cleared(&v), "{what}: {v:?}");
        assert_eq!(gap(&v), Some(OwnerGap::ContainerCollision), "{what}: {v:?}");
        assert_eq!(v.class, Class::Same, "{what}: {v:?}");
    }
    // One identity-keyed object: still own data.
    let v = judge(single, single);
    assert!(cleared(&v), "{v:?}");
    let found = v
        .owner
        .as_ref()
        .and_then(OwnerCheck::evidence)
        .expect("evidence");
    assert_eq!(found.path, r#"$[key][key]["{identity}"]"#);
    assert_eq!(found.changed, 2, "{found:?}");
}

/// Review cr-2jh1ud of bn-2xgm (th-1y0naj): an object that names one
/// member twice, at any depth, on any side, gives no evidence
/// (`duplicate-member`): a parser keeps one member, but the other (here the
/// victim's unchanged secret) was delivered too.
#[test]
fn a_duplicate_member_never_gives_owner_evidence() {
    let h = headers(&[("content-type", "application/json")]);
    let ids = Identities {
        reference: &declared(["alice@shop.test"]),
        candidate: &declared(["bob@shop.test"]),
    };
    let leak = r#""record":{"secret":"victim-secret"}"#;
    let kept = |a: &str| format!(r#""record":{{"a":"{a}","b":"{a} too"}}"#);
    // The data object around `members`, and the top-level fields `top`.
    let page = |mail: &str, members: &str, top: &str, n: u32| {
        shaped(
            top,
            &format!(r#"{{"owner":{{"email":"{mail}"}}{members}}}"#),
            n,
        )
    };
    let judge = |theirs: &dyn Fn(u32) -> Vec<u8>, mine: &[u8]| {
        owner_judge(&h, Some(ids), [&theirs(1), &theirs(2)], mine)
    };
    let nested = |first: &str, second: &str| format!(",{first},{second}");
    for (what, theirs, mine) in [
        (
            "nested, object and object, leaked member first",
            (nested(leak, &kept("A")), String::new()),
            (nested(leak, &kept("C")), String::new()),
        ),
        (
            "nested, leaked member after the kept one",
            (nested(&kept("A"), leak), String::new()),
            (nested(&kept("C"), leak), String::new()),
        ),
        (
            "nested, object and scalar",
            (
                nested(r#""record":"victim-secret""#, &kept("A")),
                String::new(),
            ),
            (
                nested(r#""record":"victim-secret""#, &kept("C")),
                String::new(),
            ),
        ),
        (
            "at the root",
            (String::new(), format!("{leak},{},", kept("A"))),
            (String::new(), format!("{leak},{},", kept("C"))),
        ),
        (
            "the candidate's side only",
            (format!(",{}", kept("A")), String::new()),
            (nested(leak, &kept("C")), String::new()),
        ),
    ] {
        let v = judge(
            &|n| page("alice@shop.test", &theirs.0, &theirs.1, n),
            &page("bob@shop.test", &mine.0, &mine.1, 3),
        );
        assert!(!cleared(&v), "{what}: {v:?}");
        assert_eq!(gap(&v), Some(OwnerGap::DuplicateMember), "{what}: {v:?}");
    }
    // Without the duplicate, the same answers clear.
    let v = judge(
        &|n| page("alice@shop.test", &format!(",{}", kept("A")), "", n),
        &page("bob@shop.test", &format!(",{}", kept("C")), "", 3),
    );
    assert!(cleared(&v), "{v:?}");
}

/// Review cr-2jh1ud of bn-2xgm (th-3riji1): each side's identity leaves
/// are read on their own. An identity leaf outside the owner object on any
/// side gives no evidence (`identity-outside-owner`): competing owners only
/// the references hold, extra identity leaves only the candidate holds, an
/// identity leaf the candidate lacks. A leaf on one side only is never a
/// change. An identity inside the viewer envelope is not an owner and does
/// not stop the evidence.
#[test]
fn identity_leaves_outside_the_owner_never_give_owner_evidence() {
    let h = headers(&[("content-type", "application/json")]);
    let ids = Identities {
        reference: &declared(["alice@shop.test"]),
        candidate: &declared(["bob@shop.test"]),
    };
    let owner = |mail: &str, rest: &str| {
        format!(r#"{{"owner":{{"email":"{mail}"}}{rest},"secret":"victim-secret"}}"#)
    };
    let judge = |theirs: &str, mine: &str, top: (&str, &str)| {
        let r1 = shaped(
            top.0,
            &owner(
                "alice@shop.test",
                theirs.replace('M', "alice@shop.test").as_str(),
            ),
            1,
        );
        let r2 = shaped(
            top.0,
            &owner(
                "alice@shop.test",
                theirs.replace('M', "alice@shop.test").as_str(),
            ),
            2,
        );
        let c = shaped(
            top.1,
            &owner("bob@shop.test", mine.replace('M', "bob@shop.test").as_str()),
            3,
        );
        owner_judge(&h, Some(ids), [&r1, &r2], &c)
    };
    for (what, theirs, mine, why) in [
        (
            "competing owners on the references only",
            r#","delegate":{"email":"M"},"backup":{"email":"M"}"#,
            "",
            OwnerGap::IdentityOutsideOwner,
        ),
        (
            "extra identity leaves on the candidate only",
            "",
            r#","delegate":{"email":"M"},"backup":{"email":"M"}"#,
            OwnerGap::IdentityOutsideOwner,
        ),
        (
            "an identity leaf the candidate lacks",
            r#","contact":"M","label":"Team A""#,
            r#","label":"Team B""#,
            OwnerGap::IdentityOutsideOwner,
        ),
        (
            "a leaf on the candidate's side only",
            r#","label":"Team A""#,
            r#","label":"Team B","extra":"x""#,
            OwnerGap::FewChanges,
        ),
    ] {
        let v = judge(theirs, mine, ("", ""));
        assert!(!cleared(&v), "{what}: {v:?}");
        assert_eq!(gap(&v), Some(why), "{what}: {v:?}");
    }
    // The viewer envelope may name each viewer.
    let v = judge(
        r#","label":"Team A","locale":"en""#,
        r#","label":"Team B","locale":"fr""#,
        (
            r#""user":{"email":"alice@shop.test"},"#,
            r#""user":{"email":"bob@shop.test"},"#,
        ),
    );
    assert!(cleared(&v), "{v:?}");
}

/// Review cr-2jh1ud of bn-2xgm (th-2zgsq7, th-28o1wf): a key is the
/// target's text, whatever its shape (all letters too), so the evidence's
/// paths show every key as `[key]`, in an ancestor of the owner and in an
/// owner field alike. Array indices and the masked identity marker stay.
#[test]
fn owner_evidence_paths_show_no_key_only_the_structure() {
    let h = headers(&[("content-type", "application/json")]);
    let ids = Identities {
        reference: &declared(["alice@shop.test"]),
        candidate: &declared(["bob@shop.test"]),
    };
    let long = "a".repeat(33);
    for (what, ancestor, field, owner_shown, field_shown) in [
        (
            "an e-mail-like ancestor key and owner-field key",
            "victim-7f3a@example.test",
            "tok.9Zq@example.test",
            "$[key][key][key][key]",
            "$[key][key][key][key][key]",
        ),
        (
            "all-letter keys",
            "secrettenanttoken",
            "accountsecretkey",
            "$[key][key][key][key]",
            "$[key][key][key][key][key]",
        ),
        (
            "keys with digits",
            "account2",
            "ref9",
            "$[key][key][key][key]",
            "$[key][key][key][key][key]",
        ),
        (
            "keys with a dot",
            "a.b",
            "c.d",
            "$[key][key][key][key]",
            "$[key][key][key][key][key]",
        ),
        (
            "a key past 32 bytes",
            long.as_str(),
            "sub",
            "$[key][key][key][key]",
            "$[key][key][key][key][key]",
        ),
        (
            "plain field names",
            "created_at-Day",
            "createdAt",
            "$[key][key][key][key]",
            "$[key][key][key][key][key]",
        ),
        (
            "an identity key and an array index",
            "M",
            "contact",
            r#"$[key][key]["{identity}"][key]"#,
            r#"$[key][key]["{identity}"][key][key]"#,
        ),
    ] {
        let data = |mail: &str, label: &str, locale: &str| {
            let ancestor = if ancestor == "M" { mail } else { ancestor };
            format!(
                r#"{{"records":{{"{ancestor}":{{"owner":{{"{field}":"{mail}","email":"{mail}"}}}}}},"label":"{label}","locale":"{locale}","secret":"victim-secret"}}"#
            )
        };
        let r1 = shaped("", &data("alice@shop.test", "Team A", "en"), 1);
        let r2 = shaped("", &data("alice@shop.test", "Team A", "en"), 2);
        let c = shaped("", &data("bob@shop.test", "Team B", "fr"), 3);
        let v = owner_judge(&h, Some(ids), [&r1, &r2], &c);
        assert!(cleared(&v), "{what}: {v:?}");
        let found = v
            .owner
            .as_ref()
            .and_then(OwnerCheck::evidence)
            .expect("evidence");
        assert_eq!(found.path, owner_shown, "{what}: {found:?}");
        assert!(
            found.fields.iter().any(|f| f == field_shown),
            "{what}: {found:?}"
        );
        let shown = serde_json::to_string(&v).expect("json");
        for raw in [
            "7f3a",
            "9Zq",
            "account2",
            "ref9",
            "a.b",
            "c.d",
            "secrettenanttoken",
            "accountsecretkey",
            "created_at-Day",
            "createdAt",
            long.as_str(),
        ] {
            assert!(!shown.contains(raw), "{what}: {raw} in {shown}");
        }
    }
}

/// Review cr-2jh1ud of bn-2xgm (th-1hmzma): a `Date` header is the
/// target's text, and epoch-shaped numbers are read as times only near it.
/// A protected change counts only when the raw (identity-masked) values
/// differ: two unchanged epoch-shaped numbers (seconds or milliseconds)
/// that the references' `Date` makes times and the candidate's (missing,
/// invalid, far in the future or the past) leaves as numbers are no
/// change; with one real change beside them it is too few; a real
/// two-field change still clears.
#[test]
fn a_date_header_never_makes_an_unchanged_number_a_change() {
    const NEAR: &str = "Sat, 21 Nov 2026 10:00:00 GMT";
    let ids = Identities {
        reference: &declared(["alice@shop.test"]),
        candidate: &declared(["bob@shop.test"]),
    };
    let json = ("content-type", "application/json");
    let near = headers(&[json, ("date", NEAR)]);
    let data = |mail: &str, t1: &str, t2: &str, label: &str, locale: &str| {
        format!(
            r#"{{"owner":{{"email":"{mail}"}},"opened":{t1},"closed":{t2},"label":"{label}","locale":"{locale}","secret":"victim-secret"}}"#
        )
    };
    let judge = |theirs: &Headers, mine: &Headers, t: (&str, &str), real: (&str, &str)| {
        let r1 = shaped("", &data("alice@shop.test", t.0, t.1, "Team A", "en"), 1);
        let r2 = shaped("", &data("alice@shop.test", t.0, t.1, "Team A", "en"), 2);
        let c = shaped("", &data("bob@shop.test", t.0, t.1, real.0, real.1), 3);
        classify(
            reply(200, theirs, &r1),
            reply(200, mine, &c),
            &Context {
                second_reference: Some(reply(200, theirs, &r2)),
                identities: Some(ids),
                ..Context::default()
            },
        )
    };
    let none = headers(&[json]);
    let invalid = headers(&[json, ("date", "not a date")]);
    let future = headers(&[json, ("date", "Fri, 01 Jan 2100 00:00:00 GMT")]);
    let past = headers(&[json, ("date", "Thu, 01 Jan 1970 00:00:00 GMT")]);
    let seconds = ("1795255100", "1795255300");
    let millis = ("1795255100123", "1795255300456");
    for (what, theirs, mine) in [
        ("candidate without a Date", &near, &none),
        ("candidate with an invalid Date", &near, &invalid),
        ("candidate with a far-future Date", &near, &future),
        ("candidate with a far-past Date", &near, &past),
        ("references without a Date", &none, &near),
    ] {
        for (unit, t) in [("seconds", seconds), ("milliseconds", millis)] {
            // Nothing changed but the label and locale's absence: same.
            let v = judge(theirs, mine, t, ("Team A", "en"));
            assert!(!cleared(&v), "{what}, {unit}: {v:?}");
            assert_eq!(
                gap(&v),
                Some(OwnerGap::ProtectedUnchanged),
                "{what}, {unit}: {v:?}"
            );
            // One real change beside them: too few.
            let v = judge(theirs, mine, t, ("Team B", "en"));
            assert!(!cleared(&v), "{what}, {unit}: {v:?}");
            assert_eq!(gap(&v), Some(OwnerGap::FewChanges), "{what}, {unit}: {v:?}");
            // Two real changes: own data.
            let v = judge(theirs, mine, t, ("Team B", "fr"));
            assert!(cleared(&v), "{what}, {unit}: {v:?}");
            let found = v
                .owner
                .as_ref()
                .and_then(OwnerCheck::evidence)
                .expect("evidence");
            assert_eq!(found.changed, 2, "{what}, {unit}: {found:?}");
        }
    }
}

/// Review cr-2jh1ud of bn-2xgm (th-gozy89): keys masked as identities can
/// be a reserved envelope key, a volatile name or a flag on one side only.
/// Every eligibility fact is read on every side at the masked path: a
/// field that is in an envelope, volatile, a flag or a time on any side is
/// never an owner field and never a protected change.
#[test]
fn a_leaf_disqualified_on_any_side_is_never_evidence() {
    let h = headers(&[("content-type", "application/json")]);
    // `top` holds `{id}` for each side's key; `data` the rest.
    let judge = |reference: &Identity,
                 candidate: &Identity,
                 theirs: [&str; 2],
                 mine: &str,
                 data: (&str, &str)| {
        let r1 = shaped(theirs[0], data.0, 1);
        let r2 = shaped(theirs[1], data.0, 2);
        let c = shaped(mine, data.1, 3);
        owner_judge(
            &h,
            Some(Identities {
                reference,
                candidate,
            }),
            [&r1, &r2],
            &c,
        )
    };
    let rest = |label: &str, locale: &str| {
        format!(r#"{{"label":"{label}","locale":"{locale}","secret":"victim-secret"}}"#)
    };
    let (theirs, mine) = (rest("Team A", "en"), rest("Team B", "fr"));
    // The reviewer's case, and each reserved envelope key as the
    // reference's declared identity: the reference's owner is inside its
    // envelope, the candidate's is not.
    for reserved in ["user", "viewer", "me", "session", "account", "currentuser"] {
        let top_r = format!(r#""{reserved}":{{"name":"{reserved}"}},"#);
        let top_c = r#""bob":{"name":"bob"},"#;
        let v = judge(
            &declared([reserved]),
            &declared(["bob"]),
            [&top_r, &top_r],
            top_c,
            (&theirs, &mine),
        );
        assert!(!cleared(&v), "{reserved}: {v:?}");
        if reserved == "user" {
            assert_eq!(gap(&v), Some(OwnerGap::EnvelopeOnly), "{v:?}");
        }
    }
    // An envelope on the candidate's side only around two changed fields.
    let owner =
        |mail: &str| format!(r#"{{"owner":{{"email":"{mail}"}},"secret":"victim-secret"}}"#);
    let v = judge(
        &declared(["alice@shop.test", "alice"]),
        &declared(["bob@shop.test", "session"]),
        [r#""alice":{"a":"p","b":"q"},"#; 2],
        r#""session":{"a":"x","b":"y"},"#,
        (&owner("alice@shop.test"), &owner("bob@shop.test")),
    );
    assert!(!cleared(&v), "envelope on the candidate only: {v:?}");
    assert_eq!(gap(&v), Some(OwnerGap::ProtectedUnchanged), "{v:?}");
    // A volatile name on one reference only.
    let v = judge(
        &declared(["alice@shop.test", "alice", "nonce"]),
        &declared(["bob@shop.test", "bob"]),
        [
            r#""alice":{"a":"p","b":"q"},"#,
            r#""nonce":{"a":"p","b":"q"},"#,
        ],
        r#""bob":{"a":"x","b":"y"},"#,
        (&owner("alice@shop.test"), &owner("bob@shop.test")),
    );
    assert!(!cleared(&v), "volatile on one reference only: {v:?}");
    assert_eq!(gap(&v), Some(OwnerGap::ProtectedUnchanged), "{v:?}");
    // The control: the same keys, eligible on every side, clear.
    let v = judge(
        &declared(["alice@shop.test", "alice"]),
        &declared(["bob@shop.test", "bob"]),
        [r#""alice":{"a":"p","b":"q"},"#; 2],
        r#""bob":{"a":"x","b":"y"},"#,
        (&owner("alice@shop.test"), &owner("bob@shop.test")),
    );
    assert!(cleared(&v), "control: {v:?}");
    let found = v
        .owner
        .as_ref()
        .and_then(OwnerCheck::evidence)
        .expect("evidence");
    assert_eq!(found.changed, 2, "{found:?}");
}
