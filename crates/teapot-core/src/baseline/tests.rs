//! Tests for baselines: the bone's cases, the value classes (the bn-2p5n
//! lead note: a time that rolls over between the samples and the
//! candidate), real differences that must survive masking, bounds on
//! hostile bodies, and property tests for both directions.

#![allow(
    clippy::many_single_char_names,
    clippy::format_push_string,
    reason = "test fixtures: samples a, b, c and headers h read best short"
)]

use proptest::prelude::*;

use super::*;

fn headers(pairs: &[(&str, &str)]) -> Headers {
    let mut h = Headers::new();
    for (n, v) in pairs {
        h.push(*n, *v);
    }
    h
}

fn sample<'a>(status: u16, h: &'a Headers, body: &'a [u8]) -> Sample<'a> {
    Sample::new(Some(status), h, body)
}

fn of(samples: &[Sample<'_>]) -> Baseline {
    Baseline::of(samples).expect("baseline")
}

/// A checkout page with a CSRF token, a server time and a flash message.
fn page(csrf: &str, time: &str, message: &str) -> Vec<u8> {
    format!(
        "<html><head><title>Checkout</title></head><body>\n<h1>Checkout</h1>\n<p class=\"time\">Rendered at {time}</p>\n<form method=\"post\"><input type=\"hidden\" name=\"csrf_token\" value=\"{csrf}\"><label>Quantity</label><input name=\"qty\" value=\"2\"></form>\n<p class=\"flash\">{message}</p>\n</body></html>"
    )
    .into_bytes()
}

fn html() -> Headers {
    headers(&[("content-type", "text/html; charset=utf-8")])
}

// ---- the bone's acceptance cases ------------------------------------------------

#[test]
fn a_page_with_a_csrf_token_and_a_timestamp_is_same_against_itself_with_new_values() {
    let h = html();
    let a = page("k1a9f0", "2026-11-21T10:00:01Z", "Welcome back");
    let b = page("77c2de", "2026-11-21T10:00:01Z", "Welcome back");
    let base = of(&[sample(200, &h, &a), sample(200, &h, &b)]);
    // New token, and the time rolled over a minute: neither is a difference.
    let c = page("f00d42", "2026-11-21T10:01:00Z", "Welcome back");
    let v = base.differs(&sample(200, &h, &c));
    assert_eq!(v.class, Class::Same, "{v:?}");
    assert!((v.similarity - 1.0).abs() < f64::EPSILON);
    // The baseline says what varied: the token's tag, not the time (a class).
    let (varying, more) = base.varying();
    assert!(!more);
    assert_eq!(
        varying,
        vec![Region::HtmlTag {
            node: 15,
            tag: "input".into()
        }]
    );
}

#[test]
fn a_changed_error_message_is_different_naming_the_region() {
    let h = html();
    let a = page("k1", "10:00:01", "Welcome back");
    let b = page("k2", "10:00:02", "Welcome back");
    let base = of(&[sample(200, &h, &a), sample(200, &h, &b)]);
    let c = page("k3", "10:00:03", "Invalid password");
    let v = base.differs(&sample(200, &h, &c));
    assert_eq!(
        v.changes(),
        &[Change {
            region: Region::HtmlText { node: 22 },
            change: ChangeKind::Changed
        }],
        "{v:?}"
    );
    assert!(v.similarity < 1.0 && v.similarity > 0.8, "{}", v.similarity);
    // The same message with the same token count but other words.
    let d = page("k4", "10:00:04", "Welcome front");
    assert!(base.differs(&sample(200, &h, &d)).is_different());
}

#[test]
fn a_challenge_is_blocked() {
    let h = html();
    let a = page("k1", "10:00:01", "Welcome");
    let base = of(&[sample(200, &h, &a), sample(200, &h, &a)]);
    let challenged = headers(&[("cf-mitigated", "challenge")]);
    let v = base.differs(&sample(403, &challenged, b"Just a moment..."));
    assert!(v.is_blocked());
    let Class::Blocked { reason, vendor, .. } = &v.class else {
        panic!("{v:?}")
    };
    assert_eq!(*reason, BlockReason::Challenge);
    assert_eq!(vendor, "cloudflare");
    // A challenged baseline sample blocks every verdict.
    let base = of(&[
        sample(200, &h, &a),
        sample(403, &challenged, b"Just a moment..."),
    ]);
    assert!(base.summary().blocked);
    let v = base.differs(&sample(200, &h, &a));
    assert!(matches!(
        v.class,
        Class::Blocked {
            reason: BlockReason::ReferenceChallenge,
            ..
        }
    ));
}

#[test]
fn bodies_over_two_mib_are_compared_by_hash_and_length_only_with_a_note() {
    let h = headers(&[]);
    let big = vec![b'a'; MAX_MODELLED_BODY + 1];
    let base = of(&[sample(200, &h, &big), sample(200, &h, &big)]);
    assert!(base.notes().contains(&Note::HashedOver));
    assert_eq!(base.summary().body, "opaque");
    let v = base.differs(&sample(200, &h, &big));
    assert!(v.is_same());
    assert!(v.notes.contains(&Note::HashedOver));
    let mut other = big.clone();
    other[10] = b'b';
    let v = base.differs(&sample(200, &h, &other));
    assert_eq!(
        v.changes(),
        &[Change {
            region: Region::Body,
            change: ChangeKind::Changed
        }]
    );
    assert!(v.notes.contains(&Note::HashedOver));
    assert!(v.similarity.abs() < f64::EPSILON);
    // Samples whose big bodies differ: judged by length range.
    let mut b2 = big.clone();
    b2.push(b'x');
    let base = of(&[sample(200, &h, &big), sample(200, &h, &b2)]);
    let v = base.differs(&sample(200, &h, &other));
    assert!(v.is_same());
    assert!(v.notes.contains(&Note::LengthOnly));
    let far = vec![b'a'; MAX_MODELLED_BODY + 100];
    assert!(base.differs(&sample(200, &h, &far)).is_different());
}

// ---- the lead note: what varies on its own though two samples agreed ----------

fn order(owner: &str, cents: i64, fetched: &str, req: u32) -> Vec<u8> {
    format!(
        "{{\"fetched_at\":\"{fetched}\",\"id\":1003,\"item\":\"teapot\",\"owner\":\"{owner}\",\"qty\":2,\"request_id\":\"req-{req:04}\",\"status\":\"paid\",\"total_cents\":{cents}}}"
    )
    .into_bytes()
}

#[test]
fn a_time_that_agreed_between_samples_and_rolled_over_for_the_candidate_is_same() {
    let h = headers(&[("content-type", "application/json")]);
    // Both samples taken within the same second: the clock did not vary.
    let a = order("bob", 4598, "2026-11-21T10:00:59Z", 7);
    let b = order("bob", 4598, "2026-11-21T10:00:59Z", 7);
    let base = of(&[sample(200, &h, &a), sample(200, &h, &b)]);
    let c = order("bob", 4598, "2026-11-21T10:01:00Z", 8);
    let v = base.differs(&sample(200, &h, &c));
    assert_eq!(v.class, Class::Same, "{v:?}");
}

#[test]
fn an_epoch_time_is_masked_only_near_the_responses_own_date() {
    let dated = |d: &str| headers(&[("content-type", "application/json"), ("date", d)]);
    let h1 = dated("Sat, 21 Nov 2026 10:00:59 GMT");
    let h2 = dated("Sat, 21 Nov 2026 10:01:03 GMT");
    let body = |t: u64| format!("{{\"server_ts\":{t},\"owner\":\"bob\"}}").into_bytes();
    // 2026-11-21T10:00:59Z is 1795255259.
    let a = body(1_795_255_259);
    let base = of(&[sample(200, &h1, &a), sample(200, &h1, &a)]);
    let c = body(1_795_255_263);
    assert!(base.differs(&sample(200, &h2, &c)).is_same());
    // Milliseconds too.
    let a = body(1_795_255_259_123);
    let base = of(&[sample(200, &h1, &a), sample(200, &h1, &a)]);
    assert!(
        base.differs(&sample(200, &h2, &body(1_795_255_263_999)))
            .is_same()
    );
    // Without a Date header a ten-digit number is an id: it counts.
    let plain = headers(&[("content-type", "application/json")]);
    let a = body(1_795_255_259);
    let base = of(&[sample(200, &plain, &a), sample(200, &plain, &a)]);
    assert!(base.differs(&sample(200, &plain, &c)).is_different());
    // Far from the Date: not a time either.
    let base = of(&[sample(200, &h1, &body(1_000_000_001))]);
    assert!(
        base.differs(&sample(200, &h2, &body(1_000_000_002)))
            .is_different()
    );
}

#[test]
fn value_classes_cover_the_usual_time_shapes() {
    let cases = [
        ("2026-11-21T10:00:01Z", "2026-11-21T10:01:00Z"),
        (
            "2026-11-21T10:00:01.123456+01:00",
            "2026-11-21T10:00:02.9+01:00",
        ),
        ("2026-11-21 10:00", "2026-11-21 10:01"),
        (
            "Sat, 21 Nov 2026 10:00:01 GMT",
            "Sat, 21 Nov 2026 10:01:00 GMT",
        ),
        ("Generated 9:59:59 today", "Generated 10:00:00 today"),
    ];
    let h = headers(&[]);
    for (x, y) in cases {
        let a = format!("status ok\nwhen {x}\nend");
        let b = format!("status ok\nwhen {y}\nend");
        let base = of(&[sample(200, &h, a.as_bytes())]);
        let v = base.differs(&sample(200, &h, b.as_bytes()));
        assert!(v.is_same(), "{x} -> {y}: {v:?}");
        assert!(v.notes.contains(&Note::SingleSample));
    }
    // A time must stay a time.
    let base = of(&[sample(200, &h, b"at 10:00:01 ok")]);
    assert!(
        base.differs(&sample(200, &h, b"at error ok"))
            .is_different()
    );
    // Not times: versions, ratios, a bare date, an hour 25.
    for (x, y) in [
        ("v1.2.3", "v1.2.4"),
        ("10:30", "10:31"),
        ("2026-11-21", "2026-11-22"),
        ("25:00:00", "25:00:01"),
    ] {
        let a = format!("value {x}");
        let b = format!("value {y}");
        let base = of(&[sample(200, &h, a.as_bytes())]);
        assert!(
            base.differs(&sample(200, &h, b.as_bytes())).is_different(),
            "{x} -> {y}"
        );
    }
}

#[test]
fn a_named_id_is_masked_but_a_uuid_or_key_elsewhere_still_counts() {
    let h = headers(&[("content-type", "application/json")]);
    let body = |rid: &str, key: &str| {
        format!("{{\"requestId\":\"{rid}\",\"user\":{{\"name\":\"bob\",\"api_key\":\"{key}\"}}}}")
            .into_bytes()
    };
    let k = "5f0c7a1e9b8d4c3a2f1e0d9c8b7a6f5e";
    let a = body("6b1f2c9e-4a3d-4f5e-8a7b-1c2d3e4f5a6b", k);
    let base = of(&[sample(200, &h, &a), sample(200, &h, &a)]);
    // The request id rotated though both samples agreed: masked by its name.
    let c = body("0e9d8c7b-6a5f-4e3d-2c1b-0a9f8e7d6c5b", k);
    assert!(base.differs(&sample(200, &h, &c)).is_same());
    // Another user's key at the same place is a difference (no class masks
    // opaque tokens: module doc).
    let d = body(
        "0e9d8c7b-6a5f-4e3d-2c1b-0a9f8e7d6c5b",
        "aa0c7a1e9b8d4c3a2f1e0d9c8b7a6f5e",
    );
    let v = base.differs(&sample(200, &h, &d));
    assert_eq!(
        v.changes(),
        &[Change {
            region: Region::Json {
                path: "$.user.api_key".into()
            },
            change: ChangeKind::Changed
        }]
    );
}

#[test]
fn a_third_sample_catches_what_two_agreed_on_by_luck() {
    let h = headers(&[]);
    let body = |n: u32| format!("<p>Visits: {n}</p><p>Hello bob</p>").into_bytes();
    let (a, b, c) = (body(41), body(41), body(42));
    let two = of(&[sample(200, &h, &a), sample(200, &h, &b)]);
    let three = of(&[
        sample(200, &h, &a),
        sample(200, &h, &b),
        sample(200, &h, &c),
    ]);
    let cand = body(43);
    assert!(two.differs(&sample(200, &h, &cand)).is_different());
    assert!(three.differs(&sample(200, &h, &cand)).is_same());
    // The counter's position is masked, the rest of its text node is not.
    let renamed = b"<p>Hits: 43</p><p>Hello bob</p>";
    assert!(three.differs(&sample(200, &h, renamed)).is_different());
}

// ---- real differences survive masking -------------------------------------------

#[test]
fn a_name_an_amount_or_a_status_still_differs() {
    let h = headers(&[("content-type", "application/json")]);
    let a = order("bob", 4598, "2026-11-21T10:00:01Z", 1);
    let b = order("bob", 4598, "2026-11-21T10:00:02Z", 2);
    let base = of(&[sample(200, &h, &a), sample(200, &h, &b)]);
    let path = |p: &str| Region::Json { path: p.into() };
    let cases = [
        (
            order("alice", 4598, "2026-11-21T10:00:03Z", 3),
            path("$.owner"),
        ),
        (
            order("bob", 4599, "2026-11-21T10:00:03Z", 3),
            path("$.total_cents"),
        ),
        (
            order("bob", -4598, "2026-11-21T10:00:03Z", 3),
            path("$.total_cents"),
        ),
    ];
    for (body, region) in cases {
        let v = base.differs(&sample(200, &h, &body));
        assert_eq!(
            v.changes(),
            &[Change {
                region,
                change: ChangeKind::Changed
            }]
        );
    }
    let paid = order("bob", 4598, "2026-11-21T10:00:03Z", 3);
    let refunded = String::from_utf8(paid)
        .expect("utf8")
        .replace("paid", "refunded");
    let v = base.differs(&sample(200, &h, refunded.as_bytes()));
    assert_eq!(v.changes()[0].region, path("$.status"));
    // The HTTP status.
    let v = base.differs(&sample(500, &h, &a));
    assert_eq!(
        v.changes(),
        &[Change {
            region: Region::Status,
            change: ChangeKind::Changed
        }]
    );
    assert!((v.similarity - 1.0).abs() < f64::EPSILON);
}

#[test]
fn json_added_removed_kind_and_varying_arrays() {
    let h = headers(&[]);
    let base = of(&[
        sample(200, &h, br#"{"items":[1,2],"n":1}"#),
        sample(200, &h, br#"{"items":[1,2,3],"n":1}"#),
    ]);
    // An array whose length varied may grow.
    assert!(
        base.differs(&sample(200, &h, br#"{"items":[1,2,3,4],"n":1}"#))
            .is_same()
    );
    let v = base.differs(&sample(200, &h, br#"{"items":[1,2],"n":"1","x":true}"#));
    let kinds: Vec<_> = v
        .changes()
        .iter()
        .map(|c| (c.region.to_string(), c.change))
        .collect();
    assert_eq!(
        kinds,
        vec![
            ("json $.n".to_owned(), ChangeKind::Kind),
            ("json $.x".to_owned(), ChangeKind::Added)
        ]
    );
    let v = base.differs(&sample(200, &h, br#"{"items":[1,2]}"#));
    assert_eq!(v.changes()[0].change, ChangeKind::Removed);
    // A JSON body that became HTML.
    let v = base.differs(&sample(200, &h, b"<html>error</html>"));
    assert_eq!(v.changes()[0].region, Region::Body);
    assert_eq!(v.changes()[0].change, ChangeKind::Kind);
    // Key order and whitespace never count.
    assert!(
        base.differs(&sample(200, &h, b"{ \"n\" : 1, \"items\" : [1, 2] }"))
            .is_same()
    );
}

#[test]
fn a_list_that_varies_in_length_tolerates_extra_lines_only_there() {
    let h = headers(&[]);
    let body = |items: &[&str], footer: &str| {
        let mut s = String::from("header\ncsrf abc\n");
        for i in items {
            s.push_str(&format!("item {i}\n"));
        }
        s.push_str(footer);
        s.into_bytes()
    };
    let a = body(&["one", "two"], "footer ok");
    let b = body(&["one", "two", "three"], "footer ok");
    let base = of(&[sample(200, &h, &a), sample(200, &h, &b)]);
    assert!(
        base.differs(&sample(
            200,
            &h,
            &body(&["one", "two", "four", "five"], "footer ok")
        ))
        .is_same()
    );
    let v = base.differs(&sample(200, &h, &body(&["one", "two"], "footer error")));
    assert_eq!(
        v.changes(),
        &[Change {
            // The baseline's numbering for a changed line.
            region: Region::Line { line: 5 },
            change: ChangeKind::Changed
        }]
    );
    // An extra line where nothing varied is added.
    let mut extra = b"warning: debug on\n".to_vec();
    extra.extend_from_slice(&a);
    let v = base.differs(&sample(200, &h, &extra));
    assert_eq!(
        v.changes(),
        &[Change {
            region: Region::Line { line: 1 },
            change: ChangeKind::Added
        }]
    );
}

#[test]
fn headers_are_regions_and_volatile_ones_are_ignored() {
    let body = b"ok";
    let h1 = headers(&[
        ("content-type", "text/plain"),
        ("date", "Sat, 21 Nov 2026 10:00:01 GMT"),
        ("x-request-id", "abc"),
        ("set-cookie", "sid=one; Path=/"),
    ]);
    let h2 = headers(&[
        ("content-type", "text/plain"),
        ("date", "Sat, 21 Nov 2026 10:00:09 GMT"),
        ("x-request-id", "def"),
        ("set-cookie", "sid=two; Path=/"),
    ]);
    let base = of(&[sample(200, &h1, body)]);
    assert!(base.differs(&sample(200, &h2, body)).is_same());
    let h3 = headers(&[("content-type", "application/json"), ("location", "/login")]);
    let v = base.differs(&sample(200, &h3, body));
    let names: Vec<String> = v.changes().iter().map(|c| c.region.to_string()).collect();
    assert_eq!(
        names,
        [
            "header content-type",
            "header set-cookie",
            "header location"
        ]
    );
}

#[test]
fn timing_and_summary() {
    let h = headers(&[]);
    let ms = Duration::from_millis;
    let base = of(&[
        sample(200, &h, b"a").with_elapsed(ms(30)),
        sample(200, &h, b"abc").with_elapsed(ms(10)),
        sample(200, &h, b"ab").with_elapsed(ms(20)),
    ]);
    let t = base.timing().expect("timing");
    assert_eq!(
        (t.samples, t.median, t.min, t.max),
        (3, ms(20), ms(10), ms(30))
    );
    assert_eq!(t.spread(), ms(20));
    let s = base.summary();
    assert_eq!((s.samples, s.length_min, s.length_max), (3, 1, 3));
    assert_eq!((s.median_ms, s.spread_ms), (Some(20), Some(20)));
    let json = serde_json::to_value(&s).expect("json");
    assert_eq!(json["body"], "text");
    assert_eq!(json["varying"][0]["kind"], "line");
}

#[test]
fn errors_and_serialized_names() {
    assert_eq!(Baseline::of(&[]).err(), Some(BaselineError::NoSamples));
    let h = headers(&[]);
    let many = vec![sample(200, &h, b"x"); MAX_SAMPLES + 1];
    assert_eq!(
        Baseline::of(&many).err(),
        Some(BaselineError::TooManySamples { given: 9 })
    );
    let base = of(&[sample(200, &h, b"one")]);
    let v = base.differs(&sample(200, &h, b"two"));
    let json = serde_json::to_value(&v).expect("json");
    assert_eq!(json["class"], "different");
    assert_eq!(json["changes"][0]["region"]["kind"], "line");
    assert_eq!(json["changes"][0]["change"], "changed");
    assert_eq!(json["notes"][0], "single-sample");
    for n in [Note::HashedOver, Note::LengthOnly, Note::AlignmentCut] {
        assert_eq!(serde_json::to_value(n).expect("json"), n.as_str());
    }
}

#[test]
fn verdicts_never_carry_values() {
    let h = headers(&[("content-type", "application/json")]);
    let base = of(&[sample(200, &h, br#"{"password":"SECRET-ONE"}"#)]);
    let v = base.differs(&sample(200, &h, br#"{"password":"SECRET-TWO"}"#));
    let json = serde_json::to_string(&v).expect("json");
    assert!(v.is_different());
    assert!(!json.contains("SECRET"), "{json}");
    assert!(!format!("{:?}", base.summary()).contains("SECRET"));
}

// ---- bounds ----------------------------------------------------------------------

fn bounded(samples: &[Sample<'_>], cand: &Sample<'_>) -> (Baseline, Verdict) {
    let base = of(samples);
    let bytes: u64 = samples.iter().map(|s| s.body.len() as u64).sum();
    let n = samples.len() as u64;
    assert!(
        base.steps() <= step_bound(bytes, n),
        "{} > bound",
        base.steps()
    );
    let v = base.differs(cand);
    let both = bytes + cand.body.len() as u64;
    assert!(v.steps <= step_bound(both, 1), "{} > bound", v.steps);
    (base, v)
}

#[test]
fn hostile_bodies_stay_within_the_step_bound() {
    let h = headers(&[]);
    let size = MAX_MODELLED_BODY - 16;
    // Every line different between samples: the alignment table is cut.
    let lines = |seed: u32| {
        let mut s = String::with_capacity(size);
        let mut i = 0u32;
        while s.len() < size - 16 {
            s.push_str(&format!("{}\n", i.wrapping_mul(seed)));
            i += 1;
        }
        s.into_bytes()
    };
    let (a, b, c) = (lines(7), lines(13), lines(17));
    let (base, v) = bounded(
        &[sample(200, &h, &a), sample(200, &h, &b)],
        &sample(200, &h, &c),
    );
    assert!(base.notes().contains(&Note::RegionsCut) || base.notes().contains(&Note::AlignmentCut));
    assert!(v.is_different() || v.is_same());
    // One huge line of tokens, equal counts: positional work only.
    let words = |w: &str| w.repeat(size / w.len()).into_bytes();
    let (x, y) = (words("ab "), words("cd "));
    let (_, v) = bounded(
        &[sample(200, &h, &x), sample(200, &h, &y)],
        &sample(200, &h, &x),
    );
    assert!(v.is_same());
    // Tags only, all alike but one: the middle is aligned within the cap.
    let tags = |odd: usize| {
        let mut s = String::with_capacity(size);
        let mut k = 0;
        while s.len() < size - 16 {
            s.push_str(if k == odd { "<b>" } else { "<a>" });
            k += 1;
        }
        s.into_bytes()
    };
    let (_, v) = bounded(
        &[sample(200, &h, &tags(10)), sample(200, &h, &tags(500))],
        &sample(200, &h, &tags(9000)),
    );
    assert!(v.is_different());
    // Deep JSON arrays and a huge flat array (more leaves than MAX_REGIONS).
    let deep = format!("{}{}", "[".repeat(120), "]".repeat(120)).into_bytes();
    let (_, v) = bounded(&[sample(200, &h, &deep)], &sample(200, &h, &deep));
    assert!(v.is_same());
    let flat = format!("[{}0]", "0,".repeat(size / 2 - 4)).into_bytes();
    let (base, v) = bounded(&[sample(200, &h, &flat)], &sample(200, &h, &flat));
    assert!(base.notes().contains(&Note::RegionsCut));
    assert!(v.is_same());
    // A long key path.
    let long_key = format!("{{\"{}\":[{}1]}}", "k".repeat(100_000), "0,".repeat(1000)).into_bytes();
    let (_, v) = bounded(&[sample(200, &h, &long_key)], &sample(200, &h, &long_key));
    assert!(v.is_same());
}

#[test]
fn a_five_mb_body_is_hashed_in_linear_work() {
    let h = headers(&[]);
    let big = vec![b'<'; 5 * 1000 * 1000];
    let (base, v) = bounded(
        &[sample(200, &h, &big), sample(200, &h, &big)],
        &sample(200, &h, &big),
    );
    assert_eq!(base.summary().body, "opaque");
    assert!(v.is_same());
    // Hashing counts one step per 64 bytes.
    assert!(v.steps <= big.len() as u64 / 64 + 1, "{}", v.steps);
}

/// Wall-clock cost of the worst modelled bodies (just under 2 MiB) and of a
/// 5 MB body. Not part of `check`: `cargo test -p teapot-core --release
/// baseline_cost -- --ignored --nocapture`.
#[test]
#[ignore = "timing bench, run by hand"]
fn baseline_cost() {
    let h = headers(&[]);
    let size = MAX_MODELLED_BODY - 16;
    let mut cases: Vec<(&str, Vec<u8>, Vec<u8>)> = Vec::new();
    let lines = |seed: u32| {
        let mut s = String::new();
        let mut i = 0u32;
        while s.len() < size - 16 {
            s.push_str(&format!("{}\n", i.wrapping_mul(seed)));
            i += 1;
        }
        s.into_bytes()
    };
    cases.push(("2 MiB distinct lines", lines(7), lines(13)));
    cases.push((
        "2 MiB one line of words",
        "ab ".repeat(size / 3).into_bytes(),
        "cd ".repeat(size / 3).into_bytes(),
    ));
    cases.push((
        "2 MiB json array",
        format!("[{}0]", "1,".repeat(size / 2 - 4)).into_bytes(),
        format!("[{}0]", "2,".repeat(size / 2 - 4)).into_bytes(),
    ));
    cases.push(("5 MB opaque", vec![b'x'; 5_000_000], vec![b'y'; 5_000_000]));
    for (name, a, b) in cases {
        #[allow(
            clippy::disallowed_methods,
            reason = "a hand-run bench measures wall time"
        )]
        let start = std::time::Instant::now();
        let base = of(&[sample(200, &h, &a), sample(200, &h, &b)]);
        let v = base.differs(&sample(200, &h, &a));
        println!(
            "{name}: {:?}, steps {} + {}",
            start.elapsed(),
            base.steps(),
            v.steps
        );
    }
}

// ---- properties --------------------------------------------------------------------

fn arb_body() -> impl Strategy<Value = Vec<u8>> {
    prop_oneof![
        prop::collection::vec(any::<u8>(), 0..512),
        "[a-z0-9 <>/=\"\n:.{}\\[\\],-]{0,400}".prop_map(String::into_bytes),
        (0..20u32, "[a-z]{1,8}", 0..100_000u32).prop_map(|(n, s, k)| {
            format!(
                "{{\"n\":{n},\"s\":\"{s}\",\"a\":[{k},{n}],\"t\":\"2026-11-21T10:00:{:02}Z\"}}",
                n % 60
            )
            .into_bytes()
        }),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    /// The bone's property: a response is never different from the
    /// baseline built from it plus itself (nor from itself alone).
    #[test]
    fn never_different_from_itself(
        status in prop::option::of(any::<u16>()),
        body in arb_body(),
        ct in prop_oneof![Just(""), Just("application/json"), Just("text/html")],
    ) {
        let h = if ct.is_empty() { headers(&[]) } else { headers(&[("content-type", ct)]) };
        let s = Sample::new(status, &h, &body);
        for base in [of(&[s, s]), of(&[s])] {
            let v = base.differs(&s);
            prop_assert!(!v.is_different(), "{:?}", v);
            if v.is_same() {
                prop_assert!((v.similarity - 1.0).abs() < f64::EPSILON);
            }
            prop_assert_eq!(&v, &base.differs(&s));
        }
    }

    /// Never hides a real difference: one changed token outside every
    /// varying region and outside every value class is always found, with
    /// any baseline noise around it.
    #[test]
    fn a_stable_change_is_always_found(
        names in prop::collection::vec("[a-z]{1,10}", 1..20),
        pick in any::<prop::sample::Index>(),
        noise in prop::collection::vec("[a-f0-9]{8}", 2..4),
        json in any::<bool>(),
    ) {
        let i = pick.index(names.len());
        let body = |names: &[String], token: &str| -> Vec<u8> {
            if json {
                let fields: Vec<String> = names.iter().enumerate().map(|(k, n)| format!("\"f{k}\":\"{n}\"")).collect();
                format!("{{\"token\":\"{token}\",{}}}", fields.join(",")).into_bytes()
            } else {
                let lines: Vec<String> = names.iter().map(|n| format!("<p>{n}</p>")).collect();
                format!("<input value=\"{token}\">{}", lines.join("\n")).into_bytes()
            }
        };
        let h = headers(&[]);
        let samples: Vec<Vec<u8>> = noise.iter().map(|t| body(&names, t)).collect();
        let refs: Vec<Sample<'_>> = samples.iter().map(|b| sample(200, &h, b)).collect();
        let base = of(&refs);
        let mut changed = names.clone();
        changed[i] = format!("{}X", changed[i]);
        let cand = body(&changed, "ffffffff");
        let v = base.differs(&sample(200, &h, &cand));
        prop_assert!(v.is_different(), "{:?}", v);
        prop_assert!(v.similarity < 1.0);
        // And the unchanged page with a new token is the same.
        let same = body(&names, "eeeeeeee");
        prop_assert!(base.differs(&sample(200, &h, &same)).is_same());
    }

    /// Never panics, deterministic, bounded on arbitrary input.
    #[test]
    fn arbitrary_input_is_bounded(
        a in arb_body(),
        b in arb_body(),
        c in arb_body(),
    ) {
        let h = headers(&[]);
        let samples = [sample(200, &h, &a), sample(200, &h, &b)];
        let base = of(&samples);
        let v = base.differs(&sample(200, &h, &c));
        prop_assert_eq!(&v, &base.differs(&sample(200, &h, &c)));
        prop_assert!((0.0..=1.0).contains(&v.similarity));
        let bytes = (a.len() + b.len() + c.len()) as u64;
        prop_assert!(v.steps <= step_bound(bytes, 1));
        prop_assert!(base.steps() <= step_bound(bytes, 2));
    }
}

/// bn-2bvs: the schema docs of `Region::Json`, `Note::RegionsCut` and
/// `Summary::varying` give these numbers in caller terms (a schema names no
/// Rust item); they change together.
#[test]
fn the_limits_the_schema_docs_name() {
    assert_eq!(MAX_PATH_BYTES, 256);
    assert_eq!(MAX_REGIONS, 50_000);
    assert_eq!(MAX_VARYING_LISTED, 256);
}
