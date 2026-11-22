//! Table tests of the items and the driver, and properties: the result
//! still satisfies the condition, removing any one more item breaks it, the
//! same inputs give the same sequence, and a monotone condition is found in
//! at most `monotone_bound` judgements.

use std::collections::BTreeSet;
use std::fmt::Write as _;

use proptest::prelude::*;
use time::OffsetDateTime;

use super::*;
use crate::codec::head::{Feed, HeadParser, MessageKind};
use crate::codec::limits::Limits as CodecLimits;
use crate::codec::serialize::{NextHop, Persistence};
use crate::flow::{Body, Timing};

fn captured(raw: &[u8]) -> (Request, Vec<u8>) {
    let mut parser = HeadParser::new(MessageKind::Request, CodecLimits::default());
    let Feed::Done(done) = parser.feed(raw) else {
        panic!("incomplete head in the test");
    };
    let consumed = done.consumed;
    let Some(head) = done.event.as_head().cloned() else {
        panic!("no head in the test");
    };
    let mut request = head.into_request(Timing::starting(OffsetDateTime::UNIX_EPOCH));
    let body = raw[consumed..].to_vec();
    if !body.is_empty() {
        request.body = Some(Body::complete_bytes(body.clone()));
    }
    (request, body)
}

fn names(items: &Items) -> Vec<String> {
    items.items().iter().map(ToString::to_string).collect()
}

const ALL_KINDS: &[u8] = b"POST /api/orders?page=2&debug=1&page=3 HTTP/1.1\r\n\
Host: shop.test\r\n\
User-Agent: x\r\n\
X-Tenant: acme\r\n\
Cookie: sid=s1; theme=dark\r\n\
Cookie: lang=en\r\n\
Authorization: Bearer t\r\n\
X-Tenant: again\r\n\
Content-Type: application/json\r\n\
Content-Length: 61\r\n\r\n\
{\"order\":{\"note\":\"hi\",\"qty\":2},\"tags\":[\"a\",\"b\"],\"csrf\":\"z\"}";

#[test]
fn items_come_in_the_documented_order_by_name_never_by_value() {
    let (request, body) = captured(ALL_KINDS);
    let items = items(
        &request,
        &body,
        &ItemOptions {
            fixed_headers: Vec::new(),
            cookies: true,
        },
    );
    assert_eq!(
        names(&items),
        [
            "header user-agent",
            "header x-tenant",
            "header authorization",
            "header content-type",
            "cookie sid",
            "cookie theme",
            "cookie lang",
            "query page",
            "query debug",
            "json $.csrf",
            "json $.order.note",
            "json $.order.qty",
        ]
    );
    // Host, the framing, the Cookie header as a whole and array items are
    // never items; no value is in a name.
    for name in names(&items) {
        for value in ["shop.test", "acme", "s1", "dark", "Bearer", "hi", "\"a\""] {
            assert!(!name.contains(value), "{name}");
        }
    }
    assert_eq!(items.fixed.len(), 0, "{:?}", items.fixed);
}

#[test]
fn a_session_keeps_its_headers_and_the_cookies_out_of_the_search() {
    let (request, body) = captured(ALL_KINDS);
    let items = items(
        &request,
        &body,
        &ItemOptions {
            fixed_headers: vec!["authorization".to_owned()],
            cookies: false,
        },
    );
    assert!(!names(&items).iter().any(|n| n.starts_with("cookie")));
    assert!(!names(&items).contains(&"header authorization".to_owned()));
    let fixed: Vec<String> = items.fixed.iter().map(|(i, _)| i.to_string()).collect();
    assert_eq!(
        fixed,
        [
            "header authorization",
            "cookie sid",
            "cookie theme",
            "cookie lang"
        ]
    );
    assert!(items.fixed.iter().all(|(_, n)| *n == ItemNote::Kept));
}

#[test]
fn a_form_body_gives_its_fields() {
    let raw = b"POST /login HTTP/1.1\r\nHost: h\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 27\r\n\r\nuser=a&pass=b&remember=on&a";
    let (request, body) = captured(raw);
    let items = items(&request, &body, &ItemOptions::default());
    assert_eq!(
        names(&items),
        [
            "header content-type",
            "form user",
            "form pass",
            "form remember",
            "form a"
        ]
    );
}

fn wire(edited: &Edited) -> String {
    let wire = edited
        .to_wire(NextHop::Origin, Persistence::KeepAlive)
        .expect("serialises");
    String::from_utf8_lossy(&wire.bytes).into_owned()
}

#[test]
fn a_candidate_is_the_request_with_exactly_those_items_removed() {
    let (request, body) = captured(ALL_KINDS);
    let items = items(
        &request,
        &body,
        &ItemOptions {
            fixed_headers: Vec::new(),
            cookies: true,
        },
    );
    let at = |name: &str| {
        names(&items)
            .iter()
            .position(|n| n == name)
            .expect("an item")
    };
    // Content-Type goes too: the JSON removal still applies (headers last).
    let removed = [
        at("header x-tenant"),
        at("header content-type"),
        at("cookie theme"),
        at("query page"),
        at("json $.order.note"),
    ];
    let edited = items
        .candidate(&request, Some(&body), &removed)
        .expect("applies");
    let text = wire(&edited);
    assert!(
        text.starts_with("POST /api/orders?debug=1 HTTP/1.1\r\n"),
        "{text}"
    );
    assert!(!text.to_ascii_lowercase().contains("x-tenant"), "{text}");
    assert!(
        !text.to_ascii_lowercase().contains("content-type"),
        "{text}"
    );
    assert!(text.contains("Cookie: sid=s1\r\n"), "{text}");
    assert!(text.contains("Cookie: lang=en\r\n"), "{text}");
    assert!(text.contains("User-Agent: x\r\n"), "{text}");
    assert!(
        text.ends_with("{\"order\":{\"qty\":2},\"tags\":[\"a\",\"b\"],\"csrf\":\"z\"}"),
        "{text}"
    );
    // Removing nothing is the request as it was.
    let same = items
        .candidate(&request, Some(&body), &[])
        .expect("applies");
    assert_eq!(same.request.headers, request.headers);
}

#[test]
fn items_past_the_cap_are_kept_and_say_so() {
    let mut raw = String::from("GET /?");
    for i in 0..300 {
        let _ = write!(raw, "p{i}=1&");
    }
    raw.push_str(" HTTP/1.1\r\nHost: h\r\n");
    for i in 0..10 {
        let _ = write!(raw, "X-H{i}: v\r\n");
    }
    raw.push_str("\r\n");
    let (request, body) = captured(raw.as_bytes());
    let items = items(&request, &body, &ItemOptions::default());
    // Ten headers, then the 256 query parameters the inventory reads
    // (`shape::MAX_PARAMS`): the last ten are past the cap and kept.
    assert_eq!(items.len(), MAX_ITEMS);
    let cut: Vec<&Item> = items
        .fixed
        .iter()
        .filter(|(_, n)| *n == ItemNote::Cut)
        .map(|(i, _)| i)
        .collect();
    assert_eq!(cut.len(), 10);
    assert!(cut.iter().all(|i| i.kind == ItemKind::Query));
    let edited = items
        .candidate(&request, None, &(0..items.len()).collect::<Vec<_>>())
        .expect("every item at once is one edit list");
    assert!(edited.request.line.is_some());
}

#[test]
fn a_long_name_is_cut_for_display_and_one_the_inventory_cuts_is_kept() {
    let long = "k".repeat(200);
    let longer = "q".repeat(400);
    let raw = format!("GET /?{long}=1&{longer}=2 HTTP/1.1\r\nHost: h\r\n\r\n");
    let (request, body) = captured(raw.as_bytes());
    let items = items(&request, &body, &ItemOptions::default());
    assert_eq!(items.len(), 1);
    let name = &items.items()[0].name;
    assert_eq!(name.chars().count(), MAX_NAME_SHOWN + 3, "{name}");
    assert!(name.ends_with("..."));
    // The removal still names the whole parameter.
    let edited = items.candidate(&request, None, &[0]).expect("applies");
    assert_eq!(
        edited.request.line.expect("line").target.as_bytes(),
        format!("/?{longer}=2").as_bytes()
    );
    // A name the parameter inventory cuts cannot be named: it is kept.
    assert_eq!(items.fixed.len(), 1);
    assert_eq!(items.fixed[0].1, ItemNote::LongName);
}

#[test]
fn hostile_bytes_never_panic() {
    for raw in [
        &b"GET /?%ff%fe=1&=&&a HTTP/1.1\r\nHost: h\r\nCookie: ;;=;a\r\n\r\n"[..],
        b"POST / HTTP/1.1\r\nHost: h\r\nContent-Type: application/json\r\nContent-Length: 9\r\n\r\n{\"a\":[[[",
        b"POST / HTTP/1.1\r\nHost: h\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 3\r\n\r\n%%%",
    ] {
        let (request, body) = captured(raw);
        let items = items(&request, &body, &ItemOptions::default());
        for i in 0..items.len() {
            let _ = items.candidate(&request, Some(&body), &[i]);
        }
    }
}

// ---- the driver ------------------------------------------------------------

/// "Same" exactly when every item of `needed` is kept.
fn needs(needed: &[usize]) -> impl Fn(&Candidate) -> bool + '_ {
    move |c| needed.iter().all(|i| c.keep.contains(i))
}

#[test]
fn two_needed_items_among_thirty_are_found_within_the_documented_bound() {
    let needed = [7, 23];
    let outcome = run(30, 1_000, needs(&needed));
    assert_eq!(outcome.kept, needed);
    assert_eq!(outcome.end, End::Minimal);
    assert_eq!(outcome.removed.len(), 28);
    let bound = monotone_bound(30, 2);
    assert_eq!(bound, 22, "2·2·5 + 2");
    assert!(outcome.judgements <= bound, "{}", outcome.judgements);
    // Pinned: the same inputs give the same count on every run.
    assert_eq!(outcome.judgements, 20);
}

#[test]
fn the_first_candidates_are_the_halves() {
    let mut seen = Vec::new();
    let _ = run(8, 100, |c| {
        seen.push(c.trying.clone());
        false
    });
    assert_eq!(seen[0], [0, 1, 2, 3]);
    assert_eq!(seen[1], [4, 5, 6, 7]);
    assert_eq!(seen[2], [0, 1]);
    // Every item needed: 2 + 4 + 8 judgements, then the end.
    assert_eq!(seen.len(), 14);
    assert!(seen[6..].iter().all(|t| t.len() == 1));
}

#[test]
fn table_of_small_runs() {
    // (items, needed: what is kept, judgements). A pass of single items that
    // removed something is repeated, so `(2, [1])` costs 3: remove 0 (same),
    // remove 1 (not), remove 1 again (not).
    let rows: &[(usize, &[usize], u64)] = &[
        (0, &[], 0),
        (1, &[], 1),
        (1, &[0], 1),
        (2, &[], 2),
        (2, &[1], 3),
        (2, &[0, 1], 2),
        (3, &[2], 3),
        (16, &[], 2),
        (16, &[15], 9),
        (16, &[0, 15], 16),
        (30, &[7, 23], 20),
    ];
    let mut got = Vec::new();
    for &(n, needed, _) in rows {
        let outcome = run(n, 1_000, needs(needed));
        assert_eq!(outcome.kept, needed, "{n} {needed:?}");
        assert!(outcome.judgements <= monotone_bound(n, needed.len()));
        got.push((n, needed, outcome.judgements));
    }
    assert_eq!(got, rows);
}

#[test]
fn the_ceiling_stops_the_run_with_the_smallest_same_request_so_far() {
    let needed = [3];
    let outcome = run(30, 4, needs(&needed));
    assert_eq!(outcome.end, End::Ceiling);
    assert_eq!(outcome.judgements, 4);
    assert!(outcome.kept.contains(&3));
    assert!(outcome.kept.len() < 30, "something was removed");
    // A ceiling of zero proposes nothing.
    let none = run(5, 0, |_| panic!("no candidate past the ceiling"));
    assert_eq!(none.end, End::Ceiling);
    assert_eq!(none.kept, [0, 1, 2, 3, 4]);
}

#[test]
fn asking_twice_proposes_the_same_candidate_and_an_unasked_answer_is_ignored() {
    let mut d = Driver::new(4, 10);
    d.answer(true);
    assert_eq!(d.judgements(), 0);
    let first = d.step();
    assert_eq!(d.step(), first);
    d.answer(false);
    assert_ne!(d.step(), first);
}

#[test]
fn levels_and_the_bound() {
    assert_eq!(levels(0), 0);
    assert_eq!(levels(1), 1);
    assert_eq!(levels(2), 1);
    assert_eq!(levels(3), 2);
    assert_eq!(levels(30), 5);
    assert_eq!(levels(256), 8);
    assert_eq!(monotone_bound(0, 0), 0);
    assert_eq!(monotone_bound(10, 0), 2 * levels(10));
}

/// A condition that is any function of the kept set, but holds for the
/// whole set (the original is "same" by definition).
fn arbitrary(seed: u64, n: usize) -> impl Fn(&Candidate) -> bool {
    move |c| {
        if c.keep.len() == n {
            return true;
        }
        let mut h = seed ^ 0x9e37_79b9_7f4a_7c15;
        for &i in &c.keep {
            h = (h ^ (i as u64 + 1)).wrapping_mul(0x100_0000_01b3);
        }
        !h.is_multiple_of(3)
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    #[test]
    fn a_monotone_condition_is_found_exactly_within_the_bound(
        n in 0usize..48,
        picks in proptest::collection::btree_set(0usize..48, 0..6),
    ) {
        let needed: Vec<usize> = picks.into_iter().filter(|&i| i < n).collect();
        let outcome = run(n, 10_000, needs(&needed));
        prop_assert_eq!(&outcome.kept, &needed);
        prop_assert_eq!(outcome.end, End::Minimal);
        prop_assert!(outcome.judgements <= monotone_bound(n, needed.len()));
    }

    #[test]
    fn any_condition_ends_satisfied_and_one_minimal(seed in any::<u64>(), n in 0usize..24) {
        let same = arbitrary(seed, n);
        let outcome = run(n, 100_000, &same);
        prop_assert_eq!(outcome.end, End::Minimal);
        let kept = Candidate {
            keep: outcome.kept.clone(),
            removed: outcome.removed.clone(),
            trying: Vec::new(),
        };
        // Still satisfies the condition.
        prop_assert!(same(&kept));
        // Removing any one more item breaks it.
        for &i in &outcome.kept {
            let keep: Vec<usize> = outcome.kept.iter().copied().filter(|&j| j != i).collect();
            let fewer = Candidate { keep, removed: Vec::new(), trying: vec![i] };
            prop_assert!(!same(&fewer), "item {} could still go", i);
        }
        let all: BTreeSet<usize> = outcome.kept.iter().chain(&outcome.removed).copied().collect();
        prop_assert_eq!(all.len(), n);
    }

    #[test]
    fn the_same_inputs_give_the_same_sequence(seed in any::<u64>(), n in 0usize..24, ceiling in 0u64..64) {
        let same = arbitrary(seed, n);
        let mut first = Vec::new();
        let a = run(n, ceiling, |c| { first.push(c.clone()); same(c) });
        let mut second = Vec::new();
        let b = run(n, ceiling, |c| { second.push(c.clone()); same(c) });
        prop_assert_eq!(a, b);
        prop_assert_eq!(first, second);
    }

    #[test]
    fn the_ceiling_is_never_passed(seed in any::<u64>(), n in 0usize..32, ceiling in 0u64..40) {
        let same = arbitrary(seed, n);
        let mut asked = 0u64;
        let outcome = run(n, ceiling, |c| { asked += 1; same(c) });
        prop_assert!(asked <= ceiling);
        prop_assert_eq!(asked, outcome.judgements);
        // Whatever ended it, what is kept was judged same or is the original.
        let kept = Candidate { keep: outcome.kept, removed: outcome.removed, trying: Vec::new() };
        prop_assert!(same(&kept));
    }
}
