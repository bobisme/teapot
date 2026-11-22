use proptest::prelude::*;
use time::macros::datetime;

use super::*;
use crate::flow::{HttpVersion, StatusLine, Timing, WireBytes};

fn shape(mode: Mode, positions: usize, lens: &[usize]) -> Shape {
    Shape::new(mode, positions, lens.to_vec()).expect("a shape")
}

fn flat(shape: &Shape) -> Vec<Vec<(usize, usize, usize)>> {
    shape
        .combos()
        .map(|c| {
            c.iter()
                .map(|a| (a.position, a.list, a.item))
                .collect::<Vec<_>>()
        })
        .collect()
}

#[test]
fn sniper_goes_position_by_position() {
    let s = shape(Mode::Sniper, 2, &[2]);
    assert_eq!(s.total(), 4);
    assert_eq!(
        flat(&s),
        vec![
            vec![(0, 0, 0)],
            vec![(0, 0, 1)],
            vec![(1, 0, 0)],
            vec![(1, 0, 1)],
        ]
    );
}

#[test]
fn pitchfork_walks_the_lists_together_and_stops_at_the_shortest() {
    let s = shape(Mode::Pitchfork, 2, &[3, 2]);
    assert_eq!(s.total(), 2);
    assert_eq!(
        flat(&s),
        vec![vec![(0, 0, 0), (1, 1, 0)], vec![(0, 0, 1), (1, 1, 1)]]
    );
    // One list is used at every position.
    let one = shape(Mode::Pitchfork, 2, &[2]);
    assert_eq!(
        flat(&one),
        vec![vec![(0, 0, 0), (1, 0, 0)], vec![(0, 0, 1), (1, 0, 1)]]
    );
}

#[test]
fn cluster_is_the_product_with_the_last_position_fastest() {
    let s = shape(Mode::Cluster, 2, &[2, 3]);
    assert_eq!(s.total(), 6);
    let items: Vec<(usize, usize)> = flat(&s).iter().map(|c| (c[0].2, c[1].2)).collect();
    assert_eq!(items, vec![(0, 0), (0, 1), (0, 2), (1, 0), (1, 1), (1, 2)]);
    // One list at three positions: n to the third.
    assert_eq!(shape(Mode::Cluster, 3, &[4]).total(), 64);
}

#[test]
fn the_total_saturates_instead_of_overflowing() {
    let s = shape(Mode::Cluster, 8, &[100_000]);
    assert_eq!(s.total(), u64::MAX);
    // The iterator is lazy: taking a few does not build the product.
    assert_eq!(s.combos().take(3).count(), 3);
}

#[test]
fn a_shape_that_is_not_a_run_is_refused_with_the_reason() {
    use ShapeError as E;
    assert_eq!(
        Shape::new(Mode::Sniper, 0, vec![1]).expect_err("no position"),
        E::NoPositions
    );
    assert_eq!(
        Shape::new(Mode::Sniper, 1, vec![]).expect_err("no list"),
        E::NoLists
    );
    assert_eq!(
        Shape::new(Mode::Sniper, 1, vec![1, 1]).expect_err("two lists"),
        E::SniperLists { lists: 2 }
    );
    assert!(matches!(
        Shape::new(Mode::Cluster, 3, vec![1, 1]).expect_err("a list too few"),
        E::ListCount { lists: 2, .. }
    ));
    assert_eq!(
        Shape::new(Mode::Pitchfork, 2, vec![1, 0]).expect_err("an empty list"),
        E::EmptyList { index: 2 }
    );
}

proptest! {
    /// The count of combos is the total, and every assignment is in range.
    #[test]
    fn the_total_is_the_number_of_combos(
        mode in prop_oneof![Just(Mode::Sniper), Just(Mode::Pitchfork), Just(Mode::Cluster)],
        positions in 1usize..4,
        lens in proptest::collection::vec(1usize..5, 1..4),
    ) {
        let lens = if mode == Mode::Sniper { vec![lens[0]] } else if lens.len() == positions { lens } else { vec![lens[0]] };
        let s = Shape::new(mode, positions, lens.clone()).expect("a shape");
        let all: Vec<_> = s.combos().collect();
        prop_assert_eq!(all.len() as u64, s.total());
        for combo in &all {
            for a in combo {
                prop_assert!(a.position < positions);
                prop_assert!(a.item < lens[a.list]);
            }
        }
    }
}

fn response(status: u16, headers: &[(&str, &str)]) -> Response {
    Response {
        line: Some(StatusLine {
            version: HttpVersion::Http11,
            status,
            reason: "R".into(),
        }),
        headers: headers.iter().copied().collect(),
        body: None,
        trailers: None,
        raw_head: WireBytes::default(),
        anomalies: vec![],
        timing: Timing::starting(datetime!(2026-11-22 10:00 UTC)),
    }
}

#[test]
fn a_match_rule_reads_the_response_and_refuses_request_terms() {
    let rule = MatchRule::parse("status:200 res.body:admin").expect("a rule");
    assert!(rule.matches(&response(200, &[]), b"hello admin", true));
    assert!(!rule.matches(&response(200, &[]), b"hello user", true));
    assert!(!rule.matches(&response(404, &[]), b"admin", true));
    assert!(MatchRule::parse("method:POST").is_err());
    assert!(MatchRule::parse("url:/admin").is_err());
    assert!(MatchRule::parse("").is_err());
}

#[test]
fn extract_rules_take_a_capture_group_or_a_json_value() {
    let token = ExtractRule::parse(r#"token=regex:"csrf":"([a-z0-9]+)""#).expect("a rule");
    assert_eq!(token.name(), "token");
    assert_eq!(
        token.apply(br#"{"csrf":"ab12cd","x":1}"#).as_deref(),
        Some("ab12cd")
    );
    assert_eq!(token.apply(b"nothing here"), None);
    // No group: the whole match.
    let whole = ExtractRule::parse("n=regex:[0-9]+").expect("a rule");
    assert_eq!(whole.apply(b"id 4821 end").as_deref(), Some("4821"));
    let id = ExtractRule::parse("id=json:user.id").expect("a rule");
    assert_eq!(id.apply(br#"{"user":{"id":42}}"#).as_deref(), Some("42"));
    let name = ExtractRule::parse("name=json:$.items[1].name").expect("a rule");
    assert_eq!(
        name.apply(br#"{"items":[{"name":"a"},{"name":"b\"c"}]}"#)
            .as_deref(),
        Some("b\"c")
    );
    assert_eq!(id.apply(br#"{"user":{}}"#), None);
    assert_eq!(id.apply(b"not json"), None);
}

#[test]
fn a_bad_extract_rule_is_refused_with_the_reason() {
    for bad in [
        "no-equals",
        "x=other:abc",
        "x=regex:",
        "=regex:a",
        "bad name=regex:a",
        "x=regex:(",
        "x=json:a[",
    ] {
        assert!(ExtractRule::parse(bad).is_err(), "{bad}");
    }
    let long = format!("x=regex:{}", "a".repeat(MAX_PATTERN_LEN + 1));
    assert!(ExtractRule::parse(&long).is_err());
    let many: Vec<String> = (0..=MAX_EXTRACTS)
        .map(|i| format!("n{i}=regex:a"))
        .collect();
    assert_eq!(
        ExtractRule::parse_all(&many).expect_err("too many"),
        ExtractError::Many
    );
    assert_eq!(
        ExtractRule::parse_all(["a=regex:x", "a=regex:y"]).expect_err("a name twice"),
        ExtractError::Many
    );
}

#[test]
fn a_hostile_body_is_bounded_and_never_panics() {
    let rule = ExtractRule::parse("v=regex:(a+)+b").expect("a rule");
    // Linear-time regex: a long run with no `b` ends at once (no
    // backtracking blow-up).
    let body = vec![b'a'; 2 * MAX_EXTRACT_SCAN];
    assert_eq!(rule.apply(&body), None);
    // A value is cut to the limit on a character boundary.
    let big = ExtractRule::parse("v=regex:x+").expect("a rule");
    let mut text = "x".repeat(MAX_EXTRACT_VALUE * 4);
    text.push('é');
    assert_eq!(
        big.apply(text.as_bytes()).map(|v| v.len()),
        Some(MAX_EXTRACT_VALUE)
    );
    let wide = ExtractRule::parse("v=regex:é+").expect("a rule");
    let accents = "é".repeat(MAX_EXTRACT_VALUE);
    let got = wide.apply(accents.as_bytes()).expect("a value");
    assert!(got.len() <= MAX_EXTRACT_VALUE && got.chars().all(|c| c == 'é'));
    // Bytes that are not UTF-8 are replaced, not refused.
    assert!(big.apply(&[b'x', 0xff, 0xfe, b'x']).is_some());
    // A deep JSON document is refused by the path walker, not a panic.
    let id = ExtractRule::parse("id=json:a").expect("a rule");
    let deep = format!("{}{}", "[".repeat(10_000), "]".repeat(10_000));
    assert_eq!(id.apply(deep.as_bytes()), None);
}
