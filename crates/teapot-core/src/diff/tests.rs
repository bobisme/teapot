//! Tests for the flow diff: the acceptance criteria of bn-xdq, the header and
//! text rules, and the bounds on hostile input (counted in steps, never in
//! wall time).

#![allow(
    clippy::float_cmp,
    clippy::many_single_char_names,
    reason = "similarity 1.0 and 0.0 are exact by definition; short names are fine in tests"
)]

use std::io::Write as _;

use proptest::prelude::*;
use time::macros::datetime;

use super::*;
use crate::flow::{
    Annotations, Completeness, ConnectionFacts, Delivery, FlowId, FlowState, HttpVersion, Origin,
    Provenance,
};

fn timing(ms: i64) -> Timing {
    let at = datetime!(2026-11-19 10:00:00 UTC);
    Timing {
        start: at,
        headers_done: Some(at + time::Duration::milliseconds(ms)),
        body_done: Some(at + time::Duration::milliseconds(ms)),
    }
}

fn body(bytes: &[u8]) -> Option<Body> {
    Some(Body::complete_bytes(bytes.to_vec()))
}

fn flow_with(
    request_body: Option<Body>,
    status: u16,
    headers: &[(&str, &str)],
    response_body: Option<Body>,
) -> Flow {
    let request = Request {
        line: Some(RequestLine {
            method: "POST".into(),
            target: "/v1/orders".into(),
            version: HttpVersion::Http11,
        }),
        headers: std::iter::once(("Host", "api.example.com")).collect(),
        body: request_body,
        trailers: None,
        raw_head: WireBytes::default(),
        anomalies: vec![],
        timing: Timing::starting(datetime!(2026-11-19 10:00:00 UTC)),
    };
    let response = Response {
        line: Some(StatusLine {
            version: HttpVersion::Http11,
            status,
            reason: "OK".into(),
        }),
        headers: headers.iter().copied().collect(),
        body: response_body,
        trailers: None,
        raw_head: WireBytes::default(),
        anomalies: vec![],
        timing: timing(83),
    };
    Flow {
        http_version: None,
        h2_stream: None,
        id: FlowId(1),
        state: FlowState::Complete,
        origin: Origin::Proxy,
        parent: None,
        provenance: Provenance::Originated,
        destination: None,
        connection: ConnectionFacts::default(),
        request,
        request_sent: None,
        response: Some(response),
        response_sent: None,
        tunnel: None,
        websocket: None,
        error: None,
        annotations: Annotations::default(),
    }
}

fn json_flow(text: &str) -> Flow {
    flow_with(
        None,
        200,
        &[("Content-Type", "application/json")],
        body(text.as_bytes()),
    )
}

fn diff(a: &Flow, b: &Flow) -> FlowDiff {
    diff_flows(a, b, &NoStore, &DiffOptions::default())
}

fn response_body_diff(d: &FlowDiff) -> &BodyDiff {
    &d.response.diff.as_ref().expect("both responses").body
}

fn json_changes(d: &FlowDiff) -> &[JsonChange] {
    match &response_body_diff(d).detail {
        BodyDetail::Json(j) => &j.changes,
        other => panic!("not a JSON diff: {other:?}"),
    }
}

fn incomplete(mut flow: Flow, completeness: Completeness) -> Flow {
    if let Some(b) = flow.response.as_mut().and_then(|r| r.body.as_mut()) {
        b.completeness = completeness;
        b.observed_len = None;
    }
    flow
}

/// `n` items `<prefix><i><sep>`; those where `changed(i)` start with `changed `
/// instead of the prefix.
fn numbered(prefix: &str, n: usize, sep: &str, changed: impl Fn(usize) -> bool) -> String {
    use std::fmt::Write as _;
    let mut out = String::new();
    for i in 0..n {
        let prefix = if changed(i) { "changed " } else { prefix };
        let _ = write!(out, "{prefix}{i}{sep}");
    }
    out
}

// ---- Acceptance criteria -----------------------------------------------------

/// Plan 7.3: a replay that changed one value of the JSON body.
#[test]
fn the_73_example_summary() {
    let items: Vec<String> = (0..30)
        .map(|i| format!(r#"{{"sku":"item{i}","qty":{i}}}"#))
        .collect();
    let original = format!(
        r#"{{"order":"A-1001","status":"failed","items":[{}]}}"#,
        items.join(",")
    );
    let replayed = original.replace(r#""qty":7"#, r#""qty":-1"#);
    let a = json_flow(&original);
    let mut b = json_flow(&replayed);
    b.response.as_mut().expect("response").timing = timing(91);
    let d = diff(&a, &b);
    assert_eq!(d.summary.status, Change::Same);
    assert!(
        d.summary
            .body_similarity
            .is_some_and(|s| (0.9..1.0).contains(&s)),
        "{:?}",
        d.summary.body_similarity
    );
    assert_eq!(d.summary.body, Equality::Different);
    assert_eq!(
        d.summary.time_ms,
        Pair {
            a: Some(83),
            b: Some(91)
        }
    );
    assert_eq!(d.summary.response_length.a, Some(original.len() as u64));
    let json = serde_json::to_value(&d.summary).expect("serialize");
    assert_eq!(json["status"], "same");
    assert!(json["body_similarity"].as_f64().is_some_and(|s| s < 1.0));
    assert_eq!(json["identical"], false);
    assert_eq!(json_changes(&d)[0].path, "$.items[7].qty");
}

#[test]
fn status_code_change_is_reported() {
    let a = flow_with(None, 200, &[], body(b"x"));
    let b = flow_with(None, 500, &[], body(b"x"));
    let d = diff(&a, &b);
    assert_eq!(d.summary.status, Change::Changed);
    assert_eq!(
        d.summary.status_code,
        Pair {
            a: Some(200),
            b: Some(500)
        }
    );
    let fields: Vec<_> = d
        .response
        .diff
        .as_ref()
        .expect("both")
        .start_line
        .iter()
        .map(|c| c.field.as_str())
        .collect();
    assert_eq!(fields, ["status"]);
}

#[test]
fn json_key_order_and_whitespace_do_not_matter() {
    let a = json_flow(r#"{"a":1,"b":{"x":[1,2],"y":null}}"#);
    let b = json_flow("{ \"b\" : {\"y\":null, \"x\":[1,2]},\n \"a\":1 }");
    let d = diff(&a, &b);
    let body = response_body_diff(&d);
    assert_eq!(body.mode, CompareMode::Json);
    assert_eq!(body.equality, Equality::Equal);
    assert_eq!(body.similarity, 1.0);
    assert!(d.is_empty());
    assert!(d.summary.identical);
}

#[test]
fn one_json_value_reports_its_path() {
    let a = json_flow(r#"{"user":{"id":7,"tags":["a","b"]},"n":1}"#);
    let b = json_flow(r#"{"n":1,"user":{"tags":["a","c"],"id":7}}"#);
    let d = diff(&a, &b);
    assert_eq!(
        json_changes(&d),
        [JsonChange {
            path: "$.user.tags[1]".into(),
            kind: JsonChangeKind::Changed,
            before: Some("\"b\"".into()),
            after: Some("\"c\"".into()),
        }]
    );
    assert_eq!(response_body_diff(&d).equality, Equality::Different);
}

#[test]
fn json_added_removed_and_type_changes() {
    let a = json_flow(r#"{"gone":1,"same":[1,2,3],"t":"x","odd key":true}"#);
    let b = json_flow(r#"{"new":{"deep":[1]},"same":[1,2],"t":5,"odd key":false}"#);
    let d = diff(&a, &b);
    let got: Vec<_> = json_changes(&d)
        .iter()
        .map(|c| (c.path.as_str(), c.kind))
        .collect();
    assert_eq!(
        got,
        [
            ("$.gone", JsonChangeKind::Removed),
            ("$[\"odd key\"]", JsonChangeKind::Changed),
            ("$.same[2]", JsonChangeKind::Removed),
            ("$.t", JsonChangeKind::Changed),
            ("$.new", JsonChangeKind::Added),
        ]
    );
}

#[test]
fn a_truncated_or_interrupted_body_is_never_the_same() {
    for completeness in [
        Completeness::Truncated,
        Completeness::Interrupted,
        // bn-2xer: a body still arriving.
        Completeness::Partial,
    ] {
        let whole = json_flow(r#"{"a":1,"b":2}"#);
        let cut = incomplete(json_flow(r#"{"a":1,"b":2}"#), completeness);
        // The same bytes on both sides: cannot be called equal.
        let d = diff(&whole, &cut);
        let body = response_body_diff(&d);
        assert_eq!(body.equality, Equality::Undetermined, "{completeness:?}");
        assert!(!d.summary.identical);
        let reason = match completeness {
            Completeness::Truncated => IncompleteReason::Truncated,
            Completeness::Partial => IncompleteReason::Partial,
            _ => IncompleteReason::Interrupted,
        };
        assert_eq!(
            d.summary.incomplete,
            [IncompleteBody {
                message: MessageKind::Response,
                side: Side::B,
                reason
            }]
        );
        // Truncated on both sides, identical: still not the same, and says both.
        let d = diff(&cut, &cut);
        assert_eq!(response_body_diff(&d).equality, Equality::Undetermined);
        assert!(!d.summary.identical);
        assert_eq!(d.summary.incomplete.len(), 2);
        // A prefix of a longer body: undetermined, not different.
        let prefix = incomplete(json_flow(r#"{"a":1,"b""#), completeness);
        let longer = json_flow(r#"{"a":1,"b":2,"c":3}"#);
        let d = diff(&prefix, &longer);
        assert_eq!(response_body_diff(&d).equality, Equality::Undetermined);
        // Bytes that disagree where both have bytes: different, with the incompleteness still reported.
        let other = json_flow(r#"{"a":9,"b":2}"#);
        let d = diff(&cut, &other);
        assert_eq!(response_body_diff(&d).equality, Equality::Different);
        assert_eq!(d.summary.incomplete.len(), 1);
        // A whole body that is shorter than the cut one has differs.
        let shorter = json_flow(r#"{"a":1"#);
        let d = diff(&shorter, &cut);
        assert_eq!(response_body_diff(&d).equality, Equality::Different);
    }
}

#[test]
fn a_request_body_that_is_truncated_is_named_as_the_request() {
    let mut a = json_flow("{}");
    a.request.body = body(b"hello");
    let mut b = a.clone();
    if let Some(x) = b.request.body.as_mut() {
        x.completeness = Completeness::Truncated;
    }
    let d = diff(&a, &b);
    assert_eq!(d.summary.incomplete.len(), 1);
    assert_eq!(d.summary.incomplete[0].message, MessageKind::Request);
    assert!(!d.summary.identical);
}

#[test]
fn a_gzip_stream_cut_short_is_not_the_same() {
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    encoder
        .write_all(&b"hello world ".repeat(200))
        .expect("write");
    let gz = encoder.finish().expect("finish");
    let headers = [("Content-Encoding", "gzip"), ("Content-Type", "text/plain")];
    let whole = flow_with(None, 200, &headers, body(&gz));
    let cut = flow_with(
        None,
        200,
        &headers,
        body(gz.get(..gz.len() - 12).expect("len")),
    );
    let d = diff(&whole, &cut);
    let b = response_body_diff(&d);
    assert_eq!(b.equality, Equality::Undetermined);
    assert!(
        b.incomplete
            .iter()
            .any(|i| i.side == Side::B && i.reason == IncompleteReason::DecodeMalformed)
    );
    assert!(!d.summary.identical);
    // Same compressed bytes: equal without decoding.
    let d = diff(&whole, &whole.clone());
    assert_eq!(response_body_diff(&d).mode, CompareMode::Identical);
    assert!(d.summary.identical);
}

#[test]
fn compressed_and_plain_bodies_compare_on_decoded_content() {
    let text = b"line one\nline two\n";
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    encoder.write_all(text).expect("write");
    let gz = encoder.finish().expect("finish");
    let a = flow_with(None, 200, &[("Content-Encoding", "gzip")], body(&gz));
    let b = flow_with(None, 200, &[], body(text));
    let d = diff(&a, &b);
    assert_eq!(response_body_diff(&d).equality, Equality::Equal);
    assert_eq!(
        d.response
            .diff
            .as_ref()
            .expect("both")
            .headers
            .removed
            .len(),
        1
    );
    assert!(!d.is_empty());
}

// ---- Properties --------------------------------------------------------------

fn arb_bytes() -> impl Strategy<Value = Vec<u8>> {
    prop_oneof![
        proptest::collection::vec(any::<u8>(), 0..200),
        "[a-z \\n{}\":,0-9\\[\\]]{0,200}".prop_map(String::into_bytes),
        Just(Vec::new()),
    ]
}

fn arb_header() -> impl Strategy<Value = (String, String)> {
    (
        prop_oneof![
            Just("Content-Type".to_owned()),
            Just("content-encoding".to_owned()),
            Just("X-A".to_owned()),
            "[A-Za-z-]{1,8}",
        ],
        prop_oneof![
            Just("application/json".to_owned()),
            Just("text/plain".to_owned()),
            Just("gzip".to_owned()),
            Just("br, gzip".to_owned()),
            "[ -~]{0,10}",
        ],
    )
}

fn arb_flow() -> impl Strategy<Value = Flow> {
    (
        proptest::option::of(arb_bytes()),
        proptest::option::of(arb_bytes()),
        proptest::collection::vec(arb_header(), 0..6),
        100u16..600,
    )
        .prop_map(|(req, resp, headers, status)| {
            let headers: Vec<(&str, &str)> = headers
                .iter()
                .map(|(n, v)| (n.as_str(), v.as_str()))
                .collect();
            flow_with(
                req.map(Body::complete_bytes),
                status,
                &headers,
                resp.map(Body::complete_bytes),
            )
        })
}

proptest! {
    /// Acceptance: a flow diffed with itself is empty and its similarity is 1.0.
    /// (Garbage Content-Encoding values make some bodies "not whole after
    /// decoding"; those are covered below. Here the stored bytes are the same,
    /// so the fast path or the decoded comparison must agree.)
    #[test]
    fn self_diff_is_empty_with_similarity_one(flow in arb_flow()) {
        let d = diff(&flow, &flow.clone());
        prop_assert!(d.is_empty(), "{d:?}");
        prop_assert_eq!(d.summary.body_similarity, Some(1.0));
        prop_assert_eq!(d.summary.status, Change::Same);
        prop_assert!(d.request.body.similarity == 1.0);
        prop_assert!(d.request.start_line.is_empty());
        // Whole and decodable bodies are `identical`; otherwise the diff must
        // say what it could not judge rather than claim equality.
        prop_assert!(d.summary.identical || !d.summary.incomplete.is_empty(), "{d:?}");
    }

    /// The same, with bodies that are plainly whole (no content coding).
    #[test]
    fn self_diff_of_plain_flows_is_identical(req in arb_bytes(), resp in arb_bytes()) {
        let flow = flow_with(Some(Body::complete_bytes(req)), 200, &[], Some(Body::complete_bytes(resp)));
        let d = diff(&flow, &flow.clone());
        prop_assert!(d.is_empty());
        prop_assert!(d.summary.identical);
        prop_assert_eq!(d.summary.body_similarity, Some(1.0));
        prop_assert!(d.summary.incomplete.is_empty());
    }

    /// Incomplete bodies are never `Equal`, whatever the other side holds.
    #[test]
    fn incomplete_is_never_equal(a in arb_bytes(), b in arb_bytes(), cut_a: bool, cut_b: bool) {
        prop_assume!(cut_a || cut_b);
        let mut x = Body::complete_bytes(a);
        let mut y = Body::complete_bytes(b);
        if cut_a { x.completeness = Completeness::Truncated; }
        if cut_b { y.completeness = Completeness::Interrupted; }
        let h = Headers::new();
        let d = diff_bodies((&h, Some(&x)), (&h, Some(&y)), &NoStore, &DiffLimits::default());
        prop_assert_ne!(d.equality, Equality::Equal);
    }

    /// Equality is symmetric, and similarity stays in range and is 1.0 only
    /// for equal decoded content.
    #[test]
    fn equality_is_symmetric_and_similarity_is_in_range(a in arb_flow(), b in arb_flow()) {
        let ab = diff(&a, &b);
        let ba = diff(&b, &a);
        prop_assert_eq!(ab.summary.body, ba.summary.body);
        prop_assert_eq!(ab.request.body.equality, ba.request.body.equality);
        for d in [&ab, &ba] {
            let similarity = d.summary.body_similarity.expect("both bodies are there");
            prop_assert!((0.0..=1.0).contains(&similarity));
            if d.summary.body == Equality::Different {
                prop_assert!(similarity <= similarity::MAX_WHEN_DIFFERENT
                    || response_body_diff(d).similarity_basis == SimilarityBasis::Identical,
                    "{d:?}");
            }
        }
        let of = |d: &FlowDiff| d.summary.body_similarity.expect("both bodies are there");
        prop_assert!((of(&ab) - of(&ba)).abs() < 1e-9);
    }

    /// No panic, and the work stays inside the documented bound, on arbitrary
    /// bytes with arbitrary content types and codings.
    #[test]
    fn hostile_bodies_stay_in_bounds(a in arb_bytes(), b in arb_bytes(), ha in arb_header(), hb in arb_header()) {
        let limits = DiffLimits::default();
        let (ha, hb): (Headers, Headers) = (
            std::iter::once((ha.0.as_str(), ha.1.as_str())).collect(),
            std::iter::once((hb.0.as_str(), hb.1.as_str())).collect(),
        );
        let (x, y) = (Body::complete_bytes(a), Body::complete_bytes(b));
        let d = diff_bodies((&ha, Some(&x)), (&hb, Some(&y)), &NoStore, &limits);
        prop_assert!(d.steps <= limits.step_bound(x.captured_len + y.captured_len));
    }
}

/// A shortest edit script: removed + added equals `|a| + |b| - 2 * LCS`.
fn lcs(a: &[&str], b: &[&str]) -> usize {
    let mut table = vec![vec![0usize; b.len() + 1]; a.len() + 1];
    for i in 0..a.len() {
        for j in 0..b.len() {
            table[i + 1][j + 1] = if a[i] == b[j] {
                table[i][j] + 1
            } else {
                table[i][j + 1].max(table[i + 1][j])
            };
        }
    }
    table[a.len()][b.len()]
}

fn lines_of(text: &str) -> Vec<&str> {
    text.split_inclusive('\n').collect()
}

proptest! {
    /// The line diff is a shortest script (checked against an LCS oracle),
    /// and applying its hunks to `a` gives `b`.
    #[test]
    fn line_diff_is_minimal_and_replays(
        a in proptest::collection::vec("[abc]\n", 0..14),
        b in proptest::collection::vec("[abc]\n", 0..14),
    ) {
        let (ta, tb) = (a.concat(), b.concat());
        let mut budget = Budget::new(u64::MAX);
        let d = text::diff_text(&ta, &tb, &DiffLimits::default(), &mut budget);
        prop_assert!(d.aligned);
        let (la, lb) = (lines_of(&ta), lines_of(&tb));
        let minimal = la.len() + lb.len() - 2 * lcs(&la, &lb);
        prop_assert_eq!(d.lines_removed + d.lines_added, minimal as u64);
        prop_assert_eq!(d.is_empty(), ta == tb);
        // Replay the hunks.
        let mut rebuilt: Vec<String> = Vec::new();
        let mut at = 0usize;
        for h in &d.hunks {
            let start = usize::try_from(h.a_start - 1).expect("small");
            rebuilt.extend(la[at..start].iter().map(|s| (*s).to_owned()));
            rebuilt.extend(h.added.iter().map(|s| format!("{s}\n")));
            at = start + usize::try_from(h.a_count).expect("small");
        }
        rebuilt.extend(la[at..].iter().map(|s| (*s).to_owned()));
        prop_assert_eq!(rebuilt.concat(), tb);
    }
}

// ---- Headers -----------------------------------------------------------------

fn headers(pairs: &[(&str, &str)]) -> Headers {
    pairs.iter().copied().collect()
}

fn names(lines: &[HeaderLine]) -> Vec<String> {
    lines
        .iter()
        .map(|l| {
            format!(
                "{}={}",
                String::from_utf8_lossy(l.name.as_bytes()),
                String::from_utf8_lossy(l.value.as_bytes())
            )
        })
        .collect()
}

#[test]
fn headers_added_removed_changed_by_lowercase_name() {
    let a = headers(&[
        ("Host", "x"),
        ("X-Old", "1"),
        ("Set-Cookie", "a=1"),
        ("Set-Cookie", "b=2"),
        ("ETag", "\"1\""),
    ]);
    let b = headers(&[
        ("host", "x"),
        ("X-New", "2"),
        ("Set-Cookie", "b=2"),
        ("Set-Cookie", "c=3"),
        ("etag", "\"2\""),
    ]);
    let d = diff_headers(&a, &b, false);
    assert_eq!(names(&d.removed), ["X-Old=1"]);
    assert_eq!(names(&d.added), ["X-New=2"]);
    let changed: Vec<_> = d
        .changed
        .iter()
        .map(|c| {
            (
                String::from_utf8_lossy(c.name.as_bytes()).into_owned(),
                c.before
                    .iter()
                    .map(|v| String::from_utf8_lossy(v.as_bytes()).into_owned())
                    .collect::<Vec<_>>(),
                c.after
                    .iter()
                    .map(|v| String::from_utf8_lossy(v.as_bytes()).into_owned())
                    .collect::<Vec<_>>(),
            )
        })
        .collect();
    assert_eq!(
        changed,
        [
            (
                "ETag".to_owned(),
                vec!["\"1\"".to_owned()],
                vec!["\"2\"".to_owned()]
            ),
            (
                "Set-Cookie".to_owned(),
                vec!["a=1".to_owned()],
                vec!["c=3".to_owned()]
            ),
        ]
    );
    assert_eq!(d.order_changed, None);
}

#[test]
fn a_duplicate_header_is_a_multiset_member() {
    let one = headers(&[("X", "1")]);
    let two = headers(&[("X", "1"), ("x", "1")]);
    let d = diff_headers(&one, &two, false);
    assert_eq!(names(&d.added), ["X=1"]);
    assert!(d.removed.is_empty() && d.changed.is_empty());
}

#[test]
fn order_is_reported_only_when_asked() {
    let a = headers(&[("A", "1"), ("B", "2"), ("C", "3")]);
    let b = headers(&[("C", "3"), ("a", "1"), ("B", "2")]);
    assert!(diff_headers(&a, &b, false).is_empty());
    let d = diff_headers(&a, &b, true);
    assert_eq!(d.order_changed, Some(true));
    assert!(!d.is_empty());
    assert!(d.added.is_empty() && d.removed.is_empty() && d.changed.is_empty());
    let same = diff_headers(&a, &headers(&[("a", "1"), ("b", "2"), ("c", "3")]), true);
    assert_eq!(same.order_changed, Some(false));
    assert!(same.is_empty());
    // A missing header is not an order change.
    let missing = diff_headers(&a, &headers(&[("A", "1"), ("C", "3")]), true);
    assert_eq!(missing.order_changed, Some(false));
}

#[test]
fn start_line_fields_and_trailers() {
    let a = json_flow("{}");
    let mut b = a.clone();
    {
        let line = b.request.line.as_mut().expect("line");
        line.method = "PUT".into();
        line.target = "/v2".into();
    }
    b.response.as_mut().expect("response").trailers = Some(headers(&[("X-Sum", "1")]));
    let d = diff(&a, &b);
    let fields: Vec<_> = d
        .request
        .start_line
        .iter()
        .map(|c| c.field.as_str())
        .collect();
    assert_eq!(fields, ["method", "target"]);
    assert_eq!(
        d.response.diff.as_ref().expect("both").trailers.added.len(),
        1
    );
    // A request line that did not parse compares as empty fields.
    let mut c = a.clone();
    c.request.line = None;
    assert_eq!(diff(&a, &c).request.start_line.len(), 3);
}

#[test]
fn a_missing_response_is_reported() {
    let a = json_flow("{}");
    let mut b = a.clone();
    b.response = None;
    let d = diff(&a, &b);
    assert_eq!(d.response.presence, Presence::OnlyA);
    assert_eq!(d.summary.status, Change::Changed);
    assert_eq!(d.summary.body_similarity, Some(0.0));
    assert!(!d.is_empty());
    let mut c = a;
    c.response = None;
    let d = diff(&c, &b);
    assert_eq!(d.response.presence, Presence::Neither);
    assert!(d.is_empty() && d.summary.identical);
}

// ---- Bodies by kind and by store ---------------------------------------------

#[test]
fn text_bodies_diff_by_line() {
    let a = flow_with(
        None,
        200,
        &[("Content-Type", "text/plain")],
        body(b"one\ntwo\nthree\n"),
    );
    let b = flow_with(
        None,
        200,
        &[("Content-Type", "text/plain")],
        body(b"one\n2\nthree\nfour\n"),
    );
    let d = diff(&a, &b);
    let BodyDetail::Text(t) = &response_body_diff(&d).detail else {
        panic!("not text");
    };
    assert!(t.aligned);
    assert_eq!((t.lines_removed, t.lines_added), (1, 2));
    assert_eq!(t.hunks.len(), 2);
    assert_eq!(t.hunks[0].removed, ["two"]);
    assert_eq!(t.hunks[0].added, ["2"]);
    assert_eq!((t.hunks[0].a_start, t.hunks[0].b_start), (2, 2));
    assert_eq!(t.hunks[1].added, ["four"]);
    assert!(response_body_diff(&d).similarity < 1.0);
}

#[test]
fn binary_bodies_compare_by_length_and_hash() {
    let a = flow_with(
        None,
        200,
        &[("Content-Type", "application/octet-stream")],
        body(&[0, 1, 2, 255, 0]),
    );
    let b = flow_with(
        None,
        200,
        &[("Content-Type", "application/octet-stream")],
        body(&[0, 1, 2, 254, 0]),
    );
    let d = diff(&a, &b);
    let body = response_body_diff(&d);
    assert_eq!(body.mode, CompareMode::Binary);
    assert_eq!(body.equality, Equality::Different);
    assert_eq!(body.similarity, 0.0);
    assert_ne!(body.a.hash, body.b.hash);
    assert!(
        body.a
            .hash
            .as_deref()
            .is_some_and(|h| h.starts_with("fnv1a64:"))
    );
    assert_eq!(body.a.decoded_len, Some(5));
}

#[test]
fn similarity_definition() {
    let mut budget = Budget::new(u64::MAX);
    let mut s = |a: &str, b: &str| similarity::token_similarity(a, b, 1000, &mut budget).value;
    assert_eq!(s("a b c", "a b c"), 1.0);
    assert_eq!(
        s("a b c d", "d c b a"),
        0.9999,
        "order is ignored but texts differ"
    );
    assert_eq!(s("a b", "c d"), 0.0);
    // 2 * 3 / (4 + 4)
    assert_eq!(s("a b c d", "a b c e"), 0.75);
    // Multiset: a repeated token counts each time.
    assert_eq!(s("a a", "a"), 0.6667);
    assert_eq!(s("{}", "[]"), 0.0);
    assert_eq!(s("", ""), 1.0);
}

#[test]
fn bodies_in_the_store_are_resolved_or_reported_unavailable() {
    let bytes = b"hello world".to_vec();
    let hash = BodyHash([7; 32]);
    let mut stored = Body::complete_bytes(bytes.clone());
    stored.content = crate::flow::BodyRef::Hash(hash);
    let h = Headers::new();
    let inline = Body::complete_bytes(bytes.clone());
    let resolver = |wanted: &BodyHash| (*wanted == hash).then(|| bytes.clone());
    let d = diff_bodies(
        (&h, Some(&stored)),
        (&h, Some(&inline)),
        &resolver,
        &DiffLimits::default(),
    );
    assert_eq!(d.equality, Equality::Equal);
    let d = diff_bodies(
        (&h, Some(&stored)),
        (&h, Some(&inline)),
        &NoStore,
        &DiffLimits::default(),
    );
    assert_eq!(d.equality, Equality::Undetermined);
    assert_eq!(d.mode, CompareMode::Unavailable);
    assert_eq!(
        d.incomplete,
        [Incomplete {
            side: Side::A,
            reason: IncompleteReason::Unavailable
        }]
    );
}

// ---- Hostile input: bounds, in steps -----------------------------------------

/// Over the decode cap: compared by length and hash, nothing decoded or
/// scanned. Two stored hashes are compared without being fetched.
#[test]
fn oversize_bodies_compare_by_length_and_hash_only() {
    let mut limits = DiffLimits::default();
    limits.decode.max_input = 100;
    let h = Headers::new();
    let big = vec![b'x'; 101];
    let mut other = big.clone();
    other[50] = b'y';
    let (x, y) = (Body::complete_bytes(big), Body::complete_bytes(other));
    let d = diff_bodies((&h, Some(&x)), (&h, Some(&y)), &NoStore, &limits);
    assert_eq!(
        (d.mode, d.equality, d.steps),
        (CompareMode::Hashed, Equality::Different, 0)
    );
    assert_eq!(d.detail, BodyDetail::None);
    let d = diff_bodies((&h, Some(&x)), (&h, Some(&x.clone())), &NoStore, &limits);
    assert_eq!((d.mode, d.equality), (CompareMode::Hashed, Equality::Equal));
    // Different lengths need no content at all.
    let mut hashed = Body::complete_bytes(Vec::new());
    hashed.content = crate::flow::BodyRef::Hash(BodyHash([1; 32]));
    hashed.captured_len = 5000;
    let mut hashed2 = hashed.clone();
    hashed2.captured_len = 6000;
    let panicking = |_: &BodyHash| -> Option<Vec<u8>> { panic!("must not fetch") };
    let d = diff_bodies(
        (&h, Some(&hashed)),
        (&h, Some(&hashed2)),
        &panicking,
        &limits,
    );
    assert_eq!(d.equality, Equality::Different);
    // Equal store hashes: equal, still without fetching.
    let d = diff_bodies(
        (&h, Some(&hashed)),
        (&h, Some(&hashed.clone())),
        &panicking,
        &limits,
    );
    assert_eq!((d.equality, d.mode), (Equality::Equal, CompareMode::Hashed));
    // A truncated oversize body is never equal.
    let mut cut = hashed.clone();
    cut.completeness = Completeness::Truncated;
    cut.delivery = Delivery::Buffered;
    let d = diff_bodies((&h, Some(&hashed)), (&h, Some(&cut)), &panicking, &limits);
    assert_eq!(d.equality, Equality::Undetermined);
}

/// bn-92d4e (review cr-1dvpeu, th-17ge38): over the decode cap the stored
/// bytes say nothing of the content of two bodies whose codings differ, the
/// same bytes or not, held or by hash.
#[test]
fn oversize_bodies_of_different_codings_are_undetermined() {
    let mut limits = DiffLimits::default();
    limits.decode.max_input = 100;
    let coded = |values: &[&str]| -> Headers {
        (values.iter())
            .map(|v| ("Content-Encoding", v.as_bytes()))
            .collect()
    };
    let held = Body::complete_bytes(vec![b'x'; 101]);
    let longer = Body::complete_bytes(vec![b'x'; 102]);
    let mut hashed = Body::complete_bytes(Vec::new());
    hashed.content = crate::flow::BodyRef::Hash(BodyHash([1; 32]));
    hashed.captured_len = 5000;
    let gzip = coded(&["gzip"]);
    for (a, b) in [(&held, &held), (&hashed, &hashed), (&held, &longer)] {
        for other in [coded(&[]), coded(&["br"]), coded(&["gzip", "gzip"])] {
            let d = diff_bodies((&gzip, Some(a)), (&other, Some(b)), &NoStore, &limits);
            assert_eq!(d.equality, Equality::Undetermined, "{other:?}");
            assert_eq!(d.similarity_basis, SimilarityBasis::NotComputed);
        }
    }
    let d = diff_bodies(
        (&gzip, Some(&hashed)),
        (&gzip, Some(&hashed)),
        &NoStore,
        &limits,
    );
    assert_eq!(d.equality, Equality::Equal);
    // Nothing is not a large body, whatever the codings.
    let none = Headers::new();
    let d = diff_bodies((&gzip, Some(&hashed)), (&none, None), &NoStore, &limits);
    assert_eq!(d.equality, Equality::Different);
}

/// Two texts with no line in common: the worst case for the line search. The
/// work stops at the step limit and the result says it did not align.
#[test]
fn adversarial_text_stays_within_the_step_bound() {
    let limits = DiffLimits {
        max_steps: 200_000,
        max_edit_distance: 300,
        max_lines: 5000,
        ..DiffLimits::default()
    };
    let a = numbered("a", 4000, "\n", |_| false);
    let b = numbered("b", 4000, "\n", |_| false);
    let (x, y) = (
        Body::complete_bytes(a.into_bytes()),
        Body::complete_bytes(b.into_bytes()),
    );
    let h: Headers = std::iter::once(("Content-Type", "text/plain")).collect();
    let d = diff_bodies((&h, Some(&x)), (&h, Some(&y)), &NoStore, &limits);
    assert_eq!(d.equality, Equality::Different);
    let BodyDetail::Text(t) = &d.detail else {
        panic!("not text")
    };
    assert!(!t.aligned);
    assert_eq!((t.lines_removed, t.lines_added), (4000, 4000));
    assert!(t.hunks[0].removed.len() + t.hunks[0].added.len() <= limits.max_output_lines);
    assert!(t.truncated);
    assert!(
        d.steps <= limits.step_bound(x.captured_len + y.captured_len),
        "{}",
        d.steps
    );
    // And within the search's own limit, not just the loose overall bound.
    assert!(
        d.steps <= limits.max_steps + 1 + 2 * 4000 * 2,
        "{}",
        d.steps
    );
}

/// Many lines, zigzag differences: aligned inside the limits, exact count.
#[test]
fn large_but_similar_text_aligns_within_the_bound() {
    let limits = DiffLimits::default();
    let a = numbered("line ", 50_000, "\n", |_| false);
    let b = numbered("line ", 50_000, "\n", |i| i % 1000 == 0);
    let mut budget = Budget::new(limits.max_steps);
    let t = text::diff_text(&a, &b, &limits, &mut budget);
    assert!(t.aligned);
    assert_eq!((t.lines_removed, t.lines_added), (50, 50));
    assert_eq!(t.hunks.len(), 50);
    // The search cost is proportional to lines plus edit distance squared, far below the limit.
    assert!(budget.steps < 200_000, "{}", budget.steps);
}

#[test]
fn a_huge_json_document_is_not_parsed_structurally() {
    let limits = DiffLimits {
        max_structured_bytes: 1000,
        ..DiffLimits::default()
    };
    let doc = |n: usize| format!("[{}]", vec!["1"; n].join(","));
    let h: Headers = std::iter::once(("Content-Type", "application/json")).collect();
    let (x, y) = (
        Body::complete_bytes(doc(600).into_bytes()),
        Body::complete_bytes(doc(601).into_bytes()),
    );
    let d = diff_bodies((&h, Some(&x)), (&h, Some(&y)), &NoStore, &limits);
    assert_eq!(d.mode, CompareMode::Text, "falls back to the line diff");
    assert_eq!(d.equality, Equality::Different);
}

/// A million-node document: each node visited once, changes capped.
#[test]
fn json_work_is_linear_and_the_report_is_capped() {
    let limits = DiffLimits {
        max_structured_bytes: 4 * 1024 * 1024,
        ..DiffLimits::default()
    };
    let n = 100_000usize;
    let a = format!(
        "[{}]",
        (0..n).map(|i| i.to_string()).collect::<Vec<_>>().join(",")
    );
    let b = format!(
        "[{}]",
        (0..n)
            .map(|i| (i + 1).to_string())
            .collect::<Vec<_>>()
            .join(",")
    );
    let h: Headers = std::iter::once(("Content-Type", "application/json")).collect();
    let (x, y) = (
        Body::complete_bytes(a.into_bytes()),
        Body::complete_bytes(b.into_bytes()),
    );
    let d = diff_bodies((&h, Some(&x)), (&h, Some(&y)), &NoStore, &limits);
    let BodyDetail::Json(j) = &d.detail else {
        panic!("not json")
    };
    assert_eq!(j.total_changes, n as u64);
    assert_eq!(j.changes.len(), limits.max_changes);
    assert!(j.truncated);
    // One step per node (a root and n elements, both sides share them), plus similarity tokens.
    assert!(d.steps <= 1 + n as u64 + 2 * n as u64, "{}", d.steps);
    assert!(d.steps <= limits.step_bound(x.captured_len + y.captured_len));
}

#[test]
fn deeply_nested_json_is_refused_not_recursed() {
    let depth = 200_000usize;
    let doc = format!("{}{}", "[".repeat(depth), "]".repeat(depth));
    let h: Headers = std::iter::once(("Content-Type", "application/json")).collect();
    let (x, y) = (
        Body::complete_bytes(doc.clone().into_bytes()),
        Body::complete_bytes(doc.replace("[]", "[1]").into_bytes()),
    );
    let d = diff_bodies(
        (&h, Some(&x)),
        (&h, Some(&y)),
        &NoStore,
        &DiffLimits::default(),
    );
    assert_eq!(d.mode, CompareMode::Text);
    assert_eq!(d.equality, Equality::Different);
    // The walk's own depth guard, for a value built without the parser's limit.
    let mut deep = serde_json::Value::Null;
    let mut deep2 = serde_json::Value::Bool(true);
    for _ in 0..170 {
        deep = serde_json::Value::Array(vec![deep]);
        deep2 = serde_json::Value::Array(vec![deep2]);
    }
    let mut budget = Budget::new(u64::MAX);
    let j = json::diff_json(&deep, &deep2, &DiffLimits::default(), &mut budget);
    assert!(j.truncated);
    assert!(budget.steps <= 170);
}

#[test]
fn similarity_counts_a_bounded_number_of_tokens() {
    let limits = DiffLimits {
        max_tokens: 1000,
        ..DiffLimits::default()
    };
    let a = numbered("w", 50_000, " ", |_| false);
    let b = numbered("v", 50_000, " ", |_| false);
    let h: Headers = std::iter::once(("Content-Type", "text/plain")).collect();
    let (x, y) = (
        Body::complete_bytes(a.into_bytes()),
        Body::complete_bytes(b.into_bytes()),
    );
    let d = diff_bodies((&h, Some(&x)), (&h, Some(&y)), &NoStore, &limits);
    assert_eq!(d.similarity_basis, SimilarityBasis::TokensPartial);
    assert_eq!(d.similarity, 0.0);
    assert!(d.steps <= limits.step_bound(x.captured_len + y.captured_len));
}

#[test]
fn a_gzip_bomb_is_cut_at_the_decode_limit_and_never_called_equal() {
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
    encoder.write_all(&vec![b'a'; 3_000_000]).expect("write");
    let gz = encoder.finish().expect("finish");
    let mut limits = DiffLimits::default();
    limits.decode.max_output = 100_000;
    let h: Headers = [("Content-Encoding", "gzip"), ("Content-Type", "text/plain")]
        .into_iter()
        .collect();
    let x = Body::complete_bytes(gz);
    let d = diff_bodies((&h, Some(&x)), (&h, Some(&x.clone())), &NoStore, &limits);
    // Identical stored bytes and codings: nothing is decoded at all.
    assert_eq!(d.mode, CompareMode::Identical);
    // Two different bombs: decoded to the cap, prefixes equal, verdict undetermined.
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
    encoder.write_all(&vec![b'a'; 3_000_001]).expect("write");
    let y = Body::complete_bytes(encoder.finish().expect("finish"));
    let d = diff_bodies((&h, Some(&x)), (&h, Some(&y)), &NoStore, &limits);
    assert_eq!(d.equality, Equality::Undetermined);
    assert_eq!(d.a.decoded_len, Some(100_000));
    assert!(
        d.incomplete
            .iter()
            .all(|i| i.reason == IncompleteReason::DecodeTruncated)
    );
    assert_eq!(d.incomplete.len(), 2);
}

#[test]
fn an_unknown_content_coding_compares_the_stored_bytes() {
    let h: Headers = std::iter::once(("Content-Encoding", "frobnicate")).collect();
    let (x, y) = (
        Body::complete_bytes(b"abc".to_vec()),
        Body::complete_bytes(b"abd".to_vec()),
    );
    let d = diff_bodies(
        (&h, Some(&x)),
        (&h, Some(&y)),
        &NoStore,
        &DiffLimits::default(),
    );
    assert_eq!(d.equality, Equality::Different);
    assert!(d.a.decode_note.is_some());
}

#[test]
fn many_headers_and_changes_stay_reasonable() {
    let a: Headers = (0..20_000)
        .map(|i| (format!("X-{i}"), "v".to_owned()))
        .collect();
    let b: Headers = (0..20_000)
        .map(|i| (format!("x-{}", 20_000 - i), "w".to_owned()))
        .collect();
    let d = diff_headers(&a, &b, true);
    assert_eq!(d.changed.len(), 19_999);
    assert_eq!((d.added.len(), d.removed.len()), (1, 1));
    assert_eq!(d.order_changed, Some(true));
}

/// bn-92d4e: a body that is not there though there was one, or may be, is
/// not an empty one: nothing is said of how alike the two are, on either
/// side, and `incomplete` names it.
#[test]
fn a_body_that_is_not_there_is_not_compared_as_an_empty_one() {
    let whole = json_flow("{\"a\":1}");
    let without = |state: FlowState, headers: &[(&str, &str)]| {
        let mut f = whole.clone();
        f.state = state;
        let response = f.response.as_mut().expect("response");
        response.body = None;
        response.headers = headers.iter().copied().collect();
        if state != FlowState::Complete {
            response.timing.body_done = None;
        }
        f
    };
    let length = [("Content-Length", "7")];
    for (gone, reason) in [
        (without(FlowState::Live, &[]), IncompleteReason::Partial),
        (
            without(FlowState::Interrupted, &[]),
            IncompleteReason::Interrupted,
        ),
        (
            without(FlowState::Complete, &length),
            IncompleteReason::Missing,
        ),
    ] {
        for (d, side) in [
            (diff(&whole, &gone), Side::B),
            (diff(&gone, &whole), Side::A),
        ] {
            assert_eq!(d.summary.body_similarity, None, "{reason:?}");
            assert_eq!(d.summary.body, Equality::Undetermined, "{reason:?}");
            assert!(!d.summary.identical);
            let named = IncompleteBody {
                message: MessageKind::Response,
                side,
                reason,
            };
            assert_eq!(d.summary.incomplete, [named]);
        }
        // Two of them are not called equal either.
        let both = diff(&gone, &gone);
        assert_eq!(both.summary.body, Equality::Undetermined);
        assert_eq!(both.summary.incomplete.len(), 2);
    }
    // A complete answer without a body has none.
    let empty = without(FlowState::Complete, &[]);
    assert_eq!(diff(&whole, &empty).summary.body, Equality::Different);
    assert!(diff(&empty, &empty).summary.identical);

    // An answer still to come, and a request without its body.
    let mut waits = whole.clone();
    waits.state = FlowState::Live;
    waits.response = None;
    let d = diff(&whole, &waits);
    assert_eq!(
        (d.summary.body_similarity, d.summary.body),
        (None, Equality::Undetermined)
    );
    assert_eq!(d.summary.incomplete[0].reason, IncompleteReason::Partial);
    let mut asked = whole.clone();
    asked.request.body = None;
    asked.request.headers = length.iter().copied().collect();
    let d = diff(&whole, &asked);
    assert_eq!(d.request.body.equality, Equality::Undetermined);
    assert_eq!(d.summary.incomplete[0].message, MessageKind::Request);
    assert_eq!(d.summary.body_similarity, Some(1.0));
}

/// bn-92d4e: two bodies of one hash are the same bytes, whether or not the
/// store still has them; under two codings they are not the same content.
#[test]
fn two_bodies_of_one_hash_are_equal_when_their_bytes_are_gone() {
    let stored = |hash: u8, completeness| {
        let mut body = Body::complete_bytes(b"hello world".to_vec());
        body.content = crate::flow::BodyRef::Hash(BodyHash([hash; 32]));
        body.completeness = completeness;
        body
    };
    let flow = |body: Body, headers: &[(&str, &str)]| {
        let mut f = json_flow("{}");
        let response = f.response.as_mut().expect("response");
        response.body = Some(body);
        response.headers = headers.iter().copied().collect();
        f
    };
    let whole = Completeness::Complete;
    let one = flow(stored(7, whole), &[]);
    let same = diff(&one, &one);
    assert_eq!(same.summary.body, Equality::Equal);
    assert_eq!(same.summary.body_similarity, Some(1.0));
    assert!(same.summary.identical && same.summary.incomplete.is_empty());
    for other in [
        flow(stored(8, whole), &[]),
        flow(stored(7, whole), &[("Content-Encoding", "gzip")]),
        flow(stored(7, Completeness::Interrupted), &[]),
    ] {
        let d = diff(&one, &other);
        assert_eq!(d.summary.body, Equality::Undetermined);
        assert_eq!(d.summary.body_similarity, None);
        assert_ne!(d.summary.incomplete, []);
    }
}
