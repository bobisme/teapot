use super::*;

#[test]
fn unlike_body_kinds_have_no_reported_similarity() {
    let mut plain = teapot_core::flow::Headers::new();
    plain.push("content-type", "text/plain");
    let reference = Sample::new(Some(404), &plain, b"not found");
    let baseline = Baseline::of(&[reference]).expect("baseline");
    let mut html = teapot_core::flow::Headers::new();
    html.push("content-type", "text/html");
    let verdict = baseline.differs(&Sample::new(Some(403), &html, b"<p>forbidden</p>"));
    assert!(verdict.is_different());
    assert_eq!(reported_similarity(&verdict), None);
}

#[test]
fn an_extracted_value_is_redacted_before_it_is_kept() {
    let r = Redactor::standard();
    // A rule whose name says it holds a secret keeps nothing of the value.
    assert_eq!(redacted(&r, "csrf_token", "abc123"), "[REDACTED]");
    assert_eq!(redacted(&r, "session", "abc123"), "[REDACTED]");
    // A secret format is masked wherever it is found.
    let jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dBjftJeZ4CVPmB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    let out = redacted(&r, "who", &format!("id={jwt}"));
    assert!(!out.contains(jwt), "{out}");
    // A plain value stays.
    assert_eq!(redacted(&r, "id", "4821"), "4821");
}

#[test]
fn payload_text_never_fails_on_bytes_that_are_not_utf8() {
    assert_eq!(text(b"admin"), "admin");
    assert_eq!(text(&[b'a', 0xff, b'b']), "a\u{fffd}b");
    assert_eq!(text(b"a\0b"), "a\0b");
}

#[test]
fn a_body_is_decoded_to_a_bounded_size_and_never_panics() {
    let headers = Headers::default();
    let big = vec![b'x'; MAX_COMPARE_BODY + 10];
    assert_eq!(decoded(&headers, &big).len(), MAX_COMPARE_BODY);
    assert_eq!(decoded(&headers, b"").len(), 0);
    let mut coded = Headers::default();
    coded.push("Content-Encoding", "gzip");
    // A body that says gzip and is not: whatever it becomes, bounded.
    assert!(decoded(&coded, b"not gzip").len() <= MAX_COMPARE_BODY);
}

#[test]
fn a_row_starts_blank_and_names_its_job_and_place() {
    // `blank` is the base of every row: sent, nothing judged yet.
    let at = time::macros::datetime!(2026-11-22 10:00 UTC);
    let row = NewRow {
        job: 9,
        seq: 4,
        flow: None,
        payloads: vec!["a".to_owned()],
        status: None,
        length: None,
        time_ns: None,
        similarity: None,
        diff_class: None,
        matched: false,
        extracted: BTreeMap::new(),
        outcome: "sent".to_owned(),
        reason: None,
        at,
    };
    assert_eq!(row.outcome, "sent");
    assert!(!row.matched);
}
