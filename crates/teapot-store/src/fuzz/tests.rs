use serde_json::json;
use time::macros::datetime;

use super::*;

fn conn() -> Connection {
    let mut conn = Connection::open_in_memory().expect("open");
    crate::schema::migrate(&mut conn).expect("migrate");
    conn.pragma_update(None, "foreign_keys", true).expect("fk");
    crate::jobs::insert(
        &conn,
        &crate::jobs::NewJob {
            id: 7,
            kind: "fuzz".to_owned(),
            instance: "engine-1".to_owned(),
            started_at: datetime!(2030-01-01 00:00:00 UTC),
            session: None,
            scope: json!([]),
            settings: json!({}),
            pass: None,
            max_requests: None,
            max_time: None,
            reference: None,
            run: None,
            accounting: None,
            pass_path: None,
        },
    )
    .expect("job");
    conn
}

fn new(seq: u64, status: Option<u16>, length: u64, similarity: f64, matched: bool) -> NewRow {
    NewRow {
        job: 7,
        seq,
        flow: Some(99),
        payloads: vec![format!("p{seq}")],
        status,
        length: status.map(|_| length),
        time_ns: status.map(|_| 1_000 * 10u64.saturating_sub(seq)),
        similarity: status.map(|_| similarity),
        diff_class: status.map(|_| {
            if similarity < 1.0 {
                "different"
            } else {
                "same"
            }
            .to_owned()
        }),
        matched,
        extracted: BTreeMap::new(),
        outcome: if status.is_some() { "sent" } else { "refused" }.to_owned(),
        reason: status.is_none().then(|| "out-of-scope".to_owned()),
        at: datetime!(2030-01-01 00:00:00 UTC),
    }
}

fn seqs(rows: &[ResultRow]) -> Vec<u64> {
    rows.iter().map(|r| r.seq).collect()
}

fn seeded() -> Connection {
    let mut conn = conn();
    let batch = vec![
        new(0, Some(404), 10, 0.2, false),
        new(1, Some(200), 500, 1.0, true),
        new(2, Some(404), 10, 0.2, false),
        new(3, None, 0, 0.0, false),
        new(4, Some(500), 30, 0.6, false),
    ];
    assert_eq!(insert(&mut conn, &batch).expect("insert"), 5);
    conn
}

#[test]
fn rows_come_back_in_every_order_and_the_matched_ones_alone() {
    let conn = seeded();
    let q = |sort, descending, matched_only| Query {
        job: 7,
        sort,
        descending,
        matched_only,
        ..Query::default()
    };
    assert_eq!(
        seqs(&rows(&conn, &q(Sort::Seq, false, false)).expect("rows")),
        [0, 1, 2, 3, 4]
    );
    assert_eq!(
        seqs(&rows(&conn, &q(Sort::Seq, true, false)).expect("rows")),
        [4, 3, 2, 1, 0]
    );
    // No answer sorts first ascending, last descending; ties by seq.
    assert_eq!(
        seqs(&rows(&conn, &q(Sort::Status, false, false)).expect("rows")),
        [3, 1, 0, 2, 4]
    );
    assert_eq!(
        seqs(&rows(&conn, &q(Sort::Status, true, false)).expect("rows")),
        [4, 0, 2, 1, 3]
    );
    assert_eq!(
        seqs(&rows(&conn, &q(Sort::Length, true, false)).expect("rows")),
        [1, 4, 0, 2, 3]
    );
    assert_eq!(
        seqs(&rows(&conn, &q(Sort::Similarity, false, false)).expect("rows")),
        [3, 0, 2, 4, 1]
    );
    assert_eq!(
        seqs(&rows(&conn, &q(Sort::Time, false, false)).expect("rows")),
        [3, 4, 2, 1, 0]
    );
    let matched = rows(&conn, &q(Sort::Seq, false, true)).expect("rows");
    assert_eq!(seqs(&matched), [1]);
    assert!(matched[0].matched);
    assert_eq!(count(&conn, 7, true).expect("count"), 1);
    assert_eq!(count(&conn, 7, false).expect("count"), 5);
}

#[test]
fn a_page_is_bounded_and_offsets_walk_the_rows() {
    let conn = seeded();
    let page = |offset, limit| {
        seqs(
            &rows(
                &conn,
                &Query {
                    job: 7,
                    offset,
                    limit,
                    ..Query::default()
                },
            )
            .expect("rows"),
        )
    };
    assert_eq!(page(0, 2), [0, 1]);
    assert_eq!(page(2, 2), [2, 3]);
    assert_eq!(page(4, 2), [4]);
    assert_eq!(page(9, 2), Vec::<u64>::new());
    assert_eq!(page(0, 0).len(), 5, "0 is the largest page");
    assert_eq!(page(0, usize::MAX).len(), 5);
}

#[test]
fn totals_count_each_end_and_the_common_statuses() {
    let conn = seeded();
    let t = totals(&conn, 7).expect("totals");
    assert_eq!(
        (t.rows, t.matched, t.sent, t.refused, t.unknown, t.skipped),
        (5, 1, 4, 1, 0, 0)
    );
    assert_eq!(t.different, 3);
    assert_eq!(t.statuses, vec![(404, 2), (200, 1), (500, 1)]);
    assert_eq!(totals(&conn, 8).expect("totals").rows, 0);
}

#[test]
fn a_flow_that_is_not_stored_is_null_and_bounds_hold() {
    let mut conn = conn();
    let mut long = new(0, Some(200), 1, 1.0, false);
    long.payloads = vec!["é".repeat(MAX_PAYLOAD_TEXT)];
    long.extracted.insert("k".to_owned(), "x".repeat(10_000));
    insert(&mut conn, &[long]).expect("insert");
    let stored = rows(
        &conn,
        &Query {
            job: 7,
            ..Query::default()
        },
    )
    .expect("rows");
    assert_eq!(stored[0].flow, None);
    assert!(stored[0].payloads[0].len() <= MAX_PAYLOAD_TEXT);
    assert!(stored[0].payloads[0].chars().all(|c| c == 'é'));
    assert_eq!(stored[0].extracted["k"].len(), MAX_EXTRACTED_VALUE);
}

#[test]
fn a_row_that_does_not_fit_is_refused_and_writes_nothing() {
    let mut conn = conn();
    let mut gone = new(0, Some(200), 1, 1.0, false);
    gone.job = 8;
    assert!(matches!(
        insert(&mut conn, &[new(0, Some(200), 1, 1.0, false), gone]),
        Err(InsertError::JobNotRecorded(8))
    ));
    let mut bad = new(1, Some(200), 1, 1.0, false);
    bad.similarity = Some(1.5);
    assert!(matches!(
        insert(&mut conn, &[bad]),
        Err(InsertError::Invalid(_))
    ));
    insert(&mut conn, &[new(2, Some(200), 1, 1.0, false)]).expect("insert");
    assert!(matches!(
        insert(&mut conn, &[new(2, Some(200), 1, 1.0, false)]),
        Err(InsertError::Invalid(_))
    ));
    let too_many: Vec<NewRow> = (0..=MAX_INSERT as u64)
        .map(|i| new(i + 10, Some(200), 1, 1.0, false))
        .collect();
    assert!(matches!(
        insert(&mut conn, &too_many),
        Err(InsertError::Invalid(_))
    ));
    // A status that is not one is not stored; the row is.
    let mut odd = new(3, Some(200), 1, 1.0, false);
    odd.status = Some(7);
    insert(&mut conn, &[odd]).expect("insert");
    assert_eq!(totals(&conn, 7).expect("totals").rows, 2);
    assert!(
        rows(
            &conn,
            &Query {
                job: 7,
                ..Query::default()
            }
        )
        .expect("rows")
        .iter()
        .all(|r| r.status.is_none() || r.status == Some(200))
    );
}

#[test]
fn a_damaged_json_column_reads_as_empty() {
    let conn = seeded();
    conn.execute_batch(
        "PRAGMA ignore_check_constraints = ON; \
         UPDATE fuzz_results SET payloads = 'not json', extracted = '[1]' WHERE seq = 0",
    )
    .expect("damage");
    let stored = rows(
        &conn,
        &Query {
            job: 7,
            limit: 1,
            ..Query::default()
        },
    )
    .expect("rows");
    assert!(stored[0].payloads.is_empty() && stored[0].extracted.is_empty());
}
