//! Leads at the database boundary: raise, merge, the three dismiss scopes,
//! promote, ranks and reads.

use rusqlite::Connection;
use serde_json::json;
use teapot_core::findings::{
    Confidence, Endpoint, Evidence, EvidenceRole, Finding, FindingSource, FindingState, Severity,
};
use time::macros::datetime;

use super::*;
use crate::findings::FindingQuery;

const T0: OffsetDateTime = datetime!(2026-11-22 10:00:00 UTC);
const X: &str = "s1-0000000000000000000000000000000a";
const Y: &str = "s1-0000000000000000000000000000000b";

fn at(minute: i64) -> OffsetDateTime {
    T0 + time::Duration::minutes(minute)
}

/// A migrated in-memory store with flows 1 to 40.
fn conn() -> Connection {
    let mut conn = Connection::open_in_memory().expect("open");
    crate::schema::migrate(&mut conn).expect("migrate");
    conn.pragma_update(None, "foreign_keys", true).expect("fk");
    conn.execute_batch(
        "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 40)
         INSERT INTO flows (id, state, origin, provenance, started_at, scheme, host, host_rev,
                            port, method, path, status, noise)
           SELECT i, 'complete', 'proxy', 'relayed', i, 'https', 'shop.example',
                  'elpmaxe.pohs', 443, 'GET', '/p/' || i, 200, 'none' FROM n;",
    )
    .expect("fixture");
    conn
}

fn lead(rule: &str, shape: &str, point: Option<&str>, flows: &[u64], minute: i64) -> NewLead {
    NewLead {
        rule: rule.to_owned(),
        shape_key: shape.to_owned(),
        host: "shop.example".to_owned(),
        port: 443,
        method: "GET".to_owned(),
        template: "/p/{id}".to_owned(),
        point: point.map(|p| PointRef {
            id: p.to_owned(),
            point: json!({ "name": p }),
        }),
        title: format!("{rule} here"),
        detail: json!({}),
        weight: 5,
        follow_up: Some("teapot fuzz start 3 --at query:id".to_owned()),
        source: LeadSource::Lua,
        flows: flows.iter().map(|f| FlowId(*f)).collect(),
        at: at(minute),
    }
}

/// The open leads, as (rule, shape, point).
fn open(conn: &Connection) -> Vec<(String, String, Option<String>)> {
    let mut rows: Vec<_> = list(
        conn,
        &LeadQuery {
            states: &[LeadState::Open],
            ..LeadQuery::default()
        },
    )
    .expect("list")
    .into_iter()
    .map(|r| (r.rule, r.shape_key, r.point.map(|p| p.id)))
    .collect();
    rows.sort();
    rows
}

fn t(rule: &str, shape: &str, point: Option<&str>) -> (String, String, Option<String>) {
    (rule.to_owned(), shape.to_owned(), point.map(str::to_owned))
}

/// The four leads of the scope test: rule A on X at p1 and p2, A on Y, B
/// on X.
fn four(conn: &mut Connection) -> Vec<LeadRow> {
    [
        lead("lead.a", X, Some("p1"), &[1], 0),
        lead("lead.a", X, Some("p2"), &[2], 0),
        lead("lead.a", Y, Some("p1"), &[3], 0),
        lead("lead.b", X, Some("p1"), &[4], 0),
    ]
    .iter()
    .map(|l| {
        let id = raise(conn, l).expect("raise").id;
        get(conn, id).expect("get").expect("row")
    })
    .collect()
}

#[test]
fn a_lead_raised_twice_is_one_row_with_its_flows_linked_once() {
    let mut conn = conn();
    let a = raise(
        &mut conn,
        &lead("lead.reflection", X, Some("q"), &[1, 2, 99], 0),
    )
    .expect("a");
    assert!(a.new);
    assert_eq!((a.state, a.seen, a.flows_linked), (LeadState::Open, 1, 2));
    let b = raise(
        &mut conn,
        &lead("lead.reflection", X, Some("q"), &[2, 3], 4),
    )
    .expect("b");
    assert!(!b.new);
    assert_eq!((b.id, b.seen, b.flows_linked), (a.id, 2, 1));
    assert_eq!(b.key, lead_key("lead.reflection", X, Some("q")));
    let row = get(&conn, a.id).expect("get").expect("row");
    assert_eq!((row.first_at, row.last_at, row.seen), (at(0), at(4), 2));
    assert_eq!(get_by_key(&conn, &row.key).expect("by key"), Some(row));
    assert_eq!(
        flows_of(&conn, a.id).expect("flows"),
        vec![FlowId(1), FlowId(2), FlowId(3)]
    );
    assert!(has_lead(&conn, FlowId(2)).expect("marker"));
    assert!(!has_lead(&conn, FlowId(4)).expect("marker"));
    // The same flows read again are no new sighting (bn-3k31k).
    let again = lead("lead.reflection", X, Some("q"), &[2, 3], 5);
    let again = raise(&mut conn, &again).expect("again");
    assert_eq!((again.new, again.seen, again.flows_linked), (false, 2, 0));
    // Another point is another lead.
    assert!(
        raise(&mut conn, &lead("lead.reflection", X, None, &[], 5))
            .expect("c")
            .new
    );
}

#[test]
fn linked_flows_are_bounded() {
    let mut conn = conn();
    let flows: Vec<u64> = (1..=40).collect();
    let mut l = lead(
        "lead.reflection",
        X,
        None,
        &flows[..MAX_FLOWS_PER_RAISE.min(40)],
        0,
    );
    let r = raise(&mut conn, &l).expect("raise");
    assert_eq!(r.flows_linked as u64, MAX_LEAD_FLOWS);
    assert_eq!(
        flows_of(&conn, r.id).expect("flows").len() as u64,
        MAX_LEAD_FLOWS
    );
    l.flows = vec![FlowId(1); MAX_FLOWS_PER_RAISE + 1];
    assert!(matches!(raise(&mut conn, &l), Err(LeadError::Invalid(_))));
}

#[test]
fn bad_values_are_refused() {
    type Change = Box<dyn Fn(&mut NewLead)>;
    let mut conn = conn();
    let cases: Vec<Change> = vec![
        Box::new(|l| l.weight = 0),
        Box::new(|l| l.weight = 11),
        Box::new(|l| l.rule = String::new()),
        Box::new(|l| l.follow_up = Some("curl -H 'Cookie: sid=1' x".to_owned())),
        Box::new(|l| l.detail = json!("text")),
        Box::new(|l| l.title = "x".repeat(MAX_TITLE + 1)),
    ];
    for (i, change) in cases.iter().enumerate() {
        let mut l = lead("lead.a", X, None, &[1], 0);
        change(&mut l);
        assert!(
            matches!(raise(&mut conn, &l), Err(LeadError::Invalid(_))),
            "case {i}"
        );
    }
    assert_eq!(
        list(&conn, &LeadQuery::default()).expect("list"),
        Vec::new()
    );
    assert!(matches!(
        set_ranks(&mut conn, &[(1, f64::NAN)]),
        Err(LeadError::Invalid(_))
    ));
}

/// Each scope hides exactly what it names, the leads it covers stay hidden
/// when raised again, and a lead first raised after a dismissal is hidden
/// too; a dismissal outlives the lead row.
#[test]
fn each_dismiss_scope_hides_exactly_what_it_names() {
    // This lead: only A on X at p1.
    let mut conn = conn();
    let rows = four(&mut conn);
    let d = dismiss(
        &mut conn,
        &Dismissal::of_lead(&rows[0], DismissScope::Lead, "noise", at(1)),
    )
    .expect("dismiss");
    assert_eq!(
        d,
        Dismissed {
            new: true,
            hidden: 1
        }
    );
    assert_eq!(
        open(&conn),
        vec![
            t("lead.a", X, Some("p2")),
            t("lead.a", Y, Some("p1")),
            t("lead.b", X, Some("p1"))
        ]
    );
    let again = raise(&mut conn, &lead("lead.a", X, Some("p1"), &[5], 2)).expect("again");
    assert_eq!((again.state, again.new), (LeadState::Dismissed, false));
    // The dismissal outlives the row: deleted and raised anew, still hidden.
    conn.execute("DELETE FROM leads WHERE id = ?1", [rows[0].id])
        .expect("delete");
    let anew = raise(&mut conn, &lead("lead.a", X, Some("p1"), &[5], 3)).expect("anew");
    assert_eq!((anew.state, anew.new), (LeadState::Dismissed, true));
    assert_eq!(open(&conn).len(), 3);

    // This rule on this endpoint: A on X at every point, not A on Y, not B
    // on X; a new point of A on X is hidden when first raised.
    let mut conn = self::conn();
    let rows = four(&mut conn);
    let d = dismiss(
        &mut conn,
        &Dismissal::of_lead(&rows[0], DismissScope::Endpoint, "", at(1)),
    )
    .expect("dismiss");
    assert_eq!(d.hidden, 2);
    assert_eq!(
        open(&conn),
        vec![t("lead.a", Y, Some("p1")), t("lead.b", X, Some("p1"))]
    );
    let new_point = raise(&mut conn, &lead("lead.a", X, Some("p3"), &[], 2)).expect("p3");
    assert_eq!(
        (new_point.state, new_point.new),
        (LeadState::Dismissed, true)
    );
    let elsewhere = raise(&mut conn, &lead("lead.a", Y, Some("p9"), &[], 2)).expect("p9");
    assert_eq!(elsewhere.state, LeadState::Open);

    // This rule everywhere: every A, not B; a new endpoint of A is hidden.
    let mut conn = self::conn();
    let rows = four(&mut conn);
    let d = dismiss(
        &mut conn,
        &Dismissal::of_lead(&rows[2], DismissScope::Rule, "", at(1)),
    )
    .expect("dismiss");
    assert_eq!(d.hidden, 3);
    assert_eq!(open(&conn), vec![t("lead.b", X, Some("p1"))]);
    let anywhere = raise(
        &mut conn,
        &lead(
            "lead.a",
            "s1-0000000000000000000000000000000c",
            None,
            &[],
            2,
        ),
    )
    .expect("new endpoint");
    assert_eq!(anywhere.state, LeadState::Dismissed);
    assert!(!has_lead(&conn, FlowId(1)).expect("a dismissed lead has no marker"));
    assert!(has_lead(&conn, FlowId(4)).expect("marker"));
    // The same dismissal twice is stored once; the first reason stays.
    let twice = dismiss(
        &mut conn,
        &Dismissal::of_lead(&rows[2], DismissScope::Rule, "x", at(2)),
    )
    .expect("twice");
    assert_eq!(
        twice,
        Dismissed {
            new: false,
            hidden: 0
        }
    );
    let stored = dismissals(&conn, 10).expect("dismissals");
    assert_eq!(stored.len(), 1);
    assert_eq!(stored[0].dismissal.target, Target::Rule);
    assert_eq!(stored[0].dismissal.reason, "");
}

#[test]
fn dismissals_read_back_with_their_targets() {
    let mut conn = conn();
    let rows = four(&mut conn);
    for scope in DismissScope::ALL {
        dismiss(
            &mut conn,
            &Dismissal::of_lead(&rows[1], *scope, "why", at(1)),
        )
        .expect("dismiss");
    }
    let stored: Vec<Dismissal> = dismissals(&conn, 10)
        .expect("dismissals")
        .into_iter()
        .map(|r| r.dismissal)
        .collect();
    let want: Vec<Dismissal> = DismissScope::ALL
        .iter()
        .map(|s| Dismissal::of_lead(&rows[1], *s, "why", at(1)))
        .collect();
    assert_eq!(stored, want);
}

fn promoted_finding() -> Finding {
    Finding {
        check_id: "lead.reflection".to_owned(),
        severity: Severity::Medium,
        confidence: Confidence::Tentative,
        source: FindingSource::Lead,
        endpoint: Endpoint {
            shape_key: X.to_owned(),
            scheme: "https".to_owned(),
            host: "shop.example".to_owned(),
            port: 443,
            method: "GET".to_owned(),
            template: "/p/{id}".to_owned(),
        },
        point: None,
        title: "Reflected q".to_owned(),
        description: String::new(),
        remediation: String::new(),
        detail: json!({}),
        group_key: None,
        session: None,
        evidence: vec![Evidence {
            flow: Some(FlowId(1)),
            role: EvidenceRole::Evidence,
            note: json!({}),
        }],
    }
}

#[test]
fn promote_records_the_finding_and_marks_the_lead_in_one_transaction() {
    let mut conn = conn();
    let id = raise(&mut conn, &lead("lead.reflection", X, None, &[1], 0))
        .expect("raise")
        .id;
    let f = promoted_finding();
    let report = Report {
        finding: &f,
        job: None,
        at: at(1),
    };
    let p = promote(&mut conn, id, &report, Some("checked by hand")).expect("promote");
    assert_eq!(p.lead, id);
    assert!(p.finding.new);
    let row = get(&conn, id).expect("get").expect("row");
    assert_eq!(
        (row.state, row.promoted_finding),
        (LeadState::Promoted, Some(p.finding.id))
    );
    let finding = crate::findings::get(&conn, p.finding.id)
        .expect("get")
        .expect("finding");
    assert_eq!(finding.note.as_deref(), Some("checked by hand"));
    assert_eq!(finding.state, FindingState::Open);
    // A promoted lead is not hidden by a later rule dismissal.
    dismiss(
        &mut conn,
        &Dismissal::of_lead(&row, DismissScope::Rule, "", at(2)),
    )
    .expect("dismiss");
    assert_eq!(
        get(&conn, id).expect("get").expect("row").state,
        LeadState::Promoted
    );

    // A refused finding leaves the lead as it was and writes nothing.
    let other = raise(&mut conn, &lead("lead.other", Y, None, &[], 0))
        .expect("raise")
        .id;
    let refused = Report {
        finding: &f,
        job: Some(77),
        at: at(3),
    };
    assert!(matches!(
        promote(&mut conn, other, &refused, None),
        Err(LeadError::Finding(FindingError::JobNotRecorded(77)))
    ));
    assert_eq!(
        get(&conn, other).expect("get").expect("row").state,
        LeadState::Open
    );
    assert!(matches!(
        promote(&mut conn, 999, &report, None),
        Err(LeadError::NotFound(999))
    ));
    assert_eq!(
        crate::findings::count(&conn, &FindingQuery::default()).expect("count"),
        1
    );
}

#[test]
fn list_ranks_filters_and_pages() {
    let mut conn = conn();
    let ids: Vec<i64> = (0..6)
        .map(|i| {
            let shape = if i < 3 { X } else { Y };
            let rule = if i % 2 == 0 { "lead.a" } else { "lead.b" };
            raise(
                &mut conn,
                &lead(rule, shape, Some(&format!("p{i}")), &[], 0),
            )
            .expect("raise")
            .id
        })
        .collect();
    // Ranks 1, 3, 3, 0, 2, 3: ties go by id.
    let ranks = [1.0, 3.0, 3.0, 0.0, 2.0, 3.0];
    let pairs: Vec<(i64, f64)> = ids.iter().copied().zip(ranks).collect();
    assert_eq!(set_ranks(&mut conn, &pairs).expect("ranks"), 6);
    let want = vec![ids[1], ids[2], ids[5], ids[4], ids[0], ids[3]];
    let all: Vec<i64> = list(&conn, &LeadQuery::default())
        .expect("list")
        .iter()
        .map(|r| r.id)
        .collect();
    assert_eq!(all, want);
    // Pages of two through the cursor.
    let mut walked = Vec::new();
    let mut after = None;
    loop {
        let page = list(
            &conn,
            &LeadQuery {
                after,
                limit: 2,
                ..LeadQuery::default()
            },
        )
        .expect("page");
        let Some(last) = page.last() else { break };
        after = Some(LeadCursor {
            rank: last.rank,
            id: last.id,
        });
        walked.extend(page.iter().map(|r| r.id));
    }
    assert_eq!(walked, want);
    let pick = |q: LeadQuery<'_>| -> Vec<i64> {
        list(&conn, &q)
            .expect("list")
            .iter()
            .map(|r| r.id)
            .collect()
    };
    assert_eq!(
        pick(LeadQuery {
            rule: Some("lead.a"),
            ..LeadQuery::default()
        }),
        vec![ids[2], ids[4], ids[0]]
    );
    assert_eq!(
        pick(LeadQuery {
            shape_key: Some(Y),
            ..LeadQuery::default()
        }),
        vec![ids[5], ids[4], ids[3]]
    );
    assert_eq!(
        pick(LeadQuery {
            host: Some("SHOP.EXAMPLE"),
            ..LeadQuery::default()
        })
        .len(),
        6
    );
    // The ranked read of open leads uses the rank index.
    let plan: Vec<String> = conn
        .prepare(
            "EXPLAIN QUERY PLAN SELECT id FROM leads WHERE state IN ('open') \
             ORDER BY rank DESC, id LIMIT 50",
        )
        .expect("explain")
        .query_map([], |r| r.get(3))
        .expect("plan")
        .collect::<Result<_, _>>()
        .expect("rows");
    assert!(plan.iter().any(|l| l.contains("leads_rank")), "{plan:?}");
}

/// bn-2nmj: the page form of the marker agrees with `has_lead` for open,
/// dismissed and promoted leads, and for flows with no lead or no row.
#[test]
fn flows_with_open_lead_marks_open_leads_only() {
    let mut conn = conn();
    let flows: Vec<FlowId> = (1..=6).map(FlowId).collect();
    assert!(
        flows_with_open_lead(&conn, &flows)
            .expect("none")
            .is_empty(),
        "a project with no leads marks nothing"
    );
    assert!(flows_with_open_lead(&conn, &[]).expect("empty").is_empty());
    raise(&mut conn, &lead("lead.a", X, None, &[1, 2], 0)).expect("a");
    let hidden = raise(&mut conn, &lead("lead.b", X, None, &[3], 0)).expect("b");
    let kept = raise(&mut conn, &lead("lead.c", X, None, &[4], 0)).expect("c");
    // Flow 2 has a second lead, which is dismissed: it stays marked.
    let second = raise(&mut conn, &lead("lead.d", X, None, &[2, 5], 0)).expect("d");
    let row = get(&conn, hidden.id).expect("get").expect("row");
    dismiss(
        &mut conn,
        &Dismissal::of_lead(&row, DismissScope::Lead, "", at(1)),
    )
    .expect("dismiss");
    let row = get(&conn, second.id).expect("get").expect("row");
    dismiss(
        &mut conn,
        &Dismissal::of_lead(&row, DismissScope::Lead, "", at(1)),
    )
    .expect("dismiss");
    let f = promoted_finding();
    promote(
        &mut conn,
        kept.id,
        &Report {
            finding: &f,
            job: None,
            at: at(2),
        },
        None,
    )
    .expect("promote");
    let marked = flows_with_open_lead(&conn, &flows).expect("marked");
    assert_eq!(marked, [FlowId(1), FlowId(2)].into_iter().collect());
    for f in &flows {
        assert_eq!(
            marked.contains(f),
            has_lead(&conn, *f).expect("has_lead"),
            "flow {}",
            f.0
        );
    }
    // A flow that is not in the store is not marked, and one id twice is one.
    let again = flows_with_open_lead(&conn, &[FlowId(1), FlowId(1), FlowId(999)]).expect("again");
    assert_eq!(again, std::iter::once(FlowId(1)).collect());
}

/// bn-2nmj: the marker statement is driven by the ids it is given and the
/// `lead_flows_flow` index; it scans no table of its own.
#[test]
fn the_marker_statement_searches_by_flow_and_scans_nothing_else() {
    let conn = conn();
    let plan: Vec<String> = conn
        .prepare(&format!("EXPLAIN QUERY PLAN {FLOWS_WITH_OPEN_LEAD}"))
        .expect("explain")
        .query_map(["[1,2]"], |r| r.get(3))
        .expect("plan")
        .collect::<Result<_, _>>()
        .expect("rows");
    // The ids given are the one scan; each is one index search, then one
    // lookup of its lead by key. No table is scanned and `flows` is not read.
    assert_eq!(plan.len(), 4, "{plan:?}");
    assert!(plan[0].starts_with("SCAN j VIRTUAL TABLE"), "{plan:?}");
    assert!(
        plan[1].starts_with("SEARCH lf USING COVERING INDEX lead_flows_flow"),
        "{plan:?}"
    );
    assert!(
        plan[2].starts_with("SEARCH l USING INTEGER PRIMARY KEY"),
        "{plan:?}"
    );
    assert!(plan[3].contains("DISTINCT"), "{plan:?}");
}
