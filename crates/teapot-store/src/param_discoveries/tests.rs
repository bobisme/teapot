//! Discovered parameters at the database boundary: the marks of a page, the
//! marked rows no flow carries, the observed flag, and a lead's evidence
//! replaced by the latest run's.

use rusqlite::Connection;
use serde_json::json;
use teapot_core::findings::{DismissScope, LeadSource, LeadState, PointRef};
use time::macros::datetime;

use super::*;
use crate::leads::{self, NewLead};

const T0: OffsetDateTime = datetime!(2026-12-14 10:00:00 UTC);
/// The shape key of the endpoint with the discovered name in it.
const WITH_NAME: &str = "s1-0000000000000000000000000000000a";
const OTHER: &str = "s1-0000000000000000000000000000000b";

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

fn discovery(shape: &str, name: &str, job: u64, flows: &[u64], minute: i64) -> NewLead {
    NewLead {
        rule: DISCOVERED.to_owned(),
        shape_key: shape.to_owned(),
        host: "shop.example".to_owned(),
        port: 443,
        method: "GET".to_owned(),
        template: "/orders".to_owned(),
        point: Some(PointRef {
            id: format!("p1:query:{name}"),
            point: json!({"location": "query", "name": name, "inventory_name": name}),
        }),
        title: format!("Discovered query parameter {name}"),
        detail: json!({"job": job, "outcome": "found"}),
        weight: 6,
        follow_up: None,
        source: LeadSource::Cross,
        flows: flows.iter().map(|f| FlowId(*f)).collect(),
        at: T0 + time::Duration::minutes(minute),
    }
}

/// Raises like the engine does: the lead, then the latest run's evidence.
fn raise(conn: &mut Connection, new: &NewLead) -> i64 {
    let raised = leads::raise(conn, new).expect("raise");
    leads::replace_evidence(conn, raised.id, &new.detail, &new.flows).expect("evidence");
    raised.id
}

fn node(conn: &Connection, shape: &str, name: Option<&str>) {
    conn.execute(
        "INSERT INTO sitemap_nodes (shape_key, scheme, host, port, method, template, count) \
         VALUES (?1, 'https', 'shop.example', 443, 'GET', '/orders', 1)",
        [shape],
    )
    .expect("node");
    if let Some(name) = name {
        conn.execute(
            "INSERT INTO params (node, location, name, count) \
             VALUES ((SELECT id FROM sitemap_nodes WHERE shape_key = ?1), 'query', ?2, 1)",
            [shape, name],
        )
        .expect("param");
    }
}

#[test]
fn a_run_again_is_one_lead_with_the_latest_evidence() {
    let mut conn = conn();
    let first = raise(
        &mut conn,
        &discovery(WITH_NAME, "debug", 4, &[1, 2, 3, 4], 0),
    );
    let second = raise(
        &mut conn,
        &discovery(WITH_NAME, "debug", 9, &[11, 12, 13, 14, 15], 5),
    );
    assert_eq!(
        first, second,
        "the same name on the same endpoint is the same lead"
    );
    let row = leads::get(&conn, first).expect("get").expect("row");
    assert_eq!(row.seen, 2);
    assert_eq!(row.detail["job"], 9);
    assert_eq!(row.first_at, T0);
    assert_eq!(row.last_at, T0 + time::Duration::minutes(5));
    let flows = leads::flows_of(&conn, first).expect("flows");
    assert_eq!(flows, [11, 12, 13, 14, 15].map(FlowId));
    let found = marks(&conn, &[("query", "debug")], None).expect("marks");
    let found = found[0].as_ref().expect("marked");
    assert_eq!((found.leads_total, found.job), (1, Some(9)));
    assert_eq!(found.evidence, [11, 12, 13, 14, 15].map(FlowId));
    assert_eq!(found.evidence_total, 5);
}

#[test]
fn a_dismissed_lead_still_marks_and_keeps_its_state() {
    let mut conn = conn();
    let id = raise(&mut conn, &discovery(WITH_NAME, "debug", 4, &[1], 0));
    let row = leads::get(&conn, id).expect("get").expect("row");
    let dismissal = leads::Dismissal::of_lead(&row, DismissScope::Lead, "not interesting", T0);
    leads::dismiss(&mut conn, &dismissal).expect("dismiss");
    let again = raise(&mut conn, &discovery(WITH_NAME, "debug", 9, &[2], 5));
    assert_eq!(again, id);
    let row = leads::get(&conn, id).expect("get").expect("row");
    assert_eq!(row.state, LeadState::Dismissed);
    let found = marks(&conn, &[("query", "debug")], None).expect("marks");
    assert_eq!(found[0].as_ref().expect("still marked").job, Some(9));
}

#[test]
fn a_name_no_flow_carries_is_a_marked_row_and_traffic_that_carries_it_is_the_same_mark() {
    let mut conn = conn();
    raise(&mut conn, &discovery(WITH_NAME, "debug", 4, &[1], 0));
    raise(&mut conn, &discovery(OTHER, "trace", 4, &[1], 0));
    node(&conn, "s1-00000000000000000000000000000fff", Some("period"));
    let only = |conn: &Connection| {
        only_discovered(
            conn,
            &OnlyQuery {
                host: None,
                location: None,
                name_contains: None,
                limit: 10,
                offset: 0,
            },
        )
        .expect("only")
        .into_iter()
        .map(|d| (d.name, d.observed))
        .collect::<Vec<_>>()
    };
    assert_eq!(
        only(&conn),
        [("debug".to_owned(), false), ("trace".to_owned(), false)]
    );
    assert_eq!(observed_groups(&conn, None, None, None).expect("count"), 1);
    // Traffic carries the name on the endpoint of the discovery: the group
    // is an inventory group now, marked and observed, with no second lead.
    node(&conn, WITH_NAME, Some("debug"));
    assert_eq!(only(&conn), [("trace".to_owned(), false)]);
    let found = marks(&conn, &[("query", "debug"), ("query", "period")], None).expect("marks");
    let debug = found[0].as_ref().expect("marked");
    assert!(debug.observed);
    assert_eq!(debug.leads_total, 1);
    assert!(debug.example.node.is_some());
    assert!(found[1].is_none(), "a name nobody discovered has no mark");
    let count: i64 = conn
        .query_row("SELECT count(*) FROM leads", [], |r| r.get(0))
        .expect("count");
    assert_eq!(count, 2);
}

#[test]
fn the_host_filter_narrows_the_leads_and_the_marked_rows() {
    let mut conn = conn();
    raise(&mut conn, &discovery(WITH_NAME, "debug", 4, &[1], 0));
    let only = |host: &str| {
        only_discovered(
            &conn,
            &OnlyQuery {
                host: Some(host),
                location: Some("query"),
                name_contains: Some("DEB"),
                limit: 10,
                offset: 0,
            },
        )
        .expect("only")
        .len()
    };
    assert_eq!(only("Shop.Example"), 1);
    assert_eq!(only("elsewhere.example"), 0);
    let none = marks(&conn, &[("query", "debug")], Some("elsewhere.example")).expect("marks");
    assert!(none[0].is_none());
}

#[test]
fn replacing_the_evidence_of_a_missing_lead_is_refused_and_writes_nothing() {
    let mut conn = conn();
    let err = leads::replace_evidence(&mut conn, 99, &json!({"job": 1}), &[FlowId(1)])
        .expect_err("no such lead");
    assert!(matches!(err, leads::LeadError::NotFound(99)));
}

static STATEMENTS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

#[allow(
    clippy::needless_pass_by_value,
    reason = "the signature rusqlite's trace callback has"
)]
fn count_statement(event: rusqlite::trace::TraceEvent<'_>) {
    if matches!(event, rusqlite::trace::TraceEvent::Stmt(..)) {
        STATEMENTS.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    }
}

/// bn-2tw3j: a group with many retained leads, all dismissed, is read in
/// a bounded number of statements and rows: one page of leads, whole counts
/// from the database, "observed" from one query.
#[test]
fn a_group_with_many_dismissed_leads_is_read_by_page_not_by_lead() {
    let mut conn = conn();
    let total = 30;
    for i in 0..total {
        let shape = format!("s1-{i:032x}");
        let id = raise(
            &mut conn,
            &discovery(
                &shape,
                "debug",
                4,
                &[1 + i % 3],
                i64::try_from(i).expect("minute"),
            ),
        );
        let row = leads::get(&conn, id).expect("get").expect("row");
        let dismissal = leads::Dismissal::of_lead(&row, DismissScope::Lead, "no", T0);
        leads::dismiss(&mut conn, &dismissal).expect("dismiss");
    }
    // Only the oldest lead's endpoint carries the name.
    node(&conn, &format!("s1-{:032x}", 0), Some("debug"));
    STATEMENTS.store(0, std::sync::atomic::Ordering::SeqCst);
    conn.trace_v2(
        rusqlite::trace::TraceEventCodes::SQLITE_TRACE_STMT,
        Some(count_statement),
    )
    .expect("trace");
    let found = marks(&conn, &[("query", "debug")], None).expect("marks");
    conn.trace_v2(
        rusqlite::trace::TraceEventCodes::empty(),
        None::<fn(rusqlite::trace::TraceEvent<'_>)>,
    )
    .expect("untrace");
    let statements = STATEMENTS.load(std::sync::atomic::Ordering::SeqCst);
    let found = found[0].as_ref().expect("marked");
    assert_eq!(found.leads.len(), MAX_LEADS_SHOWN);
    assert_eq!(found.leads_total, total, "the whole count stays whole");
    assert!(found.observed, "the oldest lead's node carries it");
    assert!(
        statements <= 8,
        "{statements} statements for one group of {total} leads"
    );
}
