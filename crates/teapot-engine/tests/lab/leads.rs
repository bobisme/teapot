//! Lab tests of the leads engine (`teapot_engine::leads`). Owner: bn-2l53
//! (M5, notes/m5-layout.md); bn-mnn6 (cross-flow rules) adds its tests
//! here after it.
//!
//! Each test runs the leads engine on the lab runtime and the lab clock,
//! over the real store writer in a temporary project, and reads the rows
//! back through the writer. Nothing here touches the network.

use std::sync::Arc;
use std::time::Duration;

use serde_json::json;
use teapot_core::findings::{Confidence, Severity, TestKind};
use teapot_core::findings::{FindingSource, LeadState};
use teapot_core::flow::FlowId;
use teapot_core::points::PointClass;
use teapot_engine::capture::bus::{BusConfig, EventBus};
use teapot_engine::findings::Recorder;
use teapot_engine::leads::{DismissScope, LeadOrigin, LeadSource, Leads, RaiseInput, RaiseOutcome};
use teapot_engine::obs::counters::Counters;
use teapot_lab::clock::LabClock;
use teapot_lua::api::lead::{LeadOut, LeadPoint};
use teapot_store::backup::GcGate;
use teapot_store::blob::BlobConfig;
use teapot_store::budget::{CaptureHandle, CaptureSupervisor, SupervisorParts, SystemProbes};
use teapot_store::config::budget::BudgetConfig;
use teapot_store::findings::{self as sfindings, EndpointTest, FindingQuery};
use teapot_store::leads::{self as sleads, Dismissed, LeadQuery, LeadRow, Promoted};
use teapot_store::project::{Acquired, ProjectDir};
use teapot_store::writer::WriterConfig;
use time::OffsetDateTime;

const SHAPE_A: &str = "s1-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const SHAPE_B: &str = "s1-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const SHAPE_C: &str = "s1-cccccccccccccccccccccccccccccccc";
const RULE: &str = "lead.reflection";

fn at() -> OffsetDateTime {
    OffsetDateTime::UNIX_EPOCH + time::Duration::days(20_000)
}

struct World {
    _tmp: tempfile::TempDir,
    _acquired: Acquired,
    supervisor: CaptureSupervisor,
    leads: Arc<Leads>,
}

impl World {
    fn handle(&self) -> CaptureHandle {
        self.supervisor.handle()
    }

    fn read<R: Send + 'static>(
        &self,
        f: impl FnOnce(&mut teapot_store::annotate::Connection) -> R + Send + 'static,
    ) -> R {
        self.handle()
            .run_on_writer(move |conn, _, _, _| f(conn))
            .expect("writer")
    }

    fn all_leads(&self) -> Vec<LeadRow> {
        self.read(|conn| sleads::list(conn, &LeadQuery::default()).expect("list"))
    }

    fn lead(&self, id: i64) -> LeadRow {
        self.read(move |conn| sleads::get(conn, id).expect("get").expect("a lead"))
    }
}

/// A project with a running writer and flows 1 to 6.
fn world() -> World {
    let tmp = tempfile::tempdir().expect("tempdir");
    let dir = ProjectDir::new(tmp.path());
    let acquired = dir.acquire("leads-test").expect("acquire");
    let supervisor = CaptureSupervisor::start(
        SupervisorParts {
            dir,
            writer: WriterConfig {
                batch_window: Duration::from_millis(5),
                ..WriterConfig::default()
            },
            blobs: BlobConfig::default(),
            budget: BudgetConfig {
                max_store: 64 * 1024 * 1024,
                min_free: 16 * 1024 * 1024,
                check_interval: Duration::from_secs(600),
                ..BudgetConfig::default()
            },
            probes: Arc::new(SystemProbes),
            clock: Arc::new(at),
            gate: GcGate::new(),
        },
        &acquired.lock,
    )
    .expect("supervisor");
    let handle = supervisor.handle();
    handle
        .run_on_writer(|conn, _, _, _| {
            conn.execute_batch(
                "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 6)
                 INSERT INTO flows (id, state, origin, provenance, started_at, scheme, host, \
                                    host_rev, port, method, path, status, noise)
                   SELECT i, 'complete', 'scan', 'originated', i, 'https', 'shop.example',
                          'elpmaxe.pohs', 443, 'GET', '/p/' || i, 200, 'none' FROM n;",
            )
            .expect("fixture");
        })
        .expect("writer");
    let bus = EventBus::new(BusConfig::default(), Counters::shared());
    let clock = LabClock::default().shared();
    let recorder = Arc::new(Recorder::new(handle.clone(), clock.clone(), bus.clone()));
    let leads = Arc::new(Leads::new(handle, clock, bus, recorder));
    World {
        _tmp: tmp,
        _acquired: acquired,
        supervisor,
        leads,
    }
}

fn point(name: &str) -> LeadPoint {
    LeadPoint {
        class: PointClass::Query,
        name: name.to_owned(),
    }
}

fn out(detail: &str, point_name: Option<&str>) -> LeadOut {
    LeadOut {
        title: "worth a look".to_owned(),
        detail: detail.to_owned(),
        point: point_name.map(point),
        follow_up: Some("teapot fuzz start 1 --at query:q --payloads xss".to_owned()),
    }
}

/// Raises one lead of `rule` (`weight`) on `shape` at `point_name`, on flow
/// `flow` (an endpoint on port 443).
fn raise(
    w: &World,
    rule: &str,
    weight: u8,
    shape: &str,
    point_name: Option<&str>,
    flow: u64,
) -> RaiseOutcome {
    raise_on_port(w, rule, weight, shape, point_name, flow, 443)
}

/// [`raise`] on an endpoint at `port`.
fn raise_on_port(
    w: &World,
    rule: &str,
    weight: u8,
    shape: &str,
    point_name: Option<&str>,
    flow: u64,
    port: u16,
) -> RaiseOutcome {
    let endpoint = teapot_core::findings::Endpoint {
        shape_key: shape.to_owned(),
        scheme: "https".to_owned(),
        host: "shop.example".to_owned(),
        port,
        method: "GET".to_owned(),
        template: "/p".to_owned(),
    };
    let leads = vec![out("the value is echoed", point_name)];
    let input = RaiseInput {
        origin: LeadOrigin {
            endpoint: &endpoint,
            rule,
            weight,
            source: LeadSource::Lua,
        },
        leads: &leads,
        flows: &[FlowId(flow)],
    };
    w.leads.raise(&input).expect("raise")
}

fn dismiss(w: &World, id: i64, scope: DismissScope) -> Dismissed {
    w.leads
        .dismiss(id, scope, "not interesting")
        .expect("dismiss")
}

fn promote(w: &World, id: i64, note: Option<&str>) -> Promoted {
    w.leads.promote(id, note).expect("promote")
}

fn rerank(w: &World) -> usize {
    w.leads.rerank().expect("rerank")
}

fn mark_scanned(w: &World, shape: &str) {
    let shape = shape.to_owned();
    w.read(move |conn| {
        sfindings::record_tests(
            conn,
            &[EndpointTest {
                shape_key: shape,
                point_id: None,
                kind: TestKind::Scanned,
                job: None,
                flow: None,
                detail: json!({}),
                at: at(),
            }],
        )
        .expect("tests");
    });
}

// ---- A lead raised, merged, ranked ----------------------------------------------------

#[test]
fn a_lead_is_raised_and_stored_with_its_follow_up_and_flow() {
    let w = world();
    let outcome = raise(&w, RULE, 5, SHAPE_A, Some("q"), 1);
    assert_eq!(outcome.raised.len(), 1);
    assert!(outcome.raised[0].new);
    assert_eq!(outcome.capped, 0);

    let rows = w.all_leads();
    assert_eq!(rows.len(), 1, "one lead stored");
    let row = &rows[0];
    assert_eq!(row.rule, RULE);
    assert_eq!(row.weight, 5);
    assert_eq!(row.state, LeadState::Open);
    assert_eq!(row.seen, 1);
    assert_eq!(
        row.follow_up.as_deref(),
        Some("teapot fuzz start 1 --at query:q --payloads xss")
    );
    assert_eq!(row.detail, json!({ "text": "the value is echoed" }));
    assert!(row.rank > 0.0, "the lead was ranked on raise");

    // The flow it was raised on is linked (the Flows view marker).
    let rid = row.id;
    let flows = w.read(move |conn| sleads::flows_of(conn, rid).expect("flows"));
    assert_eq!(flows, vec![FlowId(1)]);
    let marked = w.read(|conn| sleads::has_lead(conn, FlowId(1)).expect("has"));
    assert!(marked);
}

#[test]
fn the_same_lead_merges_and_a_different_point_does_not() {
    let w = world();
    let first = raise(&w, RULE, 5, SHAPE_A, Some("q"), 1);
    let second = raise(&w, RULE, 5, SHAPE_A, Some("q"), 2);
    assert!(first.raised[0].new);
    assert!(!second.raised[0].new, "the same lead merged");
    assert_eq!(second.raised[0].seen, 2);
    assert_eq!(second.raised[0].id, first.raised[0].id);

    let rows = w.all_leads();
    assert_eq!(
        rows.len(),
        1,
        "one row for the same rule, endpoint and point"
    );
    assert_eq!(rows[0].seen, 2);
    // Both flows are now evidence.
    let rid = rows[0].id;
    let flows = w.read(move |conn| sleads::flows_of(conn, rid).expect("flows"));
    assert_eq!(flows, vec![FlowId(1), FlowId(2)]);

    // A different point on the same endpoint is a second lead.
    raise(&w, RULE, 5, SHAPE_A, Some("id"), 1);
    assert_eq!(w.all_leads().len(), 2);
}

#[test]
fn a_rare_pattern_outranks_a_common_one_of_the_same_weight() {
    let w = world();
    // A rare rule: one endpoint. A common rule: three endpoints. Same weight.
    raise(&w, "lead.rare", 5, SHAPE_A, Some("q"), 1);
    raise(&w, "lead.common", 5, SHAPE_A, Some("q"), 1);
    raise(&w, "lead.common", 5, SHAPE_B, Some("q"), 2);
    raise(&w, "lead.common", 5, SHAPE_C, Some("q"), 3);

    let rows = w.all_leads();
    let rare = rows.iter().find(|r| r.rule == "lead.rare").expect("rare");
    let common_a = rows
        .iter()
        .find(|r| r.rule == "lead.common" && r.shape_key == SHAPE_A)
        .expect("common on A");
    assert!(
        rare.rank > common_a.rank,
        "rare {} !> common {}",
        rare.rank,
        common_a.rank
    );

    // The ranked list puts the rare lead first.
    let ranked = w.read(|conn| {
        sleads::list(
            conn,
            &LeadQuery {
                states: &[LeadState::Open],
                ..LeadQuery::default()
            },
        )
        .expect("ranked")
    });
    assert_eq!(ranked[0].rule, "lead.rare");
}

#[test]
fn scanning_an_endpoint_lowers_its_leads() {
    let w = world();
    raise(&w, RULE, 8, SHAPE_A, Some("q"), 1);
    let before = w.all_leads()[0].rank;

    mark_scanned(&w, SHAPE_A);
    let n = rerank(&w);
    assert_eq!(n, 1);

    let after = w.all_leads()[0].rank;
    assert!(after < before, "{after} !< {before}");
    assert!(
        after.mul_add(2.0, -before).abs() < 1e-9,
        "a scan halves the rank"
    );
}

// ---- The three dismiss scopes ---------------------------------------------------------

#[test]
fn dismiss_scope_lead_hides_only_that_lead_and_is_idempotent() {
    let w = world();
    let q = raise(&w, RULE, 5, SHAPE_A, Some("q"), 1).raised[0].id;
    raise(&w, RULE, 5, SHAPE_A, Some("id"), 1); // a second point, same rule+endpoint

    let done = dismiss(&w, q, DismissScope::Lead);
    assert!(done.new);
    assert_eq!(done.hidden, 1);
    assert_eq!(w.lead(q).state, LeadState::Dismissed);
    let id_lead = w
        .all_leads()
        .into_iter()
        .find(|r| r.point.as_ref().is_some_and(|p| p.id == "query:id"))
        .expect("id lead");
    assert_eq!(id_lead.state, LeadState::Open, "a sibling point stays open");

    // A dismissal outlives the lead: raising it again stays hidden.
    raise(&w, RULE, 5, SHAPE_A, Some("q"), 2);
    assert_eq!(w.lead(q).state, LeadState::Dismissed);

    // Idempotent: a second dismiss of the same scope hides nothing new.
    let again = dismiss(&w, q, DismissScope::Lead);
    assert!(!again.new);
    assert_eq!(again.hidden, 0);
}

#[test]
fn dismiss_scope_endpoint_hides_the_rule_on_that_endpoint_only() {
    let w = world();
    let q_a = raise(&w, RULE, 5, SHAPE_A, Some("q"), 1).raised[0].id;
    raise(&w, RULE, 5, SHAPE_A, Some("id"), 1);
    let q_b = raise(&w, RULE, 5, SHAPE_B, Some("q"), 2).raised[0].id;

    let done = dismiss(&w, q_a, DismissScope::Endpoint);
    assert_eq!(done.hidden, 2, "both points on the endpoint");
    for r in w.all_leads() {
        if r.shape_key == SHAPE_A {
            assert_eq!(r.state, LeadState::Dismissed);
        }
    }
    assert_eq!(
        w.lead(q_b).state,
        LeadState::Open,
        "another endpoint stays open"
    );

    // A new point of the rule on the dismissed endpoint stays hidden.
    raise(&w, RULE, 5, SHAPE_A, Some("new"), 3);
    let new_lead = w
        .all_leads()
        .into_iter()
        .find(|r| r.point.as_ref().is_some_and(|p| p.id == "query:new"))
        .expect("new lead");
    assert_eq!(new_lead.state, LeadState::Dismissed);
}

#[test]
fn dismiss_scope_rule_hides_the_rule_everywhere() {
    let w = world();
    let a = raise(&w, RULE, 5, SHAPE_A, Some("q"), 1).raised[0].id;
    raise(&w, RULE, 5, SHAPE_B, Some("q"), 2);
    raise(&w, "lead.other", 5, SHAPE_A, Some("q"), 1); // a different rule

    let done = dismiss(&w, a, DismissScope::Rule);
    assert_eq!(done.hidden, 2, "the rule on every endpoint");
    for r in w.all_leads() {
        match r.rule.as_str() {
            RULE => assert_eq!(r.state, LeadState::Dismissed),
            _ => assert_eq!(r.state, LeadState::Open, "another rule stays open"),
        }
    }
    // The rule on a brand-new endpoint stays hidden.
    raise(&w, RULE, 5, SHAPE_C, Some("q"), 3);
    let c = w
        .all_leads()
        .into_iter()
        .find(|r| r.rule == RULE && r.shape_key == SHAPE_C)
        .expect("c lead");
    assert_eq!(c.state, LeadState::Dismissed);
}

// ---- Promote --------------------------------------------------------------------------

#[test]
fn promote_makes_one_finding_with_the_note_and_the_leads_flows() {
    let w = world();
    let id = raise(&w, RULE, 5, SHAPE_A, Some("q"), 1).raised[0].id;
    // A second flow so the finding carries both as evidence.
    raise(&w, RULE, 5, SHAPE_A, Some("q"), 2);

    let promoted = promote(&w, id, Some("looks real"));
    assert!(promoted.finding.new);

    // One finding, with the lead's shape, source and note.
    let findings = w.read(|conn| sfindings::list(conn, &FindingQuery::default()).expect("list"));
    assert_eq!(findings.len(), 1);
    let f = &findings[0];
    assert_eq!(f.check_id, RULE);
    assert_eq!(f.source, FindingSource::Lead);
    assert_eq!(f.severity, Severity::Info);
    assert_eq!(f.confidence, Confidence::Tentative);
    assert_eq!(f.note.as_deref(), Some("looks real"));
    assert_eq!(f.point.as_ref().map(|p| p.id.as_str()), Some("query:q"));
    assert_eq!(f.endpoint.shape_key, SHAPE_A);

    // The lead's flows are its evidence.
    let fid = f.id;
    let evidence = w.read(move |conn| sfindings::evidence(conn, fid, 10).expect("evidence"));
    let flows: Vec<_> = evidence.iter().filter_map(|e| e.flow).collect();
    assert_eq!(flows, vec![FlowId(1), FlowId(2)]);

    // The lead is marked promoted and linked to the finding.
    let lead = w.lead(id);
    assert_eq!(lead.state, LeadState::Promoted);
    assert_eq!(lead.promoted_finding, Some(f.id));
}

#[test]
fn promoting_twice_is_one_finding() {
    let w = world();
    let id = raise(&w, RULE, 5, SHAPE_A, Some("q"), 1).raised[0].id;
    let first = promote(&w, id, Some("looks real"));
    assert!(first.finding.new);
    let second = promote(&w, id, None);
    assert!(!second.finding.new, "the second promote merged");
    assert_eq!(second.finding.id, first.finding.id);

    let count = w.read(|conn| sfindings::count(conn, &FindingQuery::default()).expect("count"));
    assert_eq!(count, 1, "promoting twice is one finding");
    // The note from the first promote is kept (a None note does not clear it).
    let f = w.read(move |conn| {
        sfindings::get(conn, first.finding.id)
            .expect("get")
            .expect("f")
    });
    assert_eq!(f.note.as_deref(), Some("looks real"));
}

/// Adds flow `id`: `scheme` on 127.0.0.1:`port` (test constants only).
fn add_flow(w: &World, id: u64, scheme: &'static str, port: u16) {
    let sql = format!(
        "INSERT INTO flows (id, state, origin, provenance, started_at, scheme, host, \
         host_rev, port, method, path, status, noise) \
         VALUES ({id}, 'complete', 'scan', 'originated', {id}, '{scheme}', '127.0.0.1', \
         '1.0.0.721', {port}, 'GET', '/p', 200, 'none');"
    );
    w.read(move |conn| conn.execute_batch(&sql).expect("flow"));
}

/// Promotes the lead raised on flow `flow` (an endpoint at `port`) and
/// returns the promoted finding's endpoint scheme.
fn promoted_scheme(w: &World, flow: u64, port: u16) -> String {
    let id = raise_on_port(w, RULE, 5, SHAPE_A, Some("q"), flow, port).raised[0].id;
    let promoted = promote(w, id, None);
    let fid = promoted.finding.id;
    w.read(move |conn| sfindings::get(conn, fid).expect("get").expect("finding"))
        .endpoint
        .scheme
}

#[test]
fn a_promoted_plain_http_lead_on_another_port_stays_http() {
    let w = world();
    add_flow(&w, 7, "http", 8080);
    assert_eq!(promoted_scheme(&w, 7, 8080), "http");
}

#[test]
fn a_promoted_https_lead_on_another_port_stays_https() {
    let w = world();
    add_flow(&w, 8, "https", 8443);
    assert_eq!(promoted_scheme(&w, 8, 8443), "https");
}

#[test]
fn a_promoted_lead_with_no_flow_left_falls_back_to_the_port() {
    let w = world();
    // Flow 99 is not in the store, so the lead links no flow.
    assert_eq!(promoted_scheme(&w, 99, 80), "http");
}
