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
use teapot_engine::capture::bus::{BusConfig, EngineEvent, Event, EventBus, EventKind, Item};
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

// bn-33mr9: the OAuth flow rules, over the same fixture.
#[path = "leads_oauth.rs"]
mod oauth_rules;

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
    // bn-2nmj: the bus the leads engine publishes on.
    bus: EventBus,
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
            .run_on_writer(move |conn, _, _, _| {
                teapot_store::writer::WriterJobOutcome::invalidated(f(conn))
            })
            .expect("writer")
    }

    fn all_leads(&self) -> Vec<LeadRow> {
        self.read(|conn| sleads::list(conn, &LeadQuery::default()).expect("list"))
    }

    fn lead(&self, id: i64) -> LeadRow {
        self.read(move |conn| sleads::get(conn, id).expect("get").expect("a lead"))
    }
}

/// Out of scope and in progress: one more than the rules that compare flows
/// come back to (bn-3k31k).
const FLOOD: u64 = 4_097;
/// The runs in which each of them, and one flow more, has its turn.
const TURNS: u64 = FLOOD / 64 + 2;

/// Plants [`FLOOD`] flows after `last`, none sent on yet, so that each may
/// still be moved into scope. The site map is past them. Returns the id of the
/// last one.
fn flood_out_of_scope(w: &World, last: u64) -> u64 {
    let end = last + FLOOD;
    w.read(move |conn| {
        let headers = teapot_core::flow::Headers::default().to_blob();
        let tx = conn.transaction().expect("begin");
        for id in last + 1..=end {
            let id = i64::try_from(id).expect("id");
            tx.execute(
                "INSERT INTO flows (id, state, origin, provenance, started_at, scheme, host, \
                 host_rev, port, method, path, noise) VALUES (?1, 'live', 'proxy', 'relayed', ?1, \
                 'https', 'other.example', 'elpmaxe.rehto', 443, 'GET', '/', 'none')",
                [id],
            )
            .expect("flow");
            tx.execute(
                "INSERT INTO messages (flow_id, kind, method, target, version, headers, \
                 raw_head, started_at) VALUES (?1, 'request', X'474554', X'2f', \
                 X'485454502f312e31', ?2, X'', ?1)",
                (id, &headers),
            )
            .expect("message");
        }
        tx.execute(
            "UPDATE sitemap_state SET watermark = ?1",
            [i64::try_from(end).expect("id")],
        )
        .expect("watermark");
        tx.commit().expect("commit");
    });
    end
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
            teapot_store::writer::WriterJobOutcome::changed(
                (),
                (1..=6).map(teapot_core::flow::FlowId).collect(),
            )
        })
        .expect("writer");
    let bus = EventBus::new(BusConfig::default(), Counters::shared());
    let clock = LabClock::default().shared();
    let recorder = Arc::new(Recorder::new(handle.clone(), clock.clone(), bus.clone()));
    let leads = Arc::new(Leads::new(handle, clock, bus.clone(), recorder));
    World {
        _tmp: tmp,
        _acquired: acquired,
        supervisor,
        leads,
        bus,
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

// ---- The lead mark's push (bn-2nmj) ------------------------------------------------------

/// The flows the `LeadFlows` events say, one entry per event, since the last
/// call.
fn mark_events(events: &teapot_engine::capture::notify::ThreadSubscription) -> Vec<Vec<u64>> {
    let mut items = Vec::new();
    events.drain_into(&mut items, usize::MAX);
    items
        .iter()
        .filter_map(|item| match item {
            Item::Event(Event {
                kind: EventKind::Engine(EngineEvent::LeadFlows { flows }),
                ..
            }) => Some(flows.iter().map(|f| f.0).collect()),
            _ => None,
        })
        .collect()
}

#[test]
fn a_lead_raised_after_the_row_was_sent_publishes_the_flow_once() {
    let w = world();
    let events = w.bus.subscribe_thread(None);
    raise(&w, RULE, 5, SHAPE_A, Some("q"), 1);
    assert_eq!(mark_events(&events), vec![vec![1]], "a new open lead");
    // The same lead on the same flow again: nothing is newly linked.
    raise(&w, RULE, 5, SHAPE_A, Some("q"), 1);
    assert_eq!(mark_events(&events).len(), 0);
    // The same lead on another flow: that flow only.
    raise(&w, RULE, 5, SHAPE_A, Some("q"), 2);
    assert_eq!(mark_events(&events), vec![vec![2]]);
    w.supervisor.shutdown().expect("writer");
}

#[test]
fn a_re_raise_that_a_dismissal_keeps_hidden_publishes_nothing() {
    let w = world();
    let q = raise(&w, RULE, 5, SHAPE_A, Some("q"), 1).raised[0].id;
    dismiss(&w, q, DismissScope::Lead);
    let events = w.bus.subscribe_thread(None);
    raise(&w, RULE, 5, SHAPE_A, Some("q"), 2);
    assert_eq!(w.lead(q).state, LeadState::Dismissed);
    assert!(mark_events(&events).is_empty(), "the flow gains no mark");
    w.supervisor.shutdown().expect("writer");
}

#[test]
fn dismiss_and_promote_publish_the_flows_of_the_leads_they_close() {
    let w = world();
    let a = raise(&w, RULE, 5, SHAPE_A, Some("q"), 1).raised[0].id;
    let b = raise(&w, RULE, 5, SHAPE_A, Some("id"), 1).raised[0].id;
    raise(&w, RULE, 5, SHAPE_B, Some("q"), 3);
    let c = raise(&w, "lead.cors", 5, SHAPE_C, None, 4).raised[0].id;
    let events = w.bus.subscribe_thread(None);
    // Dismissing A: flow 1 is named; B still holds it, so the store still
    // marks it (the tail computes `has_lead` from the store).
    dismiss(&w, a, DismissScope::Lead);
    assert_eq!(mark_events(&events), vec![vec![1]]);
    assert!(w.read(|conn| sleads::has_lead(conn, FlowId(1)).expect("has")));
    // Dismissing B too: flow 1 loses its last open lead.
    dismiss(&w, b, DismissScope::Lead);
    assert_eq!(mark_events(&events), vec![vec![1]]);
    assert!(!w.read(|conn| sleads::has_lead(conn, FlowId(1)).expect("has")));
    // The same dismissal again hides nothing: no event.
    dismiss(&w, b, DismissScope::Lead);
    assert_eq!(mark_events(&events).len(), 0);
    // A rule-wide dismissal names the flows of every lead it hides.
    dismiss(&w, a, DismissScope::Rule);
    assert_eq!(mark_events(&events), vec![vec![3]]);
    // Promoting an open lead names its flows; promoting a hidden one, none.
    promote(&w, c, None);
    assert_eq!(mark_events(&events), vec![vec![4]]);
    w.supervisor.shutdown().expect("writer");
}

// ---- Cross-flow rules (bn-mnn6) ----------------------------------------------------
//
// `teapot_engine::leads::cross`: a value that differs between two sessions on
// one endpoint, and endpoints a script names that nobody requested. The first
// group runs `Cross::run` over a store with planted flows and site-map nodes
// (cost, bounds, merging, redaction); the second runs a real engine against
// the testbed and a planted script server on loopback (where the rules run,
// what the follow-ups are, that nothing is sent).

// Path templates are written `/orders/{id}`; they are not format strings.
#[allow(clippy::literal_string_with_formatting_args)]
mod cross_rules {
    use std::collections::BTreeSet;
    use std::fmt::Write as _;
    use std::io::{Read as _, Write as _};
    use std::net::{SocketAddr, TcpListener, TcpStream};
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Mutex, mpsc};
    use std::thread::JoinHandle;

    use serde_json::Value;
    use teapot_api::registry::argv::Catalog;
    use teapot_api::registry::{ClientKind, CollectItems, Confirmation};
    use teapot_api::socket::client::{ClientConfig, Connection};
    use teapot_api::socket::protocol::Hello;
    use teapot_core::dirs::Env;
    use teapot_core::flow::Headers;
    use teapot_core::scope::{Scope, ScopeEntry};
    use teapot_core::shape::{self, Input};
    use teapot_engine::engine::{self, EngineError, EngineOptions, Started, Stopped};
    use teapot_engine::leads::MAX_LEADS;
    use teapot_engine::leads::cross::{
        BUNDLE_RULE, CapacityStatus, Cross, CrossError, Dropped, MAX_CANDIDATES, MAX_ENDPOINTS,
        MAX_FLOWS, MAX_PARAMS, MAX_SESSIONS, MAX_VALUES, MAX_WALK, Outcome, SESSION_RULE,
    };
    use teapot_store::blob::BodyEnd;
    use teapot_store::open::open_read;
    use teapot_test_support::sock::bounded_within;
    use teapot_testbed::endpoints::app::{spa, state};
    use teapot_testbed::server::Testbed;

    use super::{
        Arc, Duration, LeadQuery, LeadRow, ProjectDir, TURNS, World, flood_out_of_scope, json,
        sleads, world,
    };

    /// A hang guard for every wait here, not a performance bound.
    const GUARD: Duration = Duration::from_secs(90);

    // ---- Planted flows in a store ---------------------------------------------------

    fn scope() -> Arc<Scope> {
        Arc::new(
            Scope::from_entries(vec![ScopeEntry::parse("shop.example").expect("entry")])
                .expect("scope"),
        )
    }

    /// The shape key and template of a GET of `target` on `shop.example`.
    fn shape_of(target: &str) -> (String, String) {
        let input = Input::new(b"GET", "https", "shop.example", 443, target.as_bytes());
        let analysis = shape::analyze(&input);
        (
            analysis.shape.key().as_str().to_owned(),
            analysis.shape.template().to_owned(),
        )
    }

    /// One flow of `session` (or none) asking for `target` (path and
    /// query), a node for its shape when there is none, and the site map's
    /// watermark moved up to the flow.
    fn plant(w: &World, id: u64, session: Option<&str>, target: &str, cookie: Option<&str>) {
        let (key, template) = shape_of(target);
        let (path, query) = target
            .split_once('?')
            .map_or((target, None), |(p, q)| (p, Some(q)));
        let headers: Headers = cookie
            .map(|c| ("Cookie", c.as_bytes().to_vec()))
            .into_iter()
            .collect();
        let blob = headers.to_blob();
        let session = session.map(str::to_owned);
        let (path, query, target) = (path.to_owned(), query.map(str::to_owned), target.to_owned());
        w.read(move |conn| {
            conn.execute(
                "INSERT OR IGNORE INTO sitemap_nodes (shape_key, scheme, host, port, method, \
                 template, count, sessions) VALUES (?1, 'https', 'shop.example', 443, 'GET', ?2, \
                 1, '[\"alice\",\"bob\"]')",
                (&key, &template),
            )
            .expect("node");
            conn.execute(
                "INSERT INTO flows (id, state, origin, provenance, started_at, scheme, host, \
                 host_rev, port, method, path, query, status, noise, session) \
                 VALUES (?1, 'complete', 'proxy', 'relayed', ?1, 'https', 'shop.example', \
                 'elpmaxe.pohs', 443, 'GET', ?2, ?3, 200, 'none', ?4)",
                (i64::try_from(id).expect("id"), &path, &query, &session),
            )
            .expect("flow");
            conn.execute(
                "INSERT INTO messages (flow_id, kind, method, target, version, headers, \
                 raw_head, started_at) VALUES (?1, 'request', X'474554', ?2, X'485454502f312e31', ?3, X'', ?1)",
                (i64::try_from(id).expect("id"), target.as_bytes(), &blob),
            )
            .expect("message");
            conn.execute(
                "UPDATE sitemap_state SET watermark = ?1",
                [i64::try_from(id).expect("id")],
            )
            .expect("watermark");
        });
    }

    #[allow(
        clippy::used_underscore_binding,
        reason = "the fixture's temp dir: its path is the project"
    )]
    fn cross_for(w: &World) -> Cross {
        Cross::new(ProjectDir::new(w._tmp.path()))
    }

    fn cross_leads(w: &World) -> Vec<LeadRow> {
        w.all_leads()
            .into_iter()
            .filter(|l| l.rule.starts_with("cross."))
            .collect()
    }

    fn points(rows: &[LeadRow]) -> BTreeSet<String> {
        rows.iter()
            .filter_map(|l| l.point.as_ref().map(|p| p.id.clone()))
            .collect()
    }

    /// Every field of the row a person reads: nothing from the wire in it.
    fn text_of(rows: &[LeadRow]) -> String {
        rows.iter()
            .map(|l| {
                format!(
                    "{}|{}|{}|{}|{}",
                    l.title,
                    l.detail,
                    l.follow_up.as_deref().unwrap_or(""),
                    l.point
                        .as_ref()
                        .map_or_else(String::new, |p| p.point.to_string()),
                    l.template
                )
            })
            .collect::<Vec<_>>()
            .join("\n")
    }

    fn parses(line: &str) {
        let catalog = Catalog::new(teapot_api::commands::all().expect("valid"), Vec::new())
            .expect("the catalog builds");
        let rest = line
            .strip_prefix("teapot ")
            .unwrap_or_else(|| panic!("not a teapot command: {line}"));
        catalog
            .parse_line(rest)
            .unwrap_or_else(|e| panic!("`{line}` does not parse: {e:?}"));
    }

    #[test]
    fn different_values_in_two_sessions_are_one_lead_per_parameter_and_run_twice_adds_nothing() {
        let w = world();
        plant(
            &w,
            7,
            Some("alice"),
            "/orders/1001?ref=MARKER-ALICE-7731",
            Some("sid=COOKIE-ALICE-5521"),
        );
        plant(
            &w,
            8,
            Some("bob"),
            "/orders/1003?ref=MARKER-BOB-9918",
            Some("sid=COOKIE-BOB-6642"),
        );
        let cross = cross_for(&w);
        let first = cross.run(&w.leads, scope()).expect("run");
        assert_eq!(first.raised, 2, "{first:?}");
        let rows = cross_leads(&w);
        assert_eq!(
            points(&rows),
            BTreeSet::from(["path:id".to_owned(), "query:ref".to_owned()])
        );
        for row in &rows {
            assert_eq!(row.rule, SESSION_RULE);
            assert_eq!(row.source.as_str(), "cross");
            assert_eq!(row.state.as_str(), "open");
            assert_eq!(row.weight, 6);
            assert_eq!(row.seen, 1);
            assert_eq!(row.template, "/orders/{id}");
            let follow_up = row.follow_up.as_deref().expect("a follow-up");
            assert_eq!(
                follow_up,
                "teapot authz compare host:shop.example path:/orders --sessions alice,bob"
            );
            parses(follow_up);
        }
        // No value, no cookie, no session credential in anything a person reads.
        let everything = format!(
            "{}{}",
            text_of(&rows),
            serde_json::to_string(&rows).expect("json")
        );
        for secret in [
            "MARKER-ALICE-7731",
            "MARKER-BOB-9918",
            "COOKIE-ALICE-5521",
            "COOKIE-BOB-6642",
        ] {
            assert!(!everything.contains(secret), "{secret} is in a lead");
        }
        let said = text_of(&rows);
        for id in ["1001", "1003"] {
            assert!(!said.contains(id), "{id} is in a lead: {said}");
        }
        // The cookie differs between the sessions and is never a lead.
        assert!(!points(&rows).iter().any(|p| p.contains("sid")));

        // A second run with nothing new reads nothing and raises nothing.
        let second = cross.run(&w.leads, scope()).expect("run");
        assert_eq!(second.flows, 0, "{second:?}");
        assert_eq!(second.walked, 0);
        assert_eq!(second.raised, 0);
        // A third value in a session changes nothing either: the lead exists.
        plant(
            &w,
            9,
            Some("alice"),
            "/orders/1002?ref=MARKER-ALICE-0002",
            None,
        );
        let third = cross.run(&w.leads, scope()).expect("run");
        assert_eq!(third.flows, 1);
        assert_eq!(third.raised, 0, "{third:?}");
        // A restart starts with empty counters and reconstructs the table
        // from stored flows. Existing leads are counted without being raised again.
        let restarted = cross_for(&w);
        assert_eq!(restarted.capacity_status(), CapacityStatus::default());
        let replay = restarted.run(&w.leads, scope()).expect("run");
        assert_eq!(replay.raised, 0, "{replay:?}");
        assert_eq!(replay.known, 2, "{replay:?}");
        assert_eq!(restarted.capacity_status(), cross.capacity_status());
        let rows = cross_leads(&w);
        assert_eq!(rows.len(), 2);
        assert!(rows.iter().all(|r| r.seen == 1), "seen is not inflated");
    }

    #[test]
    fn the_same_values_in_two_sessions_and_one_session_alone_raise_nothing() {
        let w = world();
        plant(&w, 7, Some("alice"), "/orders/1001", None);
        plant(&w, 8, Some("bob"), "/orders/1001", None);
        plant(&w, 9, Some("alice"), "/orders/1002", None);
        plant(&w, 10, Some("alice"), "/lonely/5", None);
        let out = cross_for(&w).run(&w.leads, scope()).expect("run");
        // bob saw 1001 only, alice 1001 and 1002: the sets differ.
        assert_eq!(out.raised, 1, "{out:?}");
        let w = world();
        plant(&w, 7, Some("alice"), "/orders/1001", None);
        plant(&w, 8, Some("bob"), "/orders/1001", None);
        let out = cross_for(&w).run(&w.leads, scope()).expect("run");
        assert_eq!(out.raised, 0, "{out:?}");
        assert_eq!(cross_leads(&w).len(), 0);
    }

    /// bn-46z5: the site map folds flows one by one, so the first session's
    /// flow on an endpoint is walked while its node lists that session
    /// only (the usual order: a tester browses as one user, later as
    /// another). Its values are kept, and the second session's flow, folded
    /// later, is compared with them.
    #[test]
    fn a_session_walked_before_the_endpoint_has_a_second_session_is_still_compared() {
        let w = world();
        let (key, template) = shape_of("/orders/1001");
        let set_sessions = |sessions: &'static str| {
            let (key, template) = (key.clone(), template.clone());
            w.read(move |conn| {
                conn.execute(
                    "INSERT INTO sitemap_nodes (shape_key, scheme, host, port, method, template, \
                     count, sessions) VALUES (?1, 'https', 'shop.example', 443, 'GET', ?2, 1, ?3) \
                     ON CONFLICT (shape_key) DO UPDATE SET sessions = excluded.sessions",
                    (&key, &template, sessions),
                )
                .expect("node");
            });
        };
        set_sessions("[\"alice\"]");
        plant(&w, 7, Some("alice"), "/orders/1001", None);
        let cross = cross_for(&w);
        let first = cross.run(&w.leads, scope()).expect("run");
        assert_eq!((first.flows, first.raised), (1, 0), "{first:?}");
        // Bob's flow is folded: the node now lists both sessions.
        set_sessions("[\"alice\",\"bob\"]");
        plant(&w, 8, Some("bob"), "/orders/1003", None);
        let second = cross.run(&w.leads, scope()).expect("run");
        assert_eq!((second.flows, second.raised), (1, 1), "{second:?}");
        let rows = cross_leads(&w);
        assert_eq!(points(&rows), BTreeSet::from(["path:id".to_owned()]));
        assert_eq!(rows[0].rule, SESSION_RULE);
        assert_eq!(
            rows[0].follow_up.as_deref(),
            Some("teapot authz compare host:shop.example path:/orders --sessions alice,bob")
        );
    }

    /// bn-3li3: `settled` (what `leads list --wait` waits on for the cross
    /// rules) follows the walk once what it read is raised, and never passes
    /// the site map's watermark: a flow stored but not folded is not settled
    /// until the map has folded it and the walk has had its pass.
    #[test]
    fn settled_follows_the_walk_and_never_passes_the_site_map() {
        let w = world();
        let cross = cross_for(&w);
        assert_eq!(cross.settled(), 0);
        plant(&w, 7, Some("alice"), "/orders/1001", None);
        cross.run(&w.leads, scope()).expect("run");
        assert_eq!(cross.settled(), 7);
        // Bob's flow is stored; the site map has not folded it.
        plant(&w, 8, Some("bob"), "/orders/1003", None);
        let fold = |to: i64| {
            w.read(move |conn| {
                conn.execute("UPDATE sitemap_state SET watermark = ?1", [to])
                    .expect("watermark");
            });
        };
        fold(7);
        let held = cross.run(&w.leads, scope()).expect("run");
        assert_eq!((held.flows, cross.settled()), (0, 7));
        assert_eq!(cross_leads(&w).len(), 0);
        // Folded: walked, its lead raised, settled.
        fold(8);
        let ran = cross.run(&w.leads, scope()).expect("run");
        assert_eq!((ran.flows, ran.raised, cross.settled()), (1, 1, 8));
        assert_eq!(cross_leads(&w).len(), 1);
    }

    /// th-223nbq: flows out of scope take no place among those the rules come
    /// back to, however many there are.
    #[test]
    fn flows_out_of_scope_do_not_displace_one_in_scope_that_has_not_ended() {
        let w = world();
        let cross = cross_for(&w);
        plant(&w, 7, Some("alice"), "/orders/1001", None);
        plant(&w, 8, Some("bob"), "/orders/1003", None);
        let change = |sql: &'static str| {
            w.read(move |conn| conn.execute_batch(sql).expect("sql"));
        };
        change("UPDATE flows SET state = 'intercepted', status = NULL WHERE id = 7");
        let last = flood_out_of_scope(&w, 8);
        while cross.settled() < last {
            let out = cross.run(&w.leads, scope()).expect("run");
            assert!(out.walked > 0, "{out:?}");
        }
        assert_eq!(cross_leads(&w).len(), 0);
        change("UPDATE flows SET state = 'complete', status = 200 WHERE id = 7");
        for _ in 0..TURNS {
            cross.run(&w.leads, scope()).expect("run");
        }
        assert_eq!(
            points(&cross_leads(&w)),
            BTreeSet::from(["path:id".to_owned()])
        );
    }

    /// th-223nbq, round 2: the scope at a flow's end decides. The host is out
    /// of scope while the request is on its way, and still when the response
    /// head is in.
    #[test]
    fn a_flow_whose_host_leaves_the_scope_and_comes_back_is_read_at_its_end() {
        let elsewhere = || {
            Arc::new(
                Scope::from_entries(vec![ScopeEntry::parse("other.example").expect("entry")])
                    .expect("scope"),
            )
        };
        let w = world();
        let cross = cross_for(&w);
        plant(&w, 7, Some("alice"), "/orders/1001", None);
        for sql in [
            "UPDATE flows SET state = 'live', status = NULL WHERE id = 7; \
             INSERT INTO messages (flow_id, kind, method, target, version, headers, raw_head, \
             started_at) SELECT flow_id, 'request_sent', method, target, version, headers, X'', 7 \
             FROM messages WHERE flow_id = 7;",
            "UPDATE flows SET status = 200 WHERE id = 7; \
             UPDATE messages SET body_done_at = 7 WHERE flow_id = 7;",
        ] {
            w.read(move |conn| conn.execute_batch(sql).expect("sql"));
            for _ in 0..2 {
                cross.run(&w.leads, elsewhere()).expect("run");
            }
        }
        w.read(|conn| {
            conn.execute("UPDATE flows SET state = 'complete' WHERE id = 7", [])
                .expect("its end");
        });
        plant(&w, 8, Some("bob"), "/orders/1003", None);
        cross.run(&w.leads, scope()).expect("run");
        assert_eq!(
            points(&cross_leads(&w)),
            BTreeSet::from(["path:id".to_owned()])
        );
    }

    /// bn-3k31k: a flow held out of scope may be sent into it.
    #[test]
    fn a_held_flow_out_of_scope_is_read_when_it_was_moved_into_scope() {
        let w = world();
        let cross = cross_for(&w);
        plant(&w, 7, Some("alice"), "/orders/1001", None);
        plant(&w, 8, Some("bob"), "/orders/1003", None);
        let change = |sql: &'static str| {
            w.read(move |conn| conn.execute_batch(sql).expect("sql"));
        };
        change(
            "UPDATE flows SET state = 'intercepted', status = NULL, host = 'other.example' \
             WHERE id = 7",
        );
        for _ in 0..2 {
            cross.run(&w.leads, scope()).expect("run");
        }
        assert_eq!((cross.settled(), cross_leads(&w).len()), (8, 0));
        change(
            "UPDATE flows SET state = 'complete', status = 200, host = 'shop.example' \
             WHERE id = 7",
        );
        cross.run(&w.leads, scope()).expect("run");
        assert_eq!(
            points(&cross_leads(&w)),
            BTreeSet::from(["path:id".to_owned()])
        );
    }

    #[test]
    fn an_endpoint_with_many_parameters_keeps_the_cap_and_counts_the_rest() {
        let w = world();
        let query = |v: &str| {
            (0..100)
                .map(|i| format!("p{i:03}={v}"))
                .collect::<Vec<_>>()
                .join("&")
        };
        plant(
            &w,
            7,
            Some("alice"),
            &format!("/search?{}", query("one")),
            None,
        );
        plant(
            &w,
            8,
            Some("bob"),
            &format!("/search?{}", query("two")),
            None,
        );
        let out = cross_for(&w).run(&w.leads, scope()).expect("run");
        let cap = u64::try_from(MAX_PARAMS).expect("cap");
        // Each of the two flows drops what is past the cap.
        assert_eq!(out.dropped.params, 2 * (100 - cap), "{out:?}");
        assert_eq!(out.raised, MAX_PARAMS, "{out:?}");
    }

    fn plant_parameter_overflow(w: &World, id: u64) {
        let query = (0..=MAX_PARAMS)
            .map(|i| format!("p{i:03}=a"))
            .collect::<Vec<_>>()
            .join("&");
        plant(w, id, Some("alice"), &format!("/search?{query}"), None);
    }

    fn plant_script(w: &World, id: i64, path: &str, script: String) {
        plant(w, u64::try_from(id).expect("flow id"), None, path, None);
        w.handle()
            .run_on_writer(move |conn, blobs, _, _| {
                let blobs = blobs.expect("blob store");
                let mut body = blobs.writer();
                body.write(script.as_bytes()).expect("write script");
                let pending = body.finish(BodyEnd::Complete).expect("finish script");
                let stored = blobs.store(conn, pending, id).expect("store script");
                conn.execute(
                    "INSERT INTO messages (flow_id, kind, headers, raw_head, started_at, \
                     body_hash, body_captured, body_observed, body_completeness, body_delivery) \
                     VALUES (?1, 'response', ?2, X'', ?1, ?3, ?4, ?4, 'complete', 'buffered')",
                    (
                        id,
                        Headers::default().to_blob(),
                        &stored.hash.0[..],
                        i64::try_from(stored.captured_len).expect("body length"),
                    ),
                )
                .expect("response");
                conn.execute(
                    "UPDATE flows SET res_content_type = 'application/javascript' WHERE id = ?1",
                    [id],
                )
                .expect("script content type");
                teapot_store::writer::WriterJobOutcome::changed(
                    (),
                    vec![teapot_core::flow::FlowId(
                        u64::try_from(id).expect("flow id"),
                    )],
                )
            })
            .expect("writer");
    }

    fn cross_fault_sql(w: &World, sql: &'static str) {
        w.read(move |conn| conn.execute_batch(sql).expect("fault fixture"));
    }

    fn assert_cross_replay(w: &World, cross: &Cross, last: u64, lead_count: usize) {
        assert_eq!(cross.settled(), last);
        let restarted = cross_for(w);
        assert_eq!(restarted.dropped(), Dropped::default());
        let replay = restarted.run(&w.leads, scope()).expect("replay");
        assert_eq!((replay.raised, replay.known), (0, lead_count), "{replay:?}");
        assert_eq!(replay.dropped, cross.dropped());
        assert_eq!(restarted.capacity_status(), cross.capacity_status());
        assert_eq!(restarted.settled(), last);
        let rows = cross_leads(w);
        assert_eq!(rows.len(), lead_count);
        assert!(rows.iter().all(|row| row.seen == 1), "{rows:?}");
    }

    #[test]
    fn cross_drops_survive_a_later_node_read_failure() {
        let w = world();
        plant_parameter_overflow(&w, 7);
        let mut id = 8;
        for i in 0..=MAX_VALUES {
            plant(&w, id, Some("alice"), &format!("/filters?q={i}"), None);
            id += 1;
        }
        for i in 0..MAX_SESSIONS {
            plant(&w, id, Some(&format!("s{i}")), "/filters?q=100", None);
            id += 1;
        }
        plant(&w, id, Some("alice"), "/later", None);
        // Only node_of reads the template as text. The row walk and scope
        // reads still succeed, and the store can restore the original node.
        cross_fault_sql(
            &w,
            "UPDATE sitemap_nodes SET template = CAST(X'80' AS TEXT) WHERE template = '/later'",
        );
        let cross = cross_for(&w);
        assert!(matches!(
            cross.run(&w.leads, scope()),
            Err(CrossError::Read(_))
        ));
        let expected = Dropped {
            params: 1,
            sessions: 1,
            values: 1,
            ..Dropped::default()
        };
        assert_eq!(cross.dropped(), expected);
        assert_eq!(cross.capacity_status().tracked, 2);
        assert_eq!(cross.settled(), 0);
        cross_fault_sql(
            &w,
            "UPDATE sitemap_nodes SET template = '/later' WHERE template = CAST(X'80' AS TEXT)",
        );
        let retried = cross.run(&w.leads, scope()).expect("retry");
        assert_eq!((retried.flows, retried.raised), (1, 1), "{retried:?}");
        assert_eq!(retried.dropped, Dropped::default());
        assert_eq!(cross.dropped(), expected);
        assert_cross_replay(&w, &cross, id, 1);
    }

    #[test]
    fn cross_drops_survive_a_session_raise_failure() {
        let w = world();
        plant_parameter_overflow(&w, 7);
        plant(&w, 8, Some("alice"), "/filters?a=1&z=1", None);
        plant(&w, 9, Some("bob"), "/filters?a=2&z=2", None);
        cross_fault_sql(
            &w,
            "CREATE TEMP TRIGGER fail_cross_raise BEFORE INSERT ON main.leads WHEN NEW.point_id = 'query:z'
             BEGIN SELECT RAISE(ABORT, 'injected session raise failure'); END",
        );
        let cross = cross_for(&w);
        let err = cross
            .run(&w.leads, scope())
            .expect_err("session raise fails");
        assert!(matches!(err, CrossError::Leads(_)), "{err}");
        assert!(
            err.to_string().contains("injected session raise failure"),
            "{err}"
        );
        assert_eq!(
            points(&cross_leads(&w)),
            BTreeSet::from(["query:a".to_owned()])
        );
        assert_eq!(cross.dropped().params, 1);
        assert_eq!(cross.settled(), 0);
        cross_fault_sql(&w, "DROP TRIGGER temp.fail_cross_raise");
        let retried = cross.run(&w.leads, scope()).expect("retry");
        assert_eq!((retried.flows, retried.raised), (0, 1), "{retried:?}");
        assert_eq!(retried.dropped, Dropped::default());
        assert_eq!(cross.dropped().params, 1);
        assert_eq!(
            points(&cross_leads(&w)),
            BTreeSet::from(["query:a".to_owned(), "query:z".to_owned()])
        );
        assert_cross_replay(&w, &cross, 9, 2);
    }

    #[test]
    fn cross_drops_survive_a_bundle_judgment_failure() {
        let w = world();
        let mut script = String::new();
        for i in 0..=MAX_CANDIDATES {
            let a = char::from(b'a' + u8::try_from(i / 26).expect("letter"));
            let b = char::from(b'a' + u8::try_from(i % 26).expect("letter"));
            writeln!(script, "fetch('/api/route-{a}{b}');").expect("script");
        }
        plant_script(&w, 7, "/first.js", script);
        plant_script(&w, 8, "/second.js", "fetch('/api/new');".to_owned());
        cross_fault_sql(
            &w,
            "CREATE TEMP TRIGGER fail_cross_judge BEFORE INSERT ON main.leads WHEN NEW.template = '/second.js'
             BEGIN SELECT RAISE(ABORT, 'injected bundle judgment failure'); END",
        );
        let cross = cross_for(&w);
        let err = cross
            .run(&w.leads, scope())
            .expect_err("bundle judgment fails");
        assert!(matches!(err, CrossError::Leads(_)), "{err}");
        assert!(
            err.to_string().contains("injected bundle judgment failure"),
            "{err}"
        );
        let rows = cross_leads(&w);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].template, "/first.js");
        assert_eq!(cross.dropped().urls, 1);
        assert_eq!(cross.settled(), 0);
        cross_fault_sql(&w, "DROP TRIGGER temp.fail_cross_judge");
        let retried = cross.run(&w.leads, scope()).expect("retry");
        assert_eq!((retried.flows, retried.raised), (0, 1), "{retried:?}");
        assert_eq!(retried.dropped, Dropped::default());
        assert_eq!(cross.dropped().urls, 1);
        assert!(
            cross_leads(&w)
                .iter()
                .any(|row| row.template == "/second.js")
        );
        assert_cross_replay(&w, &cross, 8, 2);
    }

    #[test]
    fn a_flow_out_of_scope_or_of_no_session_or_already_compared_raises_nothing() {
        let w = world();
        // Out of scope: the scope names another host.
        plant(&w, 7, Some("alice"), "/orders/1001", None);
        plant(&w, 8, Some("bob"), "/orders/1003", None);
        let other = Arc::new(
            Scope::from_entries(vec![ScopeEntry::parse("other.example").expect("entry")])
                .expect("scope"),
        );
        let out = cross_for(&w).run(&w.leads, other).expect("run");
        assert_eq!(out.raised, 0, "{out:?}");
        // No session on either flow.
        let w = world();
        plant(&w, 7, None, "/orders/1001", None);
        plant(&w, 8, None, "/orders/1003", None);
        let out = cross_for(&w).run(&w.leads, scope()).expect("run");
        assert_eq!((out.flows, out.raised), (0, 0), "{out:?}");
        // The shape has authz results: the follow-up has been done.
        let w = world();
        plant(&w, 7, Some("alice"), "/orders/1001", None);
        plant(&w, 8, Some("bob"), "/orders/1003", None);
        let (key, _) = shape_of("/orders/1001");
        w.read(move |conn| {
            conn.execute(
                "INSERT INTO authz_results (shape_key, session, class, at) \
                 VALUES (?1, 'bob', 'denied', 1)",
                [&key],
            )
            .expect("result");
        });
        let out = cross_for(&w).run(&w.leads, scope()).expect("run");
        assert_eq!(out.raised, 0, "{out:?}");
    }

    #[test]
    #[allow(
        clippy::too_many_lines,
        reason = "one scenario: plant 100,000 flows, run to the end, check the bounds"
    )]
    fn a_site_with_100000_endpoints_is_cut_at_the_caps_and_says_what_it_dropped() {
        let w = world();
        let n: u64 = 100_000;
        // Fill the table, then introduce a new endpoint in two sessions.
        // Flood it with further single-session endpoints, then revisit it and
        // the last three endpoints as another session.
        let word = |mut i: u64| {
            let mut s = String::new();
            for _ in 0..5 {
                s.push(char::from(b'a' + u8::try_from(i % 26).expect("digit")));
                i /= 26;
            }
            s
        };
        let blob = Headers::default().to_blob();
        let cap = u64::try_from(MAX_ENDPOINTS).expect("cap");
        let mut rows = (0..n + 6)
            .map(|i| {
                let (j, session, value) = if i < cap {
                    (i, "alice", i)
                } else if i == cap {
                    (n, "alice", 1)
                } else if i == cap + 1 {
                    (n, "bob", 2)
                } else if i < n + 2 {
                    (i - 2, "alice", i)
                } else if i < n + 5 {
                    (n - 3 + i - (n + 2), "bob", 999_999)
                } else {
                    (n, "carol", 3)
                };
                let path = format!("/{}", word(j));
                let target = format!("{path}?p={value}");
                let (key, template) = shape_of(&target);
                (
                    7 + i,
                    path,
                    format!("p={value}"),
                    format!("{key}\t{template}"),
                    session,
                )
            })
            .peekable();
        // bn-3mwa: planted in chunks, one writer job each, with the
        // statements prepared once. `run_on_writer` waits 30 s of real time
        // for its job; the 300,009 rows as one job with a fresh prepare per
        // row took 3 s here and over 30 s on the slow CI runner (`writer:
        // Timeout`). A chunk of 5,000 flows is about 0.07 s here and about
        // 1 s on one core shared with 12 busy processes, far inside the
        // wait. Nothing reads the store until the watermark moves after the
        // last chunk.
        while rows.peek().is_some() {
            let chunk: Vec<_> = rows.by_ref().take(5_000).collect();
            let blob = blob.clone();
            w.read(move |conn| {
                let tx = conn.transaction().expect("tx");
                {
                    let mut node = tx
                        .prepare(
                            "INSERT OR IGNORE INTO sitemap_nodes (shape_key, scheme, host, port, \
                             method, template, count, sessions) VALUES (?1, 'https', \
                             'shop.example', 443, 'GET', ?2, 1, '[\"alice\",\"bob\"]')",
                        )
                        .expect("node statement");
                    let mut flow = tx
                        .prepare(
                            "INSERT INTO flows (id, state, origin, provenance, started_at, scheme, \
                             host, host_rev, port, method, path, query, status, noise, session) \
                             VALUES (?1, 'complete', 'proxy', 'relayed', ?1, 'https', \
                             'shop.example', 'elpmaxe.pohs', 443, 'GET', ?2, ?3, 200, 'none', ?4)",
                        )
                        .expect("flow statement");
                    let mut message = tx
                        .prepare(
                            "INSERT INTO messages (flow_id, kind, method, target, version, \
                             headers, raw_head, started_at) VALUES (?1, 'request', X'474554', ?2, \
                             X'485454502f312e31', ?3, X'', ?1)",
                        )
                        .expect("message statement");
                    for (id, path, query, key_template, session) in &chunk {
                        let (key, template) = key_template.split_once('\t').expect("tab");
                        let id = i64::try_from(*id).expect("id");
                        node.execute((key, template)).expect("node");
                        flow.execute((id, path, query, session)).expect("flow");
                        message
                            .execute((id, format!("{path}?{query}").into_bytes(), &blob))
                            .expect("message");
                    }
                }
                tx.commit().expect("commit");
            });
        }
        w.read(move |conn| {
            conn.execute(
                "UPDATE sitemap_state SET watermark = ?1",
                [i64::try_from(7 + n + 6).expect("n")],
            )
            .expect("watermark");
        });
        let cross = cross_for(&w);
        let mut runs = 0u64;
        let mut flows = 0u64;
        let mut max_lookups = 0usize;
        let mut raised = 0usize;
        let mut capped = 0usize;
        loop {
            let out: Outcome = cross.run(&w.leads, scope()).expect("run");
            // The bounds hold on every run, whatever the store holds.
            assert!(out.flows <= MAX_FLOWS, "{out:?}");
            assert!(out.walked <= MAX_WALK, "{out:?}");
            assert!(out.bodies <= MAX_FLOWS, "{out:?}");
            assert!(out.lookups <= 3 * MAX_FLOWS + 1, "{out:?}");
            max_lookups = max_lookups.max(out.lookups);
            flows += u64::try_from(out.flows).expect("flows");
            raised += out.raised;
            capped += out.capped;
            runs += 1;
            if out.flows == 0 && out.walked == 0 {
                break;
            }
            assert!(runs < 5_000, "the walk does not end");
        }
        assert_eq!(flows, n + 6, "every flow is read once");
        assert!(
            runs >= (n / u64::try_from(MAX_FLOWS).expect("cap")),
            "{runs} runs"
        );
        let dropped = cross.dropped();
        assert_eq!(dropped.endpoints, 0, "a single-session victim is available");
        let capacity = cross.capacity_status();
        assert_eq!(capacity.tracked, MAX_ENDPOINTS);
        assert_eq!(capacity.single_session, MAX_ENDPOINTS - 4);
        assert_eq!((capacity.evicted, capacity.dropped), (n + 1 - cap, 0));
        // The new pair survives the flood, and the last three also raise.
        assert_eq!(raised, 4, "capped {capped}");
        assert!(cross_leads(&w).len() <= MAX_LEADS);
        eprintln!(
            "100000 endpoints: {runs} runs, at most {max_lookups} lookups a run, {dropped:?}"
        );
    }

    // ---- A real engine --------------------------------------------------------------

    /// The user script of the engine tests: sends a request as a session.
    const SCRIPT: &str = r#"local t = require("teapot")
t.command("xlab.send", {
  help = "Sends a request as a session",
  mutates = false,
  level = 1,
  args = {
    { name = "url", type = "string", required = true },
    { name = "session", type = "string" },
  },
}, function(args)
  local ok, r = pcall(t.http.send, { url = args.url, session = args.session })
  if not ok then return { ok = false } end
  return { ok = true, status = r.status }
end)
"#;

    struct Running {
        started: Started,
        thread: JoinHandle<Result<Stopped, EngineError>>,
        project: PathBuf,
    }

    impl Running {
        fn start(root: &Path) -> Self {
            let project = root.join("p");
            std::fs::create_dir_all(project.join(".teapot")).expect("project dir");
            std::fs::create_dir_all(root.join("run")).expect("run dir");
            let scripts = root.join("config/teapot/scripts");
            std::fs::create_dir_all(&scripts).expect("scripts dir");
            std::fs::write(scripts.join("xlab.lua"), SCRIPT).expect("script");
            std::fs::write(
                project.join(".teapot/config.toml"),
                "[proxy]\nport = 0\nworkers = 2\n",
            )
            .expect("config");
            let env = Env::new()
                .with("XDG_RUNTIME_DIR", root.join("run"))
                .with("XDG_DATA_HOME", root.join("data"))
                .with("XDG_STATE_HOME", root.join("state"))
                .with("XDG_CONFIG_HOME", root.join("config"));
            let mut options = EngineOptions::new(ProjectDir::new(&project), env);
            options.handle_signals = false;
            options.log = None;
            let (tx, rx) = mpsc::channel();
            let thread = std::thread::spawn(move || {
                engine::run(options, |started| {
                    tx.send(started.clone()).expect("send started");
                })
            });
            let started = rx.recv_timeout(GUARD).expect("the engine started");
            Self {
                started,
                thread,
                project,
            }
        }

        fn ok(&self, command: &str, args: &Value) -> Value {
            self.envelope(command, args).value
        }

        fn envelope(&self, command: &str, args: &Value) -> teapot_api::registry::Envelope {
            let mut conn = Connection::connect(
                &self.started.control_socket,
                &Hello::new(ClientKind::Cli, None),
                &ClientConfig::default(),
            )
            .expect("control socket");
            conn.call(
                command,
                args,
                Confirmation::Yes,
                &mut CollectItems::default(),
            )
            .unwrap_or_else(|e| panic!("{command}: {e:?}"))
        }

        /// A GET through the proxy; the status.
        fn get(&self, origin: SocketAddr, path: &str) -> u16 {
            let mut stream = bounded_within(
                TcpStream::connect(self.started.listener).expect("connect"),
                GUARD,
            );
            write!(
                stream,
                "GET http://{origin}{path} HTTP/1.1\r\nhost: {origin}\r\nconnection: close\r\n\r\n"
            )
            .expect("write");
            let mut reply = Vec::new();
            stream.read_to_end(&mut reply).expect("read");
            let head = String::from_utf8_lossy(&reply);
            head.get(9..12)
                .and_then(|s| s.parse().ok())
                .unwrap_or_else(|| panic!("not a response: {}", &head[..head.len().min(80)]))
        }

        /// A GET as `session`, sent by the engine.
        fn send_as(&self, origin: SocketAddr, path: &str, session: &str) {
            let out = self.ok(
                "xlab.send",
                &json!({"url": format!("http://{origin}{path}"), "session": session}),
            );
            assert_eq!(out["ok"], true, "{out}");
        }

        fn leads(&self) -> Vec<LeadRow> {
            let conn = open_read(&ProjectDir::new(&self.project)).expect("reader");
            sleads::list(&conn, &LeadQuery::default()).expect("leads")
        }

        /// bn-3li3: `leads list --wait` through the control socket. It
        /// returns once the store writer, the per-flow lead rules, the site
        /// map's fold and the cross-flow rules' walk have passed every flow
        /// stored when it was sent: no poll. The rules of the rows of its
        /// answer (every state), after the check that it did not answer at
        /// its bound.
        fn rules_after_wait(&self) -> Vec<String> {
            let answer = self.envelope("leads.list", &json!({"wait": true, "state": ["all"]}));
            let behind: Vec<_> = answer
                .advice
                .iter()
                .filter(|a| a.kind.starts_with("lead-rules-"))
                .collect();
            assert!(
                behind.is_empty(),
                "the wait ended before the rules caught up: {behind:?}\n{}",
                self.state()
            );
            let listed = answer.value;
            let rows = listed["rows"]
                .as_array()
                .or_else(|| listed["leads"]["rows"].as_array())
                .unwrap_or_else(|| panic!("rows: {listed:#}"));
            let rules: Vec<String> = rows
                .iter()
                .filter_map(|r| r["rule"].as_str().map(str::to_owned))
                .collect();
            let s = self.started.engine.passive.rules().positions();
            assert!(
                !s.ended && !s.paused,
                "the rules were not running: {s:?}\n{}",
                self.state()
            );
            rules
        }

        /// What decides a lead wait, for its failure message: the passive
        /// follower's position, the site map's watermark and nodes (with
        /// the sessions each was seen in), and the flows.
        fn state(&self) -> String {
            let s = self.started.engine.passive.status();
            let conn = open_read(&ProjectDir::new(&self.project)).expect("reader");
            let mark: i64 = conn
                .query_row("SELECT watermark FROM sitemap_state", [], |r| r.get(0))
                .expect("watermark");
            let nodes: Vec<String> = conn
                .prepare("SELECT template, sessions, count FROM sitemap_nodes ORDER BY id")
                .expect("nodes")
                .query_map([], |r| {
                    Ok(format!(
                        "{} sessions={} count={}",
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, i64>(2)?
                    ))
                })
                .expect("nodes")
                .collect::<Result<_, _>>()
                .expect("nodes");
            let flows: Vec<String> = conn
                .prepare("SELECT id, session, path, state, origin FROM flows ORDER BY id")
                .expect("flows")
                .query_map([], |r| {
                    Ok(format!(
                        "{} {:?} {:?} {} {}",
                        r.get::<_, i64>(0)?,
                        r.get::<_, Option<String>>(1)?,
                        r.get::<_, Option<String>>(2)?,
                        r.get::<_, String>(3)?,
                        r.get::<_, String>(4)?
                    ))
                })
                .expect("flows")
                .collect::<Result<_, _>>()
                .expect("flows");
            format!(
                "passive: state={} decided={} newest={} watermark={}\nsite map watermark: {mark}\nnodes: {nodes:#?}\nflows: {flows:#?}",
                s.state, s.decided, s.newest, s.watermark
            )
        }

        fn stop(self) {
            self.started.shutdown.request();
            self.thread
                .join()
                .expect("engine thread")
                .expect("engine stopped cleanly");
        }
    }

    fn exchange(at: SocketAddr, request: &str) -> String {
        let mut stream = bounded_within(TcpStream::connect(at).expect("connect"), GUARD);
        stream.write_all(request.as_bytes()).expect("write");
        let mut got = Vec::new();
        stream.read_to_end(&mut got).expect("read");
        String::from_utf8_lossy(&got).into_owned()
    }

    /// Logs `user` in straight to the testbed; the `sid` value.
    fn testbed_login(at: SocketAddr, user: &str, password: &str) -> String {
        let form = exchange(
            at,
            &format!("GET /app/login HTTP/1.1\r\nHost: {at}\r\nConnection: close\r\n\r\n"),
        );
        let marker = "name=\"csrf_token\" value=\"";
        let start = form.find(marker).expect("a token") + marker.len();
        let token = &form[start..start + form[start..].find('"').expect("quote")];
        let body =
            format!("username={user}&password={password}&csrf_token={token}&next=%2Fapp%2Faccount");
        let posted = exchange(
            at,
            &format!(
                "POST /app/login HTTP/1.1\r\nHost: {at}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            ),
        );
        let line = posted
            .lines()
            .find(|l| l.to_ascii_lowercase().starts_with("set-cookie: sid="))
            .unwrap_or_else(|| panic!("no session cookie: {posted}"));
        line["set-cookie: sid=".len()..]
            .split(';')
            .next()
            .expect("value")
            .trim()
            .to_owned()
    }

    /// A small origin on loopback that serves fixed bodies and logs the paths
    /// it was asked for.
    struct Planted {
        addr: SocketAddr,
        seen: Arc<Mutex<Vec<String>>>,
        stop: Arc<AtomicBool>,
        thread: Option<JoinHandle<()>>,
    }

    impl Planted {
        fn start(routes: Vec<(&'static str, &'static str, Vec<u8>)>) -> Self {
            let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
            listener.set_nonblocking(true).expect("nonblocking");
            let addr = listener.local_addr().expect("addr");
            let seen = Arc::new(Mutex::new(Vec::new()));
            let stop = Arc::new(AtomicBool::new(false));
            let (log, flag) = (Arc::clone(&seen), Arc::clone(&stop));
            let thread = std::thread::spawn(move || {
                while !flag.load(Ordering::Acquire) {
                    let Ok((stream, _)) = listener.accept() else {
                        std::thread::sleep(Duration::from_millis(5));
                        continue;
                    };
                    stream.set_nonblocking(false).expect("blocking");
                    let mut stream = bounded_within(stream, Duration::from_secs(10));
                    let mut head = Vec::new();
                    let mut byte = [0_u8; 1];
                    while head.len() < 16 * 1024 && !head.ends_with(b"\r\n\r\n") {
                        match stream.read(&mut byte) {
                            Ok(1) => head.push(byte[0]),
                            _ => break,
                        }
                    }
                    let head = String::from_utf8_lossy(&head).into_owned();
                    let path = head.split(' ').nth(1).unwrap_or("").to_owned();
                    log.lock().expect("log").push(path.clone());
                    let (status, kind, body) =
                        routes.iter().find(|(p, _, _)| *p == path).map_or_else(
                            || (404, "text/plain", b"no".to_vec()),
                            |(_, k, b)| (200, *k, b.clone()),
                        );
                    let _ = write!(
                        stream,
                        "HTTP/1.1 {status} X\r\ncontent-type: {kind}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = stream.write_all(&body);
                }
            });
            Self {
                addr,
                seen,
                stop,
                thread: Some(thread),
            }
        }

        fn seen(&self) -> Vec<String> {
            self.seen.lock().expect("log").clone()
        }
    }

    impl Drop for Planted {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::Release);
            if let Some(t) = self.thread.take() {
                let _ = t.join();
            }
        }
    }

    #[test]
    fn two_sessions_with_different_ids_on_the_orders_endpoint_give_one_lead_with_an_authz_compare_followup()
     {
        let _turn = crate::testbed_spa::turn();
        let tmp = tempfile::tempdir().expect("tempdir");
        let testbed = Testbed::start().expect("testbed");
        let at = testbed.http_addr();
        let engine = Running::start(tmp.path());
        engine.ok("scope.add", &json!({"target": "127.0.0.1"}));
        let alice = testbed_login(at, "alice", "alice-pass-1");
        let bob = testbed_login(at, "bob", "bob-pass-1");
        for (name, sid) in [("alice", &alice), ("bob", &bob)] {
            engine.ok(
                "sessions.create",
                &json!({"name": name, "domain": ["127.0.0.1"], "cookie": [format!("sid={sid}")]}),
            );
        }
        let before = state::counter("app_requests");
        engine.send_as(at, "/app/api/orders/1001", "alice");
        engine.send_as(at, "/app/api/orders/1003", "bob");
        // bn-3li3: the lead needs the site map to have folded both flows
        // and the cross rules to have walked them: it is in the answer of
        // `leads list --wait` itself.
        let listed = engine.rules_after_wait();
        let status = engine.ok("leads.status", &json!({}));
        assert_eq!(status["endpoints_limit"], MAX_ENDPOINTS);
        assert_eq!(status["endpoints_tracked"], 1);
        assert_eq!(status["endpoints_single_session"], 0);
        assert_eq!(status["endpoints_evicted"], 0);
        assert_eq!(status["endpoints_dropped"], 0);
        assert_eq!(status["saturation_policy"], "drop-new-endpoints");
        assert!(
            listed.iter().any(|r| r == SESSION_RULE),
            "no session lead when the wait returned: {listed:?}\n{}",
            engine.state()
        );
        let rows: Vec<LeadRow> = engine
            .leads()
            .into_iter()
            .filter(|l| l.rule.starts_with("cross."))
            .collect();
        assert_eq!(rows.len(), 1, "one lead for the id: {rows:?}");
        let row = &rows[0];
        assert_eq!(row.rule, SESSION_RULE);
        assert_eq!(row.point.as_ref().map(|p| p.id.as_str()), Some("path:id"));
        assert_eq!(row.template, "/app/api/orders/{id}");
        assert_eq!(row.source.as_str(), "cross");
        assert_eq!(row.seen, 1);
        let follow_up = row.follow_up.as_deref().expect("a follow-up");
        assert_eq!(
            follow_up,
            "teapot authz compare host:127.0.0.1 path:/app/api/orders --sessions alice,bob"
        );
        parses(follow_up);
        // No value from the wire.
        let said = text_of(&rows);
        for secret in [alice.as_str(), bob.as_str(), "1001", "1003"] {
            assert!(!said.contains(secret), "{secret} is in {said}");
        }
        let all = serde_json::to_string(&rows).expect("json");
        assert!(!all.contains(&alice) && !all.contains(&bob));
        // The rules sent nothing: the testbed saw our two requests only.
        assert_eq!(
            state::counter("app_requests"),
            before + 2,
            "the testbed saw a request that was not the test's"
        );
        engine.stop();
    }

    #[test]
    fn a_script_that_names_an_endpoint_nobody_requested_is_a_lead_with_a_requests_send_followup() {
        let _turn = crate::testbed_spa::turn();
        let tmp = tempfile::tempdir().expect("tempdir");
        let testbed = Testbed::start().expect("testbed");
        let at = testbed.http_addr();
        // The testbed's own single-page bundle, with two API paths written
        // out the way a bundler that does not hide them would: one the
        // crawl goes on to request, one it never does.
        let bundle = format!(
            "{}\nfetch('/app/api/spa/items');\nfetch('/app/api/spa/summary');\n",
            spa::SCRIPT
        );
        let mut big = String::new();
        for i in 0..100_000_u32 {
            let mut name = String::new();
            let mut rest = i;
            for _ in 0..5 {
                name.push(char::from(b'a' + u8::try_from(rest % 26).expect("digit")));
                rest /= 26;
            }
            writeln!(big, "fetch('/api/{name}');").expect("a string");
        }
        let planted = Planted::start(vec![
            ("/app/spa/app.js", "text/javascript", bundle.into_bytes()),
            ("/app/api/spa/items", "application/json", b"[]".to_vec()),
            ("/big/app.js", "application/javascript", big.into_bytes()),
        ]);
        let engine = Running::start(tmp.path());
        engine.ok("scope.add", &json!({"target": "127.0.0.1"}));
        // The real bundle first: it names no API path, so no lead comes of it.
        assert_eq!(engine.get(at, "/app/spa/app.js"), 200);
        assert_eq!(engine.get(planted.addr, "/app/spa/app.js"), 200);
        assert_eq!(engine.get(planted.addr, "/app/api/spa/items"), 200);
        assert_eq!(engine.get(planted.addr, "/big/app.js"), 200);
        // bn-3li3: a script is judged once the site map has folded every
        // flow: both leads are in the answer of `leads list --wait`.
        let listed = engine.rules_after_wait();
        assert_eq!(
            listed.iter().filter(|r| *r == BUNDLE_RULE).count(),
            2,
            "{listed:?}\n{}",
            engine.state()
        );
        let rows: Vec<LeadRow> = engine
            .leads()
            .into_iter()
            .filter(|l| l.rule == BUNDLE_RULE)
            .collect();
        assert_eq!(
            rows.len(),
            2,
            "one lead per script, none for the testbed's: {rows:?}"
        );
        let port = planted.addr.port();
        assert!(
            rows.iter().all(|l| l.port == port && l.host == "127.0.0.1"),
            "{rows:?}"
        );
        let small = rows
            .iter()
            .find(|l| l.template == "/app/spa/app.js")
            .expect("the small bundle");
        let follow_up = small.follow_up.as_deref().expect("a follow-up");
        eprintln!("small bundle lead: {}", small.detail);
        assert_eq!(
            follow_up,
            format!("teapot requests send GET http://127.0.0.1:{port}/app/api/spa/summary")
        );
        parses(follow_up);
        assert_eq!(small.source.as_str(), "cross");
        assert_eq!(small.weight, 4);
        assert_eq!(small.seen, 1);
        let big_lead = rows
            .iter()
            .find(|l| l.template == "/big/app.js")
            .expect("the big bundle");
        assert!(
            big_lead.detail.to_string().contains("dropped"),
            "a cut list says so: {}",
            big_lead.detail
        );
        if let Some(f) = big_lead.follow_up.as_deref() {
            parses(f);
        }
        // Nothing but the paths of the script's names and the routes asked
        // for in the lead's own text: no path of the script in any lead.
        // (The follow-up names a words-only prefix, which is the point of it.)
        for row in &rows {
            let said = format!("{} {}", row.title, row.detail);
            assert!(
                !said.contains("summary") && !said.contains("/api/"),
                "{said}"
            );
        }
        // The rules sent nothing: the planted origin saw our three requests
        // and the testbed our one. (The testbed's counters are per process:
        // this holds when each test has its own process, as `just check`
        // runs them with nextest, not when the binary's tests share one
        // process with tests that do not take `testbed_spa::turn`.)
        assert_eq!(
            planted.seen(),
            vec!["/app/spa/app.js", "/app/api/spa/items", "/big/app.js"]
        );
        assert_eq!(state::counter("spa_script"), 1);
        assert_eq!(state::counter("app_requests"), 1);
        engine.stop();
    }
}

/// bn-3li3: `leads list --wait`'s wait (`teapot_engine::leads::progress`) on
/// the lab runtime and its virtual clock. The positions are moved by hand,
/// in the order the passive follower and the site map move them, so each
/// stage can be held while the others have passed.
mod rules_wait {
    use std::future::{Future, ready};
    use std::pin::pin;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex, PoisonError};
    use std::time::Duration;

    use asupersync::sync::Notify;
    use asupersync::time::{sleep, timeout};
    use teapot_engine::leads::progress::{
        self, Behind, Caught, RULES_BEHIND, RulesProgress, SiteMapStage, Stage, Why,
    };
    use teapot_lab::driver::Lab;

    use super::{RULE, SHAPE_A, raise, world};

    const BOUND: Duration = Duration::from_secs(30);

    /// A site map whose watermark the test moves.
    #[derive(Debug, Clone, Default)]
    struct Map(Arc<(Mutex<u64>, Notify)>);

    impl Map {
        fn fold(&self, to: u64) {
            *self.0.0.lock().unwrap_or_else(PoisonError::into_inner) = to;
            self.0.1.notify_waiters();
        }
    }

    impl SiteMapStage for Map {
        fn watermark(&self) -> u64 {
            *self.0.0.lock().unwrap_or_else(PoisonError::into_inner)
        }

        fn reached(&self, flow: u64) -> impl Future<Output = bool> + Send {
            let map = self.clone();
            async move {
                loop {
                    let mut notified = pin!(map.0.1.notified());
                    notified.as_mut().enable();
                    if map.watermark() >= flow {
                        return true;
                    }
                    notified.await;
                }
            }
        }
    }

    /// A gate the writer stage waits on.
    fn committed(gate: &Map) -> impl Future<Output = ()> + Send + use<> {
        let gate = gate.clone();
        async move {
            let _ = gate.reached(1).await;
        }
    }

    /// The follower is held: the wait has not returned after 10 s; the
    /// follower raises its lead and passes the flows, and the wait returns
    /// with the lead in the store. Each later stage holds it in turn: the
    /// site map (the per-flow rules passed, the map not), then the
    /// cross-flow rules (the map folded, the walk not), and the writer
    /// before them all.
    #[test]
    fn the_wait_holds_until_each_stage_has_passed_the_flows_stored_and_returns_with_the_lead() {
        let w = Arc::new(world());
        let rules = RulesProgress::new();
        let map = Map::default();
        let gate = Map::default();
        let returned = Arc::new(AtomicBool::new(false));
        let run = Lab::new("lead rules held").run(31, {
            let w = Arc::clone(&w);
            move |cx| async move {
                let mut waiting = {
                    let (rules, map, gate, returned) =
                        (rules.clone(), map.clone(), gate.clone(), returned.clone());
                    cx.spawn(move |_| async move {
                        let caught = progress::caught_up(
                            committed(&gate),
                            || Some(6),
                            &rules,
                            Some(&map),
                            BOUND,
                        )
                        .await;
                        returned.store(true, Ordering::Release);
                        caught
                    })
                    .expect("spawn")
                };
                let mut held = Vec::new();
                let mut step = |what: &'static str| {
                    held.push((what, returned.load(Ordering::Acquire)));
                };
                // The writer has not committed what it took.
                sleep(cx.now(), Duration::from_secs(2)).await;
                step("writer");
                gate.fold(1);
                // The follower is held: no rule has run on flows 3 to 6.
                rules.passive_reached(2);
                map.fold(6);
                rules.cross_reached(2);
                sleep(cx.now(), Duration::from_secs(10)).await;
                step("passive");
                // The follower is let go: its rule raises the lead, then it
                // passes the flows.
                raise(&w, RULE, 7, SHAPE_A, Some("q"), 6);
                map.fold(2);
                rules.passive_reached(6);
                sleep(cx.now(), Duration::from_secs(1)).await;
                step("site map");
                map.fold(6);
                sleep(cx.now(), Duration::from_secs(1)).await;
                step("cross");
                rules.cross_reached(6);
                let caught = waiting.join(&cx).await.expect("join");
                (caught, held, cx.now())
            }
        });
        let (caught, held, _) = run.output;
        assert_eq!(caught, Caught::Current);
        assert_eq!(
            held,
            [
                ("writer", false),
                ("passive", false),
                ("site map", false),
                ("cross", false)
            ],
            "the wait returned before a stage had passed the flows"
        );
        assert!(
            run.report.now_nanos < u64::try_from(BOUND.as_nanos()).unwrap_or(u64::MAX),
            "it returned before its bound"
        );
        // The lead the follower raised is there when the wait returns.
        let leads = w.all_leads();
        assert_eq!(leads.len(), 1, "{leads:?}");
        assert_eq!(leads[0].rule, RULE);
    }

    /// Held at each stage, the wait ends at exactly its bound with what it
    /// has: the stage it waited on, how far the rules were, and the advice
    /// that says how many flows behind.
    #[test]
    fn a_held_stage_ends_the_wait_at_its_bound_with_the_count_behind() {
        for (seed, stage) in [
            (41, Stage::Passive),
            (42, Stage::SiteMap),
            (43, Stage::Cross),
        ] {
            let rules = RulesProgress::new();
            let map = Map::default();
            let run = Lab::new("lead rules behind").run(seed, {
                move |_cx| async move {
                    rules.passive_reached(if stage == Stage::Passive { 2 } else { 6 });
                    map.fold(if stage == Stage::SiteMap { 3 } else { 6 });
                    rules.cross_reached(match stage {
                        Stage::Passive => 2,
                        Stage::SiteMap => 3,
                        _ => 4,
                    });
                    progress::caught_up(ready(()), || Some(6), &rules, Some(&map), BOUND).await
                }
            });
            let reached = match stage {
                Stage::Passive => 2,
                Stage::SiteMap => 3,
                _ => 4,
            };
            let behind = Behind {
                target: 6,
                reached,
                stage,
                why: Why::Bound(BOUND),
            };
            assert_eq!(run.output, Caught::Behind(behind), "{stage:?}");
            assert!(
                run.report.now_nanos >= u64::try_from(BOUND.as_nanos()).unwrap_or(u64::MAX),
                "{stage:?}: it waited the whole bound"
            );
            let advice = progress::advice(
                &behind,
                &teapot_api::registry::CommandLine::fixed("teapot leads list --wait"),
            );
            assert_eq!(advice.kind, RULES_BEHIND);
            let n = 6 - reached;
            assert!(
                advice
                    .message
                    .contains(&format!("{n} flows behind after 30 s ({}", stage.words())),
                "{}",
                advice.message
            );
            assert_eq!(advice.command.as_deref(), Some("teapot leads list --wait"));
        }
    }

    /// Nothing can move a held position: a stopped follower, a capture that
    /// is not running and a missing site map each end the wait at once.
    #[test]
    fn a_stopped_or_paused_follower_or_no_site_map_ends_the_wait_at_once() {
        let rules = RulesProgress::new();
        let map = Map::default();
        let run = Lab::new("lead rules not running").run(51, {
            move |cx| async move {
                rules.passive_reached(2);
                rules.cross_reached(2);
                map.fold(6);
                // Paused while it waits.
                let mut waiting = {
                    let (rules, map) = (rules.clone(), map.clone());
                    cx.spawn(move |_| async move {
                        progress::caught_up(ready(()), || Some(6), &rules, Some(&map), BOUND).await
                    })
                    .expect("spawn")
                };
                sleep(cx.now(), Duration::from_secs(1)).await;
                rules.set_paused(true);
                let paused = waiting.join(&cx).await.expect("join");
                let paused_at = cx.now();
                // A paused follower is moving again at its next pass.
                rules.passive_reached(3);
                let none =
                    progress::caught_up(ready(()), || Some(3), &rules, None::<&Map>, BOUND).await;
                rules.end();
                let stopped =
                    progress::caught_up(ready(()), || Some(6), &rules, Some(&map), BOUND).await;
                (paused, paused_at, none, stopped, cx.now())
            }
        });
        let (paused, paused_at, none, stopped, end) = run.output;
        assert!(
            matches!(
                paused,
                Caught::Behind(Behind {
                    why: Why::Paused,
                    stage: Stage::Passive,
                    reached: 2,
                    ..
                })
            ),
            "{paused:?}"
        );
        assert_eq!(
            paused_at.as_millis(),
            1_000,
            "it ended as the follower paused"
        );
        assert!(
            matches!(
                none,
                Caught::Behind(Behind {
                    why: Why::NoMap,
                    stage: Stage::SiteMap,
                    ..
                })
            ),
            "{none:?}"
        );
        assert!(
            matches!(
                stopped,
                Caught::Behind(Behind {
                    why: Why::Stopped,
                    stage: Stage::Passive,
                    ..
                })
            ),
            "{stopped:?}"
        );
        assert_eq!(end, paused_at, "no wait after the pause took any time");
        // The advice says why and what to run.
        for (caught, command) in [
            (paused, "teapot proxy capture resume"),
            (none, "teapot doctor"),
            (stopped, "teapot doctor"),
        ] {
            let Caught::Behind(b) = caught else { panic!() };
            assert!(!progress::may_catch_up(&b));
            let a = progress::advice(
                &b,
                &teapot_api::registry::CommandLine::fixed("teapot leads list --wait"),
            );
            assert_eq!(a.kind, progress::RULES_NOT_RUNNING);
            assert_eq!(a.command.as_deref(), Some(command));
        }
    }

    /// bn-f6h6: a wait whose caller goes away (its future dropped, as the
    /// registry drops a command whose caller hung up) leaves nothing
    /// behind, and holds no lock while it waits: the follower moves the
    /// positions during the wait, and a later wait answers at once.
    #[test]
    fn a_wait_whose_caller_goes_away_ends_and_holds_no_lock() {
        let rules = RulesProgress::new();
        let map = Map::default();
        let run = Lab::new("lead rules wait dropped").run(61, {
            let rules = rules.clone();
            move |cx| async move {
                map.fold(6);
                let follower = {
                    let rules = rules.clone();
                    cx.spawn(move |scx| async move {
                        // The follower moves while the wait waits: a lock
                        // held across the wait would hold it here.
                        sleep(scx.now(), Duration::from_secs(1)).await;
                        rules.passive_reached(4);
                        rules.cross_reached(4);
                        rules.positions()
                    })
                    .expect("spawn")
                };
                let gone = timeout(
                    cx.now(),
                    Duration::from_secs(5),
                    progress::caught_up(ready(()), || Some(6), &rules, Some(&map), BOUND),
                )
                .await;
                let mut follower = follower;
                let positions = follower.join(&cx).await.expect("join");
                let left_at = cx.now();
                rules.passive_reached(6);
                rules.cross_reached(6);
                let again =
                    progress::caught_up(ready(()), || Some(6), &rules, Some(&map), BOUND).await;
                (gone.is_err(), positions, left_at, again, cx.now())
            }
        });
        let (gone, moved, left_at, again, end) = run.output;
        assert!(gone, "the caller went away first");
        assert_eq!((moved.passive, moved.cross), (4, 4));
        assert_eq!(left_at.as_millis(), 5_000, "the caller left at 5 s");
        assert_eq!(again, Caught::Current);
        assert_eq!(end, left_at, "a current wait takes no time");
        assert_eq!(rules.positions().passive, 6);
    }
}
