//! `t.findings` against a real (in-memory) findings store, through the real
//! Lua host; and a lead rule's lead through the real leads table (bn-3jf5).

use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::json;
use teapot_core::findings::{
    Confidence, Endpoint, Evidence, EvidenceRole, Finding, FindingSource, LeadSource, PointRef,
    Severity,
};
use teapot_core::flow::FlowId;
use teapot_lua::Limits;
use teapot_lua::check::{CheckHost, install_module};
use teapot_lua::handoff::OpId;
use teapot_lua::ops::{Caller, CompletionFn, Job, JobId, JobKind, JobResult, OpRunner};
use teapot_store::findings::{Report, record};
use teapot_store::leads::{NewLead, raise};
use time::OffsetDateTime;

use super::*;

/// Hang guard only (rule 11).
const HANG: Duration = Duration::from_secs(30);

const SHAPE: &str = "s1-0123456789abcdef0123456789abcdef";

fn at(second: i64) -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp(1_790_000_000 + second).expect("a time")
}

/// A migrated in-memory store.
fn conn() -> Connection {
    let mut conn = Connection::open_in_memory().expect("open");
    teapot_store::schema::migrate(&mut conn).expect("migrate");
    conn.pragma_update(None, "foreign_keys", true).expect("fk");
    conn
}

fn finding(check: &str, severity: Severity, point: &str) -> Finding {
    Finding {
        check_id: check.to_owned(),
        severity,
        confidence: Confidence::Firm,
        source: FindingSource::Active,
        endpoint: Endpoint {
            shape_key: SHAPE.to_owned(),
            scheme: "https".to_owned(),
            host: "shop.example".to_owned(),
            port: 443,
            method: "GET".to_owned(),
            template: "/search".to_owned(),
        },
        point: Some(PointRef {
            id: point.to_owned(),
            point: json!({ "location": "query", "name": "q" }),
        }),
        title: format!("{check} on q"),
        description: "The q parameter is reflected unescaped.".to_owned(),
        remediation: "Escape it.".to_owned(),
        // What the recorder stores: the credential is already a mask.
        detail: json!({ "marker": "tp1", "cookie": "[REDACTED]" }),
        group_key: None,
        session: None,
        evidence: vec![Evidence {
            flow: None,
            role: EvidenceRole::Evidence,
            note: json!({ "extract": "session=[REDACTED]; q=<tp1>" }),
        }],
    }
}

fn filled() -> Connection {
    let mut conn = conn();
    for (n, (check, severity, point)) in [
        ("xss.reflected", Severity::High, "query:q"),
        ("headers.csp", Severity::Low, "none"),
        ("sqli.error", Severity::Critical, "query:id"),
    ]
    .into_iter()
    .enumerate()
    {
        let f = finding(check, severity, point);
        record(
            &mut conn,
            &Report {
                finding: &f,
                job: None,
                at: at(i64::try_from(n).expect("small")),
            },
            &[],
        )
        .expect("recorded");
    }
    conn
}

/// Answers every `Findings` operation from `conn`.
struct Store(Mutex<Connection>);

impl OpRunner for Store {
    fn start(&self, _job: JobId, _op: OpId, request: OpRequest, done: CompletionFn) {
        let conn = self.0.lock().expect("lock");
        done(match request {
            OpRequest::Findings(op) => read(&conn, &op).map_err(|e| op_error(&e)),
            other => panic!("not a findings operation: {other:?}"),
        });
    }

    fn cancel(&self, _job: JobId) {}
}

/// Runs `chunk` as a `lua eval` job against `conn`.
fn run_chunk(conn: Connection, chunk: &str) -> JobResult {
    let host = CheckHost::start(
        Limits::default(),
        Arc::new(Store(Mutex::new(conn))) as Arc<dyn OpRunner>,
        install_module(),
    )
    .expect("start");
    let (tx, rx) = mpsc::channel();
    host.submit(Job {
        id: JobId(1),
        kind: JobKind::Eval {
            chunk: format!("local t = require('teapot') {chunk}"),
        },
        caller: Caller {
            script: None,
            depth: 0,
        },
        done: Box::new(move |r| {
            let _ = tx.send(r);
        }),
    })
    .expect("queued");
    let result = rx.recv_timeout(HANG).expect("result");
    host.stop();
    result
}

#[test]
fn list_with_a_filter_returns_the_stored_masked_evidence_and_values_changes_nothing() {
    let chunk = r#"
        local high = t.findings.list("severity:high")
        assert(#high == 1 and high[1].check_id == "xss.reflected", #high)
        local f = high[1]
        assert(f.detail.cookie == "[REDACTED]")
        assert(f.evidence[1].note.extract == "session=[REDACTED]; q=<tp1>")
        assert(f.endpoint.host == "shop.example" and f.point.id == "query:q")
        -- Unmasking is not possible: the store holds no unredacted value.
        local shown = t.findings.list("severity:high", { values = true })
        assert(shown[1].evidence[1].note.extract == f.evidence[1].note.extract)
        assert(shown[1].detail.cookie == "[REDACTED]")
        return true
    "#;
    assert_eq!(run_chunk(filled(), chunk).expect("ok"), json!(true));
}

#[test]
fn filters_pages_and_get_read_the_store() {
    let chunk = r#"
        assert(#t.findings.list("") == 3 and #t.findings.list(nil) == 3)
        assert(#t.findings.list("severity:>=high") == 2)
        assert(#t.findings.list("severity:low,critical") == 2)
        assert(#t.findings.list("check:headers.csp") == 1)
        assert(#t.findings.list("host:SHOP.example state:open") == 3)
        assert(#t.findings.list("state:dismissed") == 0)
        assert(#t.findings.list("host:other.example") == 0)
        -- Pages: oldest first, cut and next say how to continue.
        local first = t.findings.list("", { limit = 2 })
        assert(#first == 2 and first.cut == true and first.next == "2", tostring(first.next))
        assert(first[1].id == 1 and first[2].id == 2)
        local rest = t.findings.list("", { limit = 2, after = first.next })
        assert(#rest == 1 and rest.cut == false and rest.next == nil and rest[1].id == 3)
        local exact = t.findings.list("", { limit = 3 })
        assert(#exact == 3 and exact.cut == false)
        -- get
        local g = t.findings.get(3)
        assert(g.id == 3 and g.check_id == "sqli.error" and #g.evidence == 1)
        local ok, e = pcall(t.findings.get, 99)
        assert(not ok and e.reason == "no-such-finding" and e.code == 1, tostring(e))
        assert(e.fix == "teapot findings list")
        return true
    "#;
    assert_eq!(run_chunk(filled(), chunk).expect("ok"), json!(true));
}

#[test]
fn an_empty_store_lists_nothing() {
    let chunk = r#"
        local l = t.findings.list("")
        return { #l, l.cut, l.next == nil }
    "#;
    assert_eq!(
        run_chunk(conn(), chunk).expect("ok"),
        json!([0, false, true])
    );
}

// ---- Leads --------------------------------------------------------------------------

const RULE: &str = r#"local t = require("teapot")
t.lead{
  id = "lead.reflection", title = "A parameter is reflected", weight = 7,
  follow_up = "teapot fuzz start {flow} --at {point} --payloads xss",
  run = function(flow)
    if flow.request.query and flow.request.query:find("q=", 1, true) then
      return { detail = "the value of q is echoed", point = "query:q" }
    end
  end,
}
"#;

/// The row a lead of rule `reg` on flow `flow` becomes (the leads engine,
/// bn-2l53, does this; the test stands in for it).
fn new_lead(
    reg: &teapot_lua::api::lead::LeadReg,
    lead: &teapot_lua::api::lead::LeadOut,
    flow: u64,
    second: i64,
) -> NewLead {
    NewLead {
        rule: reg.id.clone(),
        shape_key: SHAPE.to_owned(),
        host: "shop.example".to_owned(),
        port: 443,
        method: "GET".to_owned(),
        template: "/search".to_owned(),
        point: lead.point.as_ref().map(|p| PointRef {
            id: p.to_string(),
            point: json!({ "location": p.class.as_str(), "name": p.name }),
        }),
        title: lead.title.clone(),
        detail: lead.detail_json(),
        weight: reg.weight,
        follow_up: lead.follow_up.clone(),
        source: LeadSource::Lua,
        flows: vec![FlowId(flow)],
        at: at(second),
    }
}

#[test]
fn a_lead_rule_creates_one_lead_with_its_follow_up_and_the_same_lead_is_not_duplicated() {
    use teapot_lua::api::lead::{LeadOut, LeadReg, run_rule};
    use teapot_lua::loader::{
        Choice, Planned, ScriptFile, check_setup, commit_with, lead_handler, prepare,
    };
    use teapot_lua::{Generation, ScriptId, Source};

    // The rule runs on the check thread, as the passive follower will run it.
    let host = CheckHost::start(
        Limits::default(),
        Arc::new(Store(Mutex::new(conn()))) as Arc<dyn OpRunner>,
        check_setup(&[]),
    )
    .expect("start");
    // Two flows of one endpoint (two values of q), then one without q.
    let flows = [(11, "/search?q=a"), (12, "/search?q=b"), (13, "/about")];
    let (tx, rx) = mpsc::channel::<(LeadReg, Vec<Result<Vec<LeadOut>, String>>)>();
    let work: teapot_lua::check::Work = Box::new(move |lua, top| {
        let file = ScriptFile::new(
            ScriptId::new("reflect", Source::Bundled, None),
            RULE.as_bytes().to_vec(),
        );
        let answers = prepare(lua, Generation(1), &[file], top);
        let reg = answers[0].as_ref().expect("loads").leads[0].clone();
        commit_with(
            lua,
            Generation(1),
            &[Planned {
                name: "reflect".to_owned(),
                choice: Choice::New,
            }],
            top,
        )
        .expect("commit");
        let run = lead_handler(lua, "reflect", &reg.id).expect("kept");
        let out = flows
            .into_iter()
            .map(|(id, target)| run_rule(lua, &run, fixture_flow(id, target), &reg))
            .collect();
        let _ = tx.send((reg, out));
    });
    assert!(host.run(work).is_ok());
    let (reg, per_flow) = rx.recv_timeout(HANG).expect("ran");
    host.stop();

    let mut conn = conn();
    let mut raised = Vec::new();
    for (second, ((id, _), leads)) in flows.into_iter().zip(per_flow).enumerate() {
        for lead in leads.expect("valid") {
            let row = new_lead(&reg, &lead, id, i64::try_from(second).expect("small"));
            raised.push(raise(&mut conn, &row).expect("raised"));
        }
    }
    // Two flows raised the lead; the second merged into the first.
    assert_eq!(raised.len(), 2);
    assert!(raised[0].new && !raised[1].new, "{raised:?}");
    assert_eq!(raised[0].id, raised[1].id);
    assert_eq!(raised[1].seen, 2);
    let rows = teapot_store::leads::list(
        &conn,
        &teapot_store::leads::LeadQuery {
            limit: 10,
            ..teapot_store::leads::LeadQuery::default()
        },
    )
    .expect("list");
    assert_eq!(rows.len(), 1, "{rows:?}");
    let lead = &rows[0];
    assert_eq!(lead.rule, "lead.reflection");
    assert_eq!(lead.weight, 7);
    // The follow-up is the one of the first flow, filled in.
    assert_eq!(
        lead.follow_up.as_deref(),
        Some("teapot fuzz start 11 --at query:q --payloads xss")
    );
}

fn fixture_flow(id: u64, target: &str) -> teapot_lua::handoff::FlowSnapshot {
    use teapot_core::flow::connection::Scheme;
    use teapot_core::flow::{
        Annotations, Body, ConnectionFacts, Destination, Flow, FlowState, Headers, HttpVersion,
        Origin, Provenance, Request, RequestLine, Timing, WireBytes,
    };
    use teapot_lua::handoff::{BodyState, FlowSnapshot};

    let timing: Timing = serde_json::from_str(
        r#"{"start":"2026-11-19T10:00:00Z","headers_done":null,"body_done":null}"#,
    )
    .expect("timing");
    FlowSnapshot {
        flow: Flow {
            http_version: None,
            h2_stream: None,
            id: FlowId(id),
            state: FlowState::Complete,
            origin: Origin::Proxy,
            parent: None,
            provenance: Provenance::Relayed,
            destination: Some(Destination {
                scheme: Scheme::Https,
                host: "shop.example".to_owned(),
                port: 443,
            }),
            connection: ConnectionFacts::default(),
            request: Request {
                line: Some(RequestLine {
                    method: "GET".into(),
                    target: target.into(),
                    version: HttpVersion::Http11,
                }),
                headers: Headers::default(),
                body: Some(Body::complete_bytes(Vec::new())),
                trailers: None,
                raw_head: WireBytes::default(),
                anomalies: vec![],
                timing,
            },
            request_sent: None,
            response: None,
            response_sent: None,
            tunnel: None,
            websocket: None,
            error: None,
            annotations: Annotations::default(),
        },
        request_body: BodyState::None,
        response_body: BodyState::None,
        in_scope: true,
    }
}
