//! Unit tests of `api diff` (bn-3907): the join key, the shown text and the
//! observed side's budget. The whole command is tested from the CLI
//! (`crates/teapot/tests/cli/m6_5_api_diff.rs`).

use std::collections::HashSet;
use std::fmt::Write as _;

use teapot_core::flow::{Destination, Flow, Scheme};
use teapot_core::shape::path_template;
use teapot_store::api_docs::{ApiHost, CrawlParam};

use super::*;
use crate::commands::flows::tests::{Project, plain};

#[test]
fn the_join_path_maps_every_placeholder_segment_and_nothing_else() {
    for (pattern, joined) in [
        ("/", "/"),
        ("/pets", "/pets"),
        ("/pets/{*}", "/pets/{*}"),
        // A literal segment the site map templates (`42` is `{id}`).
        ("/pets/{id}", "/pets/{*}"),
        ("/pets/{id}.json", "/pets/{*}"),
        ("/v1/{uuid}/items/{*}", "/v1/{*}/items/{*}"),
        // A literal `{` is `%7B` in a pattern: kept.
        ("/a/%7Bx%7D", "/a/%7Bx%7D"),
        // Case is kept: no case folding.
        ("/Pets/{*}", "/Pets/{*}"),
    ] {
        assert_eq!(join_path(pattern).as_deref(), Ok(joined), "{pattern}");
    }
    // A description's `/pets/42` and a flow's `/pets/7` are one operation;
    // `/pets` and `/pets/7/x` are not (no prefix).
    let flow = join_path(&path_template(b"/pets/7"));
    assert_eq!(flow, join_path(&path_template(b"/pets/42")));
    assert_ne!(flow, join_path("/pets"));
    assert_ne!(flow, join_path(&path_template(b"/pets/7/x")));
    // 32 segments join; the site map folds a 33rd into `{rest}`.
    let at = |n: usize| {
        (1..=n).fold(String::new(), |mut out, i| {
            let _ = write!(out, "/s{i}");
            out
        })
    };
    assert!(join_path(&at(MAX_SEGMENTS)).is_ok());
    assert_eq!(
        join_path(&at(MAX_SEGMENTS + 1)),
        Err(Unjoinable::PathTooLong)
    );
    let observed = path_template(at(MAX_SEGMENTS + 5).as_bytes());
    assert!(observed.ends_with("/{rest}"), "{observed}");
    assert_eq!(join_path(&observed), Err(Unjoinable::PathTooLong));
}

#[test]
fn shown_text_withholds_what_holds_a_secret() {
    let token = "ghp_aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789";
    assert_eq!(shown_path(&format!("/keys/{token}/x")), "/keys/{secret}/x");
    assert_eq!(shown_path("/v1/orders/{orderId}"), "/v1/orders/{orderId}");
    assert_eq!(shown_param("query", token), "query [REDACTED]");
    assert_eq!(shown_param("body", "qty"), "body qty");
    let origin = Origin {
        scheme: "https".to_owned(),
        host: format!("{token}.example.test"),
        port: 8443,
    };
    assert_eq!(shown_origin(&origin), "https://[REDACTED]:8443");
}

fn op(method: &str, origin: Option<(&str, &str, u16)>, template: &str, pattern: &str) -> CrawlOp {
    CrawlOp {
        document: 1,
        method: method.to_owned(),
        origin: origin.map(|(scheme, host, port)| ApiHost {
            scheme: scheme.to_owned(),
            host: host.to_owned(),
            port,
        }),
        template: template.to_owned(),
        pattern: pattern.to_owned(),
        graphql: None,
        content_type: None,
        params: Vec::new(),
    }
}

fn param(location: &str, name: &str) -> CrawlParam {
    CrawlParam {
        location: location.to_owned(),
        name: name.to_owned(),
        ty: "string".to_owned(),
        required: false,
        example: None,
        masked: false,
        source: None,
    }
}

#[test]
fn documented_operations_merge_across_descriptions_and_say_why_one_cannot_join() {
    let api = Some(("https", "api.example.test", 443));
    let mut pets = op("GET", api, "/pets/{petId}", "/pets/{*}");
    pets.params = vec![
        param("query", "page"),
        param("path", "petId"),
        param("header", "x-key"),
    ];
    let mut pets_b = op("GET", api, "/pets/{id}", "/pets/{*}");
    pets_b.document = 2;
    pets_b.params = vec![param("query", "limit")];
    // A body declared with no field named.
    let mut upload_op = op("POST", api, "/upload", "/upload");
    upload_op.content_type = Some("application/xml".to_owned());
    let mut graphql = op("POST", api, "/graphql", "/graphql");
    graphql.graphql = Some("query Pets".to_owned());
    let unplaced = op("GET", None, "/health", "/health");
    let mut rows = Vec::new();
    let joined = documented(
        &[pets, pets_b, upload_op, graphql, unplaced],
        &|_| true,
        &mut rows,
    );
    let origin = Origin {
        scheme: "https".to_owned(),
        host: "api.example.test".to_owned(),
        port: 443,
    };
    let pets = &joined[&(origin.clone(), "GET".to_owned(), "/pets/{*}".to_owned())];
    // The least template; the union of the compared parameters only.
    assert_eq!(pets.template, "/pets/{id}");
    let names: Vec<&str> = pets.params.iter().map(|(_, n)| n.as_str()).collect();
    assert_eq!(names, ["limit", "page"]);
    assert!(!pets.body_not_described);
    let upload = &joined[&(origin, "POST".to_owned(), "/upload".to_owned())];
    assert!(upload.body_not_described);
    let reasons: Vec<(&str, Option<&str>)> = rows.iter().map(|r| (r.status, r.reason)).collect();
    assert_eq!(
        reasons,
        [
            ("unjoined", Some("graphql")),
            ("unjoined", Some("unplaced"))
        ]
    );
}

fn on(flow: Flow, scheme: Scheme, port: u16) -> Flow {
    let mut flow = flow;
    let host = flow
        .destination
        .as_ref()
        .map_or_else(String::new, |d| d.host.clone());
    flow.destination = Some(Destination { scheme, host, port });
    flow
}

/// Reads `flows` into a [`ByOrigin`] for `app.example.test` under `limits`.
fn observe(flows: &[Flow], limits: ObservedLimits) -> Result<ByOrigin, InferFailure> {
    let project = Project::new();
    for flow in flows {
        project.store(flow);
    }
    let tmp = project.release();
    let reader = FlowReader::open(&ProjectDir::new(tmp.path())).expect("reader");
    let hosts: HashSet<String> = std::iter::once("app.example.test".to_owned()).collect();
    let mut sink = ByOrigin::new(hosts, limits);
    read(&reader, &mut sink)?;
    Ok(sink)
}

const ROOMY: ObservedLimits = ObservedLimits::DEFAULT;

#[test]
fn each_origin_keeps_its_own_operations() {
    let sink = observe(
        &[
            plain("/a?x=1", 200),
            on(plain("/a?y=1", 200), Scheme::Https, 443),
            on(plain("/b", 200), Scheme::Https, 443),
        ],
        ROOMY,
    )
    .expect("read");
    let ops: Vec<(String, u16, usize)> = sink
        .inferrers
        .into_iter()
        .map(|(o, i)| (o.scheme, o.port, i.operation_count()))
        .collect();
    assert_eq!(
        ops,
        [("http".to_owned(), 80, 1), ("https".to_owned(), 443, 2)]
    );
}

#[test]
fn the_budget_is_charged_across_origins_as_the_flows_are_read() {
    let flows = [
        plain("/a", 200),
        plain("/b", 200),
        on(plain("/c", 200), Scheme::Https, 443),
        on(plain("/d", 200), Scheme::Https, 443),
    ];
    // Two origins of two operations each: under three operations for all,
    // the fourth operation is refused, though each origin has two.
    let refused = observe(
        &flows,
        ObservedLimits {
            max_operations: 3,
            ..ROOMY
        },
    );
    assert!(
        matches!(
            refused,
            Err(InferFailure::Infer(InferError::TooManyOperations {
                limit: 3
            }))
        ),
        "{:?}",
        refused.as_ref().err()
    );
    let refused = observe(
        &flows,
        ObservedLimits {
            max_flows: 3,
            ..ROOMY
        },
    );
    assert!(
        matches!(
            refused,
            Err(InferFailure::Infer(InferError::TooManyFlows { limit: 3 }))
        ),
        "{:?}",
        refused.as_ref().err()
    );
    let refused = observe(
        &flows,
        ObservedLimits {
            max_origins: 1,
            ..ROOMY
        },
    );
    assert!(
        matches!(refused, Err(InferFailure::TooManyOrigins { limit: 1 })),
        "{:?}",
        refused.as_ref().err()
    );
    // The answers are text/plain, which is not read, and no request has a
    // body: no byte of body is charged.
    let read = observe(
        &flows,
        ObservedLimits {
            max_body_bytes: 0,
            ..ROOMY
        },
    )
    .expect("no body read");
    assert_eq!(read.flows, 4);
    assert_eq!(read.operations, 4);
}

/// Review cr-3rc3i6, th-2qu76b: a closed lead does not open past the cap; one
/// that a person dismissed merges at the cap as before.
#[test]
fn a_closed_lead_opens_again_only_below_the_cap_on_open_leads() {
    use teapot_core::findings::DismissScope;

    use crate::leads::{MAX_LEADS, raise_rows};

    const AT: time::OffsetDateTime = time::macros::datetime!(2030-01-01 00:00 UTC);

    let tmp = tempfile::tempdir().expect("tempdir");
    let dir = ProjectDir::new(tmp.path());
    let acquired = dir.acquire("test").expect("acquire");
    let mut conn = teapot_store::open::open_write(&dir, &acquired.lock).expect("open");
    let lead = |n: usize| NewLead {
        rule: kinds::UNDOCUMENTED_ENDPOINT.to_owned(),
        shape_key: format!("api1-{n}"),
        host: "a.test".to_owned(),
        port: 443,
        method: "GET".to_owned(),
        template: format!("/{n}"),
        point: None,
        title: format!("lead {n}"),
        detail: serde_json::json!({}),
        weight: 5,
        follow_up: None,
        source: LeadSource::Cross,
        flows: Vec::new(),
        at: AT,
    };
    let (closed, dismissed, both, new) = (0, 1, 2, 3);
    for n in [closed, dismissed, both] {
        let id = store_leads::raise(&mut conn, &lead(n)).expect("raise").id;
        if n != dismissed {
            assert!(store_leads::close(&conn, id, "not true any more").expect("close"));
        }
        if n != closed {
            let row = store_leads::get(&conn, id).expect("get").expect("row");
            let by_person = store_leads::Dismissal::of_lead(&row, DismissScope::Lead, "known", AT);
            store_leads::dismiss(&mut conn, &by_person).expect("dismiss");
        }
    }
    for n in 0..MAX_LEADS {
        store_leads::raise(&mut conn, &lead(100 + n)).expect("raise");
    }
    let open = |conn: &Connection| -> usize {
        let query = LeadQuery {
            states: &[LeadState::Open],
            ..LeadQuery::default()
        };
        let first = store_leads::list(conn, &query).expect("list");
        let last = first.last().expect("a lead");
        let after = Some(LeadCursor {
            rank: last.rank,
            id: last.id,
        });
        let rest = store_leads::list(conn, &LeadQuery { after, ..query }).expect("list");
        first.len() + rest.len()
    };
    let raise = |conn: &mut Connection, leads: &[usize]| {
        let news: Vec<NewLead> = leads.iter().map(|n| lead(*n)).collect();
        raise_rows(conn, &news, &kinds::KINDS, &mut Vec::new()).expect("raise")
    };
    assert_eq!(open(&conn), MAX_LEADS);
    let outcome = raise(&mut conn, &[closed, dismissed, both, new]);
    assert_eq!(open(&conn), MAX_LEADS);
    assert_eq!(outcome.capped, 2, "the closed one and the new one");
    let merged: Vec<_> = outcome.raised.iter().map(|r| (r.seen, r.state)).collect();
    assert_eq!(merged, [(2, LeadState::Dismissed); 2]);

    // With room for one, it opens again, and takes that room.
    let one = store_leads::get_by_key(&conn, &lead(100).key())
        .expect("get")
        .expect("row");
    store_leads::close(&conn, one.id, "not true any more").expect("close");
    let outcome = raise(&mut conn, &[closed, new]);
    assert_eq!((outcome.capped, open(&conn)), (1, MAX_LEADS));
    assert_eq!(outcome.raised[0].state, LeadState::Open);
}

/// bn-13a6o: the flows of a lead lose their mark when it is closed and get it
/// back when it opens again, and both are told.
#[test]
fn a_lead_that_closes_and_opens_again_tells_the_marks_of_its_flows() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let dir = ProjectDir::new(tmp.path());
    let acquired = dir.acquire("test").expect("acquire");
    let mut conn = teapot_store::open::open_write(&dir, &acquired.lock).expect("open");
    conn.execute_batch(
        "INSERT INTO flows (id, state, origin, provenance, started_at, scheme, host, host_rev,
                            port, method, path, status, noise)
         VALUES (7, 'complete', 'proxy', 'relayed', 7, 'https', 'a.test', 'tset.a', 443, 'GET',
                 '/x', 200, 'none');",
    )
    .expect("a flow");
    let lead = NewLead {
        rule: kinds::UNDOCUMENTED_ENDPOINT.to_owned(),
        shape_key: "api1-x".to_owned(),
        host: "a.test".to_owned(),
        port: 443,
        method: "GET".to_owned(),
        template: "/x".to_owned(),
        point: None,
        title: "x".to_owned(),
        detail: serde_json::json!({"origin": "https://a.test"}),
        weight: 5,
        follow_up: None,
        source: LeadSource::Cross,
        flows: vec![FlowId(7)],
        at: time::macros::datetime!(2030-01-01 00:00 UTC),
    };
    let raise = |conn: &mut Connection| {
        let mut marked = Vec::new();
        crate::leads::raise_rows(
            conn,
            std::slice::from_ref(&lead),
            &kinds::KINDS,
            &mut marked,
        )
        .expect("raise");
        marked
    };
    assert_eq!(raise(&mut conn), [FlowId(7)], "raised");
    assert_eq!(raise(&mut conn), [], "nothing new");
    // No description names the origin any more.
    let closed = close_untrue(&conn).expect("close");
    assert_eq!(closed, (1, vec![FlowId(7)]));
    assert_eq!(close_untrue(&conn).expect("close"), (0, Vec::new()));
    assert_eq!(raise(&mut conn), [FlowId(7)], "open again");
}
