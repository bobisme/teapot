//! Planner tests (bn-z0m3): table tests and the determinism property.

#![allow(clippy::assert_is_empty, reason = "tests: empty is what is asserted")]

use proptest::prelude::*;

use super::*;
use crate::flow::Headers;
use crate::points::{self, Parts};
use crate::shape::Input;

/// A flow of `method` `target` on `https://app.test`, with `headers` and
/// `body`, recorded with `session` (its cookie `sid` then ambient).
fn flow_on(
    id: u64,
    host: &str,
    method: &str,
    target: &str,
    headers: &[(&str, &str)],
    session: Option<&str>,
) -> FlowInput {
    let mut hs = Headers::new();
    for (name, value) in headers {
        hs.push(*name, *value);
    }
    let shape = Shape::of(
        &Input::new(method.as_bytes(), "https", host, 443, target.as_bytes()).with_headers(&hs),
    );
    let options = points::Options {
        session_cookies: session.map_or_else(Vec::new, |_| vec!["sid".to_owned()]),
        ..points::Options::default()
    };
    let extraction = points::extract(
        &Parts {
            method: method.as_bytes(),
            target: target.as_bytes(),
            headers: &hs,
            body: b"",
        },
        &options,
    );
    FlowInput {
        meta: FlowMeta {
            id,
            shape,
            answered: true,
            in_scope: true,
            session: session.map(str::to_owned),
            name_restricted: false,
            error_answer: false,
        },
        extraction,
    }
}

fn flow(id: u64, method: &str, target: &str) -> FlowInput {
    flow_on(id, "app.test", method, target, &[], None)
}

fn xss() -> CheckSpec {
    CheckSpec {
        needs_reaction: true,
        baselines: 1,
        ..CheckSpec::new(
            "xss.reflected",
            Payloads {
                quick: 4,
                standard: 10,
                thorough: 30,
            },
        )
    }
}

fn traversal() -> CheckSpec {
    CheckSpec {
        classes: vec![PointClass::Query, PointClass::Path],
        timing: 6,
        ..CheckSpec::new("path.traversal", Payloads::flat(5))
    }
}

fn standard() -> Options {
    Options::default()
}

fn ids(plan: &ScanPlan, reason: SkipReason) -> Vec<String> {
    plan.skipped
        .iter()
        .filter(|s| s.reason == reason)
        .filter_map(|s| s.point.as_ref().map(|p| p.as_str().to_owned()))
        .collect()
}

#[test]
fn scan_fifty_flows_of_five_shapes_plan_five_endpoints() {
    let templates = ["/a/{}", "/b/{}?q=1", "/c/{}/edit", "/d?id={}", "/e/{}.json"];
    let flows: Vec<FlowInput> = (1..=50)
        .map(|id| {
            let template = templates[usize::try_from(id % 5).expect("small")];
            flow(id, "GET", &template.replace("{}", &(id * 7).to_string()))
        })
        .collect();
    let plan = ScanPlan::build(&flows, &[xss()], &standard());
    assert_eq!(plan.endpoints.len(), 5, "{:#?}", plan.endpoints);
    for endpoint in &plan.endpoints {
        assert_eq!(endpoint.flows, 10, "{endpoint:#?}");
        // The newest flow of the shape stands for it.
        let newest = flows
            .iter()
            .filter(|f| f.meta.shape.key() == &endpoint.shape)
            .map(|f| f.meta.id)
            .max();
        assert_eq!(Some(endpoint.flow), newest);
    }
    assert_eq!(plan.estimate.endpoints, 5);
    assert_eq!(plan.estimate.flows, 50);
    let metas: Vec<FlowMeta> = flows.iter().map(|f| f.meta.clone()).collect();
    let mut reps = representatives(&metas);
    reps.sort_unstable();
    let mut planned: Vec<u64> = plan.endpoints.iter().map(|e| e.flow).collect();
    planned.sort_unstable();
    assert_eq!(reps, planned);
}

#[test]
fn scan_post_endpoint_is_skipped_for_its_method_without_methods_all() {
    let flows = [
        flow(1, "GET", "/search?q=a"),
        flow(2, "POST", "/cart?item=3&qty=1"),
    ];
    let plan = ScanPlan::build(&flows, &[xss()], &standard());
    assert_eq!(plan.endpoints.len(), 1);
    assert_eq!(plan.endpoints[0].method, "GET");
    let post_points = flows[1].extraction.points.len() as u64;
    assert!(post_points >= 2);
    assert_eq!(plan.skipped_for_method(), post_points);
    assert_eq!(plan.estimate.skipped_for_method, post_points);
    assert!(
        ids(&plan, SkipReason::Method).contains(&"p1:query:item".to_owned()),
        "{:#?}",
        plan.skipped
    );
    assert_eq!(plan.estimate.state_changing, Bound::default());
    let all = ScanPlan::build(
        &flows,
        &[xss()],
        &Options {
            methods: Methods::All,
            ..standard()
        },
    );
    assert_eq!(all.endpoints.len(), 2);
    assert_eq!(all.skipped_for_method(), 0);
    let post = all
        .endpoints
        .iter()
        .find(|e| e.method == "POST")
        .expect("post");
    assert_eq!(all.estimate.state_changing, post.requests.total());
    assert!(post.requests.total().at_most > 0);
    // What `--methods all` adds is the difference of the two plans: here
    // less than the POST endpoint's own requests, since /cart comes first
    // and takes the ambient points from /search.
    assert_eq!(
        plan.estimate.methods_all_adds,
        all.estimate.requests.minus(plan.estimate.requests)
    );
    assert!(plan.estimate.methods_all_adds.at_most < post.requests.total().at_most);
    assert_eq!(all.estimate.methods_all_adds, Bound::default());
    // With no ambient point to move, it is the POST endpoint's requests.
    let no_ambient = |methods| Options {
        points: Some(vec![PointClass::Query, PointClass::Path]),
        methods,
        ..standard()
    };
    let get = ScanPlan::build(&flows, &[xss()], &no_ambient(Methods::Get));
    let all = ScanPlan::build(&flows, &[xss()], &no_ambient(Methods::All));
    let post = all
        .endpoints
        .iter()
        .find(|e| e.method == "POST")
        .expect("post");
    assert_eq!(get.estimate.methods_all_adds, post.requests.total());
    // HEAD counts as safe.
    let head = ScanPlan::build(&[flow(3, "HEAD", "/x?a=1")], &[xss()], &standard());
    assert_eq!(head.endpoints.len(), 1);
}

fn ambient_flows() -> Vec<FlowInput> {
    let ua = [
        ("User-Agent", "Mozilla/5.0"),
        ("Cookie", "sid=abc; theme=dark"),
    ];
    vec![
        flow_on(1, "app.test", "GET", "/a?x=1", &ua, Some("alice")),
        flow_on(2, "app.test", "GET", "/b?x=1", &ua, Some("alice")),
        flow_on(3, "app.test", "GET", "/c?x=1", &ua, Some("alice")),
        flow_on(4, "app.test", "GET", "/d?x=1", &ua, Some("bob")),
        flow_on(5, "other.test", "GET", "/a?x=1", &ua, Some("alice")),
    ]
}

fn ambient_planned(plan: &ScanPlan, id: &str) -> Vec<(String, String, Option<String>)> {
    plan.endpoints
        .iter()
        .filter(|e| e.points.iter().any(|p| p.id.as_str() == id))
        .map(|e| (e.host.clone(), e.template.clone(), e.session.clone()))
        .collect()
}

#[test]
fn scan_ambient_points_run_once_per_origin_and_session_in_standard() {
    let plan = ScanPlan::build(&ambient_flows(), &[xss()], &standard());
    assert_eq!(plan.endpoints.len(), 5);
    for id in ["p1:header:user-agent", "p1:cookie:sid"] {
        let planned = ambient_planned(&plan, id);
        assert_eq!(
            planned,
            vec![
                (
                    "app.test".to_owned(),
                    "/a".to_owned(),
                    Some("alice".to_owned())
                ),
                (
                    "app.test".to_owned(),
                    "/d".to_owned(),
                    Some("bob".to_owned())
                ),
                (
                    "other.test".to_owned(),
                    "/a".to_owned(),
                    Some("alice".to_owned())
                ),
            ],
            "{id}"
        );
        let point = plan.endpoints[0]
            .points
            .iter()
            .find(|p| p.id.as_str() == id)
            .expect("planned");
        assert!(point.ambient);
        assert_eq!(point.class, PointClass::Ambient);
    }
    // /b and /c skip the three ambient points (User-Agent, the session
    // cookie, and Referer: configured, not sent), naming /a as the cover.
    let covered: Vec<&Skip> = plan
        .skipped
        .iter()
        .filter(|s| s.reason == SkipReason::AmbientCovered)
        .collect();
    assert_eq!(covered.len(), 6, "{covered:#?}");
    let a = &plan.endpoints[0].shape;
    assert!(covered.iter().all(|s| s.covered_by.as_ref() == Some(a)));
    // A non-ambient cookie and the query run at every endpoint.
    for id in ["p1:cookie:theme", "p1:query:x"] {
        assert_eq!(ambient_planned(&plan, id).len(), 5, "{id}");
    }
}

#[test]
fn scan_ambient_points_run_at_every_endpoint_in_thorough() {
    let options = Options {
        profile: Profile::Thorough,
        ..standard()
    };
    let plan = ScanPlan::build(&ambient_flows(), &[xss()], &options);
    assert_eq!(ambient_planned(&plan, "p1:header:user-agent").len(), 5);
    assert_eq!(ambient_planned(&plan, "p1:cookie:sid").len(), 5);
    assert_eq!(plan.skipped_counts.get(&SkipReason::AmbientCovered), None);
    assert!(
        plan.endpoints
            .iter()
            .flat_map(|e| &e.points)
            .filter(|p| p.class == PointClass::Ambient)
            .all(|p| !p.ambient),
        "per endpoint, not for its origin"
    );
}

#[test]
fn scan_quick_skips_ambient_unless_points_ask() {
    let quick = Options {
        profile: Profile::Quick,
        ..standard()
    };
    let plan = ScanPlan::build(&ambient_flows(), &[xss()], &quick);
    assert!(ambient_planned(&plan, "p1:header:user-agent").is_empty());
    assert!(ambient_planned(&plan, "p1:cookie:theme").is_empty());
    assert!(ids(&plan, SkipReason::Class).contains(&"p1:cookie:sid".to_owned()));
    let asked = Options {
        points: Some(PointClass::parse_list("query,ambient").expect("list")),
        ..quick
    };
    let plan = ScanPlan::build(&ambient_flows(), &[xss()], &asked);
    assert_eq!(ambient_planned(&plan, "p1:header:user-agent").len(), 3);
    assert!(ambient_planned(&plan, "p1:cookie:theme").is_empty());
    assert_eq!(plan.classes, vec![PointClass::Query, PointClass::Ambient]);
}

#[test]
fn scan_estimate_counts_each_stage() {
    // One endpoint, path segment `items@1`, segment `{id}@2`, query `q`,
    // and the five default header points (none sent: present false).
    let flows = [flow(9, "GET", "/items/42?q=a")];
    let plan = ScanPlan::build(&flows, &[xss(), traversal()], &standard());
    let endpoint = &plan.endpoints[0];
    let points = endpoint.points.len() as u64;
    let both = endpoint
        .points
        .iter()
        .filter(|p| p.checks.len() == 2)
        .count() as u64;
    assert_eq!(both, 3, "two path segments and the query take both");
    assert_eq!(points, 3 + 5);
    let work = points + both;
    assert_eq!(plan.estimate.work, work);
    let s = plan.estimate.stages;
    assert_eq!(s.probes, Bound::exact(points * 3));
    // xss is gated in standard: its 10 payloads and 1 baseline per point
    // are upper bound only; traversal's 5 are sent.
    assert_eq!(
        s.payloads,
        Bound {
            exact_if_silent: both * 5,
            at_most: both * 5 + points * 10,
        }
    );
    assert_eq!(
        s.baselines,
        Bound {
            exact_if_silent: 3,
            at_most: 3 + points,
        }
    );
    assert_eq!(
        u64::from(BASELINE_REQUESTS),
        crate::baseline::RECOMMENDED_SAMPLES as u64
    );
    assert_eq!(s.timing, Bound::upper(both * 6));
    assert_eq!(s.reproductions, Bound::upper(work * 32));
    let exact = points * 3 + both * 5 + 3;
    assert_eq!(plan.estimate.requests.exact_if_silent, exact);
    assert_eq!(plan.estimate.units, plan.estimate.requests.at_most);
    assert!(plan.estimate.upper_bound);
    assert_eq!(endpoint.requests, s);
    let line = plan.estimate.describe();
    assert!(line.contains("upper bound"), "{line}");
    assert!(line.contains(&exact.to_string()), "{line}");

    // Thorough sends every payload: the silent count grows by xss's 30.
    let thorough = ScanPlan::build(
        &flows,
        &[xss(), traversal()],
        &Options {
            profile: Profile::Thorough,
            ..standard()
        },
    );
    assert_eq!(
        thorough.estimate.stages.payloads,
        Bound::exact(both * 5 + points * 30)
    );
}

#[test]
fn scan_work_walks_the_plan_in_order() {
    let flows = [flow(1, "GET", "/items/42?q=a"), flow(2, "GET", "/z?b=1")];
    let authz = CheckSpec {
        target: Target::Endpoint,
        ..CheckSpec::new("authz.idor", Payloads::flat(2))
    };
    let plan = ScanPlan::build(&flows, &[traversal(), xss(), authz], &standard());
    let work: Vec<(String, Option<String>, String, u32, bool)> = plan
        .work()
        .map(|w| {
            (
                w.endpoint.template.clone(),
                w.point.map(|p| p.name.clone()),
                w.check.id.clone(),
                w.payloads,
                w.gated,
            )
        })
        .collect();
    assert_eq!(work.len() as u64, plan.estimate.work);
    assert_eq!(
        work[0],
        (
            "/items/{id}".into(),
            Some("items@1".into()),
            "path.traversal".into(),
            5,
            false
        )
    );
    assert_eq!(
        work[1],
        (
            "/items/{id}".into(),
            Some("items@1".into()),
            "xss.reflected".into(),
            10,
            true
        )
    );
    let endpoint_checks: Vec<&(String, Option<String>, String, u32, bool)> =
        work.iter().filter(|w| w.1.is_none()).collect();
    assert_eq!(endpoint_checks.len(), 2, "authz once per endpoint");
    assert!(endpoint_checks.iter().all(|w| w.2 == "authz.idor" && !w.4));
    assert_eq!(plan.endpoints[0].checks, vec!["authz.idor".to_owned()]);
    let ids: Vec<&str> = plan.checks.iter().map(|c| c.id.as_str()).collect();
    assert_eq!(ids, ["authz.idor", "path.traversal", "xss.reflected"]);
}

#[test]
fn scan_out_of_scope_and_unanswered_shapes_are_skipped() {
    let mut out = flow(1, "GET", "/out?a=1");
    out.meta.in_scope = false;
    let mut pending = flow(2, "GET", "/pending?a=1");
    pending.meta.answered = false;
    // The newest flow of /mixed is unanswered: the newest answered one wins.
    let older = flow(3, "GET", "/mixed?a=1");
    let mut newest = flow(4, "GET", "/mixed?a=2");
    newest.meta.answered = false;
    let mut newer_out = flow(5, "GET", "/mixed?a=3");
    newer_out.meta.in_scope = false;
    let plan = ScanPlan::build(
        &[out, pending, older, newest, newer_out],
        &[xss()],
        &standard(),
    );
    assert_eq!(plan.endpoints.len(), 1);
    assert_eq!(plan.endpoints[0].flow, 3);
    assert_eq!(plan.endpoints[0].flows, 3);
    let reasons: Vec<(SkipReason, &str)> = plan
        .skipped
        .iter()
        .filter(|s| s.point.is_none())
        .map(|s| (s.reason, s.template.as_str()))
        .collect();
    assert_eq!(
        reasons,
        [
            (SkipReason::OutOfScope, "/out"),
            (SkipReason::Unanswered, "/pending")
        ]
    );
}

#[test]
fn scan_foreign_host_check_is_skipped_on_a_name_restricted_destination() {
    let host = CheckSpec {
        classes: vec![PointClass::Header],
        foreign_host: true,
        ..CheckSpec::new("host.header", Payloads::flat(3))
    };
    let mut restricted = flow(1, "GET", "/a?x=1");
    restricted.meta.name_restricted = true;
    let open = flow(2, "GET", "/b?x=1");
    let plan = ScanPlan::build(&[restricted, open], &[host, xss()], &standard());
    let skips: Vec<&Skip> = plan
        .skipped
        .iter()
        .filter(|s| s.reason == SkipReason::ForeignHost)
        .collect();
    // The three non-ambient default headers of /a.
    assert_eq!(skips.len(), 3, "{skips:#?}");
    assert!(
        skips
            .iter()
            .all(|s| s.template == "/a" && s.check.as_deref() == Some("host.header"))
    );
    let a = &plan.endpoints[0];
    let header = a
        .points
        .iter()
        .find(|p| p.id.as_str() == "p1:header:x-forwarded-host")
        .expect("still planned for xss");
    assert_eq!(header.checks, vec!["xss.reflected".to_owned()]);
    let b = &plan.endpoints[1];
    let header = b
        .points
        .iter()
        .find(|p| p.id.as_str() == "p1:header:x-forwarded-host")
        .expect("planned");
    assert_eq!(header.checks.len(), 2);
}

#[test]
fn scan_points_no_check_takes_are_skipped() {
    let plan = ScanPlan::build(&[flow(1, "GET", "/a/b?x=1")], &[traversal()], &standard());
    // Header points: traversal takes query and path only.
    let none = ids(&plan, SkipReason::NoCheck);
    assert!(none.contains(&"p1:header:origin".to_owned()), "{none:?}");
    assert_eq!(plan.endpoints[0].points.len(), 3);
    // No check at all: endpoints are listed, with no work and no requests.
    let empty = ScanPlan::build(&[flow(1, "GET", "/a?x=1")], &[], &standard());
    assert_eq!(empty.endpoints.len(), 1);
    assert_eq!(empty.estimate.requests, Bound::default());
}

/// bn-36jp: a `last_segment` check is planned (and counted) at the last
/// path segment alone; another path check keeps every segment.
#[test]
fn scan_last_segment_check_is_planned_at_the_last_path_segment_only() {
    let files = CheckSpec {
        classes: vec![PointClass::Path],
        last_segment: true,
        ..CheckSpec::new("exposed.files", Payloads::flat(40))
    };
    let plan = ScanPlan::build(
        &[flow(1, "GET", "/shop/items/cart?x=1")],
        &[files, traversal()],
        &standard(),
    );
    let at = |check: &str| -> Vec<String> {
        plan.endpoints[0]
            .points
            .iter()
            .filter(|p| p.checks.iter().any(|c| c == check))
            .map(|p| p.name.clone())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect()
    };
    assert_eq!(at("exposed.files"), ["cart@3"]);
    assert_eq!(at("path.traversal"), ["cart@3", "items@2", "shop@1", "x"]);
    // 40 once, and traversal's 5 at each of its four points.
    assert_eq!(plan.estimate.stages.payloads.exact_if_silent, 40 + 4 * 5);
}

/// bn-36jp: at an endpoint whose recorded answer was an error (a file name
/// that was already missing: 404 for the canary too), silence proves
/// nothing, so the check that waits for a reaction is not gated there: its
/// payloads count in `exact_if_silent`. An ordinary endpoint keeps the gate.
#[test]
fn scan_an_error_answer_endpoint_does_not_gate_on_the_probe() {
    let mut missing = flow(1, "GET", "/files/read?name=notes.txt");
    missing.meta.error_answer = true;
    let plan = ScanPlan::build(
        &[missing, flow(2, "GET", "/search?q=tea")],
        &[xss()],
        &standard(),
    );
    let gated: BTreeSet<(String, bool)> = plan
        .work()
        .map(|w| (w.endpoint.template.clone(), w.gated))
        .collect();
    assert_eq!(
        gated.into_iter().collect::<Vec<_>>(),
        [
            ("/files/read".to_owned(), false),
            ("/search".to_owned(), true)
        ]
    );
    assert!(plan.endpoints[0].error_answer && !plan.endpoints[1].error_answer);
    let missing = plan.endpoints[0].requests.payloads;
    assert!(missing.exact_if_silent > 0, "{missing:?}");
    assert_eq!(missing.exact_if_silent, missing.at_most);
    let search = plan.endpoints[1].requests.payloads;
    assert!(
        search.exact_if_silent == 0 && search.at_most > 0,
        "{search:?}"
    );
}

#[test]
fn scan_extraction_notes_show_in_the_estimate() {
    let mut big = flow(1, "GET", "/upload?x=1");
    big.extraction.notes = vec![Note::BodyTooLarge];
    let mut other = flow(2, "GET", "/upload2?x=1");
    other.extraction.notes = vec![Note::BodyTooLarge, Note::Cap];
    let plan = ScanPlan::build(&[big, other, flow(3, "GET", "/c")], &[xss()], &standard());
    assert_eq!(
        plan.estimate.notes,
        vec![
            NoteCount {
                note: Note::Cap,
                endpoints: 1
            },
            NoteCount {
                note: Note::BodyTooLarge,
                endpoints: 2
            },
        ]
    );
    let json = serde_json::to_value(&plan.estimate).expect("json");
    assert_eq!(json["notes"][1]["note"], "body-too-large");
}

#[test]
fn scan_units_and_the_pass() {
    let plan = ScanPlan::build(&[flow(1, "GET", "/a?x=1")], &[xss()], &standard());
    let e = plan.estimate();
    let units = e.units;
    assert!(units > 10);
    assert_eq!(e.units_under(u64::MAX, None), units);
    assert_eq!(e.units_under(10, None), 10);
    assert_eq!(e.units_under(u64::MAX, Some(7)), 7);
    assert_eq!(e.over_pass(u64::MAX, None), None);
    assert_eq!(e.over_pass(u64::MAX, Some(units)), None);
    let exact = e.requests.exact_if_silent;
    assert!(exact > 5 && exact < units, "{exact} {units}");
    // Even a silent scan is over: warn (it cannot finish).
    let over = e.over_pass(u64::MAX, Some(5)).expect("over");
    assert_eq!(
        over,
        OverPass {
            level: OverLevel::Warn,
            exact,
            units,
            left: 5
        }
    );
    let message = over.message();
    assert!(
        message.contains(&units.to_string())
            && message.contains(&exact.to_string())
            && message.contains(" 5 unit"),
        "{message}"
    );
    // Only the upper bound is over: info (it may end early).
    let over = e.over_pass(u64::MAX, Some(exact)).expect("over");
    assert_eq!(over.level, OverLevel::Info);
    assert_eq!((over.exact, over.units, over.left), (exact, units, exact));
    assert!(
        over.message().contains("may end early"),
        "{}",
        over.message()
    );
    // The budget caps what is compared, as the crawl does.
    assert_eq!(e.over_pass(5, Some(5)), None);
    assert_eq!(ADVICE_OVER_PASS, "budget-over-pass");
}

#[test]
fn scan_work_is_capped() {
    let query: Vec<String> = (0..400).map(|i| format!("p{i}=1")).collect();
    let query = query.join("&");
    let checks: Vec<CheckSpec> = (0..300)
        .map(|i| CheckSpec::new(format!("c.{i:03}"), Payloads::flat(1)))
        .collect();
    // Two endpoints of about 260 points each (the inventory keeps 256
    // parameters) and 300 checks: over 150,000 pairs.
    let flows = [
        flow(1, "GET", &format!("/a?{query}")),
        flow(2, "GET", &format!("/b?{query}")),
    ];
    let plan = ScanPlan::build(&flows, &checks, &standard());
    assert!(plan.estimate.work <= MAX_WORK as u64);
    assert_eq!(plan.estimate.work, (MAX_WORK / 300 * 300) as u64);
    assert!(
        plan.skipped_counts
            .get(&SkipReason::WorkCap)
            .copied()
            .unwrap_or(0)
            > 0
    );
}

#[test]
fn scan_duplicate_check_ids_keep_the_first() {
    let a = CheckSpec::new("x.a", Payloads::flat(1));
    let b = CheckSpec::new("x.a", Payloads::flat(9));
    let plan = ScanPlan::build(&[flow(1, "GET", "/a?x=1")], &[a, b], &standard());
    assert_eq!(plan.checks.len(), 1);
    assert_eq!(plan.checks[0].payloads, Payloads::flat(1));
}

#[test]
fn scan_profiles_parse_and_name_their_classes() {
    assert_eq!("quick".parse::<Profile>(), Ok(Profile::Quick));
    assert_eq!(" Thorough ".parse::<Profile>(), Ok(Profile::Thorough));
    assert!("light".parse::<Profile>().is_err());
    assert_eq!(Profile::default(), Profile::Standard);
    assert!(!Profile::Quick.classes().contains(&PointClass::Ambient));
    assert_eq!(Profile::Standard.classes(), PointClass::ALL);
    assert_eq!(
        serde_json::to_value(Profile::Thorough).expect("json"),
        "thorough"
    );
}

#[test]
fn scan_plan_json_shape() {
    let plan = ScanPlan::build(
        &[flow(1, "GET", "/items/42?q=a"), flow(2, "POST", "/c?a=1")],
        &[xss()],
        &standard(),
    );
    let json = serde_json::to_value(&plan).expect("json");
    let keys: Vec<&str> = json
        .as_object()
        .expect("object")
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(
        keys,
        [
            "checks",
            "classes",
            "endpoints",
            "estimate",
            "methods",
            "profile",
            "skipped",
            "skipped_counts"
        ]
    );
    assert_eq!(json["profile"], "standard");
    assert_eq!(json["methods"], "get");
    // POST /c?a=1: the segment, the query and the five header points.
    assert_eq!(json["skipped_counts"]["method"], 7);
    let e = &json["endpoints"][0];
    assert_eq!(e["template"], "/items/{id}");
    assert_eq!(e["points"][1]["id"], "p1:path:2");
    assert_eq!(e["points"][1]["name"], "{id}@2");
    assert_eq!(e["points"][1]["class"], "path");
    assert_eq!(e["requests"]["probes"]["exact_if_silent"], 24);
    assert_eq!(json["skipped"][0]["reason"], "method");
    assert_eq!(json["skipped"][0]["point"], "p1:path:1");
    assert_eq!(json["skipped"][1]["point"], "p1:query:a");
    assert!(json["skipped"][0].get("check").is_none());
    let est = &json["estimate"];
    for key in [
        "endpoints",
        "flows",
        "points",
        "work",
        "stages",
        "requests",
        "units",
        "upper_bound",
        "state_changing",
        "methods_all_adds",
        "skipped_for_method",
        "notes",
    ] {
        assert!(est.get(key).is_some(), "estimate.{key}");
    }
    assert_eq!(est["upper_bound"], true);
}

// ---- determinism -----------------------------------------------------------

fn arb_flow() -> impl Strategy<Value = (u64, usize, usize, bool, bool, usize, bool)> {
    (
        1u64..200,
        0usize..6, // path
        0usize..4, // method
        any::<bool>(),
        any::<bool>(),
        0usize..3, // session
        any::<bool>(),
    )
}

fn make(spec: &(u64, usize, usize, bool, bool, usize, bool)) -> FlowInput {
    let &(id, path, method, in_scope, answered, session, restricted) = spec;
    let paths = [
        "/a?x=1",
        "/a/7?y=2",
        "/b/x?z=",
        "/c",
        "/d/9/e?q=1&r=2",
        "/a?x=1&w=3",
    ];
    let methods = ["GET", "HEAD", "POST", "PUT"];
    let sessions = [None, Some("alice"), Some("bob")];
    let host = if id % 3 == 0 {
        "other.test"
    } else {
        "app.test"
    };
    let mut f = flow_on(
        id,
        host,
        methods[method],
        paths[path],
        &[("User-Agent", "t"), ("Cookie", "sid=1; k=v")],
        sessions[session],
    );
    f.meta.in_scope = in_scope || id % 2 == 0;
    f.meta.answered = answered || id % 5 != 0;
    f.meta.name_restricted = restricted;
    f
}

fn arb_options() -> impl Strategy<Value = Options> {
    (
        0usize..3,
        any::<bool>(),
        proptest::option::of(proptest::sample::subsequence(
            PointClass::ALL.to_vec(),
            1..=6,
        )),
    )
        .prop_map(|(profile, all, points)| Options {
            profile: Profile::ALL[profile],
            points,
            methods: if all { Methods::All } else { Methods::Get },
            ..Options::default()
        })
}

fn checks() -> Vec<CheckSpec> {
    let host = CheckSpec {
        classes: vec![PointClass::Header, PointClass::Ambient],
        foreign_host: true,
        ..CheckSpec::new("host.header", Payloads::flat(3))
    };
    let authz = CheckSpec {
        target: Target::Endpoint,
        ..CheckSpec::new("authz.idor", Payloads::flat(2))
    };
    vec![xss(), traversal(), host, authz]
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    /// Same input, same plan; and the flows' and checks' order never
    /// changes it (ids are unique, so "newest" is one flow).
    #[test]
    fn scan_same_input_same_plan(
        specs in proptest::collection::btree_map(1u64..200, arb_flow(), 0..24),
        options in arb_options(),
        seed in any::<u64>(),
    ) {
        let flows: Vec<FlowInput> = specs
            .iter()
            .map(|(id, spec)| make(&(*id, spec.1, spec.2, spec.3, spec.4, spec.5, spec.6)))
            .collect();
        let checks = checks();
        let a = ScanPlan::build(&flows, &checks, &options);
        let b = ScanPlan::build(&flows, &checks, &options);
        prop_assert_eq!(&a, &b);
        // A fixed shuffle of the flows and the checks.
        let mut shuffled = flows;
        let len = shuffled.len();
        let mut state = seed | 1;
        for i in (1..len).rev() {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            let j = usize::try_from(state % (i as u64 + 1)).expect("small");
            shuffled.swap(i, j);
        }
        let mut reversed = checks;
        reversed.reverse();
        let c = ScanPlan::build(&shuffled, &reversed, &options);
        prop_assert_eq!(&a, &c);
        prop_assert_eq!(
            serde_json::to_string(&a).expect("json"),
            serde_json::to_string(&c).expect("json")
        );
        // The estimate is the sum of the work, and the bounds are ordered.
        let e = a.estimate();
        prop_assert_eq!(a.work().count() as u64, e.work);
        prop_assert!(e.requests.exact_if_silent <= e.requests.at_most);
        prop_assert_eq!(e.units, e.requests.at_most);
    }
}
