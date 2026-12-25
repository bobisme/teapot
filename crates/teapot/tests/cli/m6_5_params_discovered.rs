//! CLI tests of bn-1m2s (M6.5, notes/m6-5-layout.md, plan 9.13): what a
//! `params discover` run records. A name found is one lead of rule
//! `params.discovered`, marked in `params list` with its evidence and listed
//! in the job's result; a repeated run, and traffic that later carries the
//! name, update that lead and never make a second; a name that was only
//! inconclusive is never called discovered.
//!
//! The engine and the testbed run in this test's process (nextest runs each
//! test in its own), against the live engine's store writer: each test reads
//! back through the commands, after the run returned.

use serde_json::Value;
use teapot_testbed::endpoints::app::state;

use crate::exit_codes::stdout;
use crate::m6_5_params_discover::{discover, record};
use crate::macros_run::World;

const RULE: &str = "params.discovered";

/// The leads of the rule, in every state.
fn leads(w: &World) -> Vec<Value> {
    let (exit, value) = w.checked(&["leads", "list", "--rule", RULE, "--state", "all"]);
    assert_eq!(exit, 0, "{value:#}");
    value["leads"]["rows"].as_array().expect("rows").clone()
}

/// `teapot leads show ID`: the line `params list` prints beside a discovered
/// row, run as printed.
fn lead(w: &World, id: u64) -> Value {
    let (exit, value) = w.checked(&["leads", "show", &id.to_string()]);
    assert_eq!(exit, 0, "{value:#}");
    value["lead"].clone()
}

/// `params list --name NAME`, the rows.
fn params(w: &World, name: &str) -> Vec<Value> {
    let (exit, value) = w.checked(&["params", "list", "--name", name, "--limit", "500"]);
    assert_eq!(exit, 0, "{value:#}");
    value["params"].as_array().expect("params").clone()
}

fn ids(value: &Value) -> Vec<u64> {
    value
        .as_array()
        .expect("an array")
        .iter()
        .map(|v| v.as_u64().expect("an id"))
        .collect()
}

/// A found name is a lead with its evidence, a marked row in the inventory
/// that shows no observed count, and a line of the job's stored result.
#[test]
fn a_found_name_is_a_lead_a_marked_row_and_a_line_of_the_jobs_result() {
    let w = World::new(&[]);
    let report = record(&w, "GET", "/app/hidden/report?period=weekly", &[]);
    let (exit, value) = discover(&w, report, "query", &[]);
    assert_eq!(exit, 0, "{value:#}");
    let d = &value["discovered"];
    let job = d["job"].as_u64().expect("a job");
    let found = &d["classes"][0]["found"][0];
    assert_eq!(found["name"], "debug", "{d:#}");
    assert_eq!(found["point"], "p1:query:debug");
    let id = found["lead"].as_u64().expect("a lead");
    assert_eq!(ids(&d["leads"]), [id]);
    assert_eq!(
        (d["leads_total"].as_u64(), d["leads_not_raised"].as_u64()),
        (Some(1), Some(0))
    );
    assert_eq!(d["classes"][0]["found_total"], 1);
    // The lead: the rule, the point, the job, and the evidence by id.
    let shown = lead(&w, id);
    assert_eq!(shown["rule"], RULE, "{shown:#}");
    assert_eq!(shown["state"], "open");
    assert_eq!(shown["point"]["id"], "p1:query:debug", "{shown:#}");
    assert_eq!(shown["endpoint"]["method"], "GET");
    assert_eq!(shown["detail"]["job"], job);
    assert_eq!(shown["detail"]["outcome"], "found");
    assert_eq!(shown["detail"]["reference_flow"], report);
    let controls = ids(&shown["detail"]["control_flows"]);
    let probes = ids(&shown["detail"]["probe_flows"]);
    assert_eq!(controls.len(), 3, "{shown:#}");
    assert_eq!(probes, ids(&found["flows"]));
    let mut want: Vec<u64> = std::iter::once(report)
        .chain(controls.iter().copied())
        .chain(probes.iter().copied())
        .collect();
    want.sort_unstable();
    assert_eq!(ids(&shown["flows"]), want, "{shown:#}");
    // The evidence is flow ids and words: no marker, no page text.
    let text = shown["detail"].to_string();
    assert!(
        !text.contains(d["marker"].as_str().expect("marker")),
        "{text}"
    );
    // The inventory: a marked row, no observed counts, the evidence linked.
    let rows = params(&w, "debug");
    assert_eq!(rows.len(), 1, "{rows:#?}");
    let row = &rows[0];
    assert_eq!(
        (row["location"].as_str(), row["name"].as_str()),
        (Some("query"), Some("debug"))
    );
    assert_eq!(
        (row["nodes"].as_u64(), row["count"].as_u64()),
        (Some(0), Some(0))
    );
    assert_eq!(row["samples"], serde_json::json!([]));
    assert_eq!(ids(&row["discovered"]["leads"]), [id]);
    assert_eq!(row["discovered"]["job"], job);
    assert_eq!(row["discovered"]["observed"], false);
    assert_eq!(ids(&row["discovered"]["evidence_flows"]), want);
    assert!(
        row["example"]
            .as_str()
            .is_some_and(|e| e.contains("/app/hidden/report")),
        "{row:#}"
    );
    let out = w.run(&["params", "list", "--name", "debug"]);
    let text = stdout(&out);
    assert!(
        text.contains(&format!("lead {id} (job {job})")) && text.contains("no flow carried it"),
        "{text}"
    );
    assert!(!text.contains("discovered_shown"), "{text}");
    // The job's stored result names it and its lead.
    let (exit, value) = w.checked(&["jobs", "show", &job.to_string()]);
    assert_eq!(exit, 0, "{value:#}");
    let stored = &value["job"]["discovery"];
    assert_eq!(stored["found_total"], 1, "{value:#}");
    assert_eq!(stored["found"][0]["name"], "debug");
    assert_eq!(stored["found"][0]["lead"], id);
    assert_eq!(stored["leads_total"], 1);
    assert_eq!(stored["end"], "completed");
    // Nothing that no flow carried counts as seen.
    assert!(state::counter("hidden_triggered") >= 2);
}

/// A run again, and traffic that later carries the name, update the one lead.
#[test]
fn a_repeated_run_and_later_traffic_never_make_a_second_lead() {
    let w = World::new(&[]);
    let report = record(&w, "GET", "/app/hidden/report?period=weekly", &[]);
    let (exit, first) = discover(&w, report, "query", &["--seed", "1"]);
    assert_eq!(exit, 0, "{first:#}");
    let first = &first["discovered"];
    let id = first["leads"][0].as_u64().expect("a lead");
    let first_flows = ids(&lead(&w, id)["flows"]);
    // Again: the same lead, seen twice, the latest job and flows.
    let (exit, second) = discover(&w, report, "query", &["--seed", "2"]);
    assert_eq!(exit, 0, "{second:#}");
    let second = &second["discovered"];
    assert_eq!(ids(&second["leads"]), [id], "{second:#}");
    assert_ne!(second["job"], first["job"]);
    let rows = leads(&w);
    assert_eq!(rows.len(), 1, "{rows:#?}");
    assert_eq!(rows[0]["seen"], 2);
    let shown = lead(&w, id);
    assert_eq!(shown["seen"], 2);
    assert_eq!(shown["detail"]["job"], second["job"], "{shown:#}");
    let flows = ids(&shown["flows"]);
    assert!(
        flows
            .iter()
            .all(|f| !first_flows.contains(f) || *f == report),
        "the evidence is the latest run's: {flows:?} against {first_flows:?}"
    );
    // Traffic that carries the name lands on the same endpoint: one row, now
    // with observed counts, the same lead, the discovery kept.
    let seen = record(&w, "GET", "/app/hidden/report?period=weekly&debug=1", &[]);
    let began = std::time::Instant::now();
    let row = loop {
        let rows = params(&w, "debug");
        assert_eq!(rows.len(), 1, "{rows:#?}");
        if rows[0]["nodes"].as_u64() == Some(1) || began.elapsed().as_secs() > 30 {
            break rows[0].clone();
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    };
    assert_eq!(row["nodes"], 1, "the site map folded flow {seen}: {row:#}");
    assert_eq!(row["count"], 1);
    assert_eq!(row["discovered"]["observed"], true, "{row:#}");
    assert_eq!(ids(&row["discovered"]["leads"]), [id]);
    // And a run again after it: still the one lead.
    let (exit, third) = discover(&w, report, "query", &["--seed", "3"]);
    assert_eq!(exit, 0, "{third:#}");
    assert_eq!(ids(&third["discovered"]["leads"]), [id], "{third:#}");
    let rows = leads(&w);
    assert_eq!(rows.len(), 1, "{rows:#?}");
    assert_eq!(rows[0]["seen"], 3);
}

/// Stores `name` as discovered on the endpoint of lead `like`, as a run that
/// found it would have.
fn plant_discovery(w: &World, like: u64, name: &str) {
    let db = rusqlite::Connection::open(w.project().join(".teapot/project.db")).expect("database");
    db.busy_timeout(std::time::Duration::from_secs(30))
        .expect("timeout");
    let (shape, point) = (
        "s1-0000000000000000000000000000000a",
        format!("p1:query:{name}"),
    );
    let key = teapot_core::findings::lead_key(RULE, shape, Some(&point));
    let planted = db
        .execute(
            "INSERT INTO leads (rule, merge_key, shape_key, host, port, method, template, \
             point_id, point, title, detail, weight, source, first_at, last_at) \
             SELECT rule, ?3, ?4, host, port, method, template, ?5, json_set(point, '$.name', ?2, '$.inventory_name', ?2), \
             title, detail, weight, source, first_at, last_at FROM leads WHERE id = ?1",
            rusqlite::params![like.cast_signed(), name, key.as_str(), shape, point],
        )
        .expect("plant");
    assert_eq!(planted, 1);
}

/// bn-gcg6: a run from a request that already carries a discovered name finds
/// the others again as the leads they are.
#[test]
fn a_run_from_a_request_with_a_discovered_name_makes_no_second_lead() {
    let w = World::new(&[]);
    let from = |target: &str, seed: &str| {
        let flow = record(&w, "GET", target, &[]);
        let (exit, run) = discover(&w, flow, "query", &["--seed", seed]);
        assert_eq!(exit, 0, "{run:#}");
        ids(&run["discovered"]["leads"])
    };
    // A name that an earlier run found, as its lead is stored.
    let debug = from("/app/hidden/report?period=weekly", "1");
    assert_eq!(debug.len(), 1);
    plant_discovery(&w, debug[0], "trace");
    let again = from("/app/hidden/report?period=weekly&trace=1", "2");
    assert_eq!(again, debug, "{:#?}", leads(&w));
    assert_eq!(lead(&w, debug[0])["seen"], 2);
}

/// Each class has its own point: the same name in another place is another
/// lead; a header and a cookie keep the endpoint's key.
#[test]
fn each_class_records_its_own_point() {
    let w = World::new(&[]);
    let profile = record(&w, "GET", "/app/hidden/profile", &[]);
    let prefs = record(
        &w,
        "GET",
        "/app/hidden/prefs",
        &["--header", "Cookie: theme=dark"],
    );
    let (exit, header) = discover(&w, profile, "header", &[]);
    assert_eq!(exit, 0, "{header:#}");
    let (exit, cookie) = discover(&w, prefs, "cookie", &[]);
    assert_eq!(exit, 0, "{cookie:#}");
    let ids: Vec<u64> = leads(&w)
        .iter()
        .map(|l| l["id"].as_u64().expect("an id"))
        .collect();
    assert_eq!(ids.len(), 2, "{ids:?}");
    let points: Vec<String> = ids
        .iter()
        .map(|id| {
            lead(&w, *id)["point"]["id"]
                .as_str()
                .unwrap_or_default()
                .to_owned()
        })
        .collect();
    assert!(
        points.iter().any(|p| p == "p1:header:x-debug"),
        "{points:?}"
    );
    assert!(points.iter().any(|p| p == "p1:cookie:debug"), "{points:?}");
    // Marked rows, by location.
    let rows = params(&w, "debug");
    let marked: Vec<(&str, bool)> = rows
        .iter()
        .map(|r| {
            (
                r["location"].as_str().unwrap_or_default(),
                r["discovered"].is_object(),
            )
        })
        .collect();
    assert!(marked.contains(&("cookie", true)), "{rows:#?}");
    assert!(marked.contains(&("header", true)), "{rows:#?}");
}

/// A header the inventory does not list (`X-Debug`) is not part of the
/// shape key, so a whole analysis is enough for a lead; run again it is the
/// same lead. The same header on a reference whose shape reading was cut
/// has no lead (a cut analysis is no identity for any class).
#[test]
fn an_unlisted_header_has_a_lead_on_a_whole_shape_and_none_on_a_cut_one() {
    let w = World::new(&[]);
    let profile = record(&w, "GET", "/app/hidden/profile", &[]);
    let (exit, first) = discover(&w, profile, "header", &[]);
    assert_eq!(exit, 0, "{first:#}");
    let found = &first["discovered"]["classes"][0]["found"][0];
    assert_eq!(found["name"], "X-Debug", "{first:#}");
    assert_eq!(found["point"], "p1:header:x-debug");
    let id = found["lead"].as_u64().expect("a lead");
    assert_eq!(found["not_raised"], Value::Null);
    let (exit, second) = discover(&w, profile, "header", &["--seed", "3"]);
    assert_eq!(exit, 0, "{second:#}");
    assert_eq!(
        second["discovered"]["classes"][0]["found"][0]["lead"], id,
        "{second:#}"
    );
    assert_eq!(leads(&w).len(), 1);
    // Cut: 128 query names and one more.
    let names: Vec<String> = (0..128).map(|i| format!("a{i:03}=1")).collect();
    let path = format!("/app/hidden/profile?{}&zleft=1", names.join("&"));
    let crowded = record(&w, "GET", &path, &[]);
    let (exit, cut) = discover(&w, crowded, "header", &[]);
    assert_eq!(exit, 0, "{cut:#}");
    let found = &cut["discovered"]["classes"][0]["found"][0];
    assert_eq!(found["name"], "X-Debug", "{cut:#}");
    assert_eq!(found["lead"], Value::Null, "{cut:#}");
    assert_eq!(found["not_raised"], "shape-incomplete", "{cut:#}");
    assert_eq!(leads(&w).len(), 1, "no second lead");
}

/// A reference the shape reading cuts has no trusted identity (review
/// cr-aytu4n th-1dnb3e): two references with 128 query names and one more
/// each have the same key, so a lead on it would merge two proven inputs
/// and the later run would replace the earlier evidence. Both runs find
/// `debug`, raise no lead, and say why in the job's result.
#[test]
fn a_cut_shape_raises_no_lead_and_the_jobs_say_why() {
    let w = World::new(&[]);
    let names: Vec<String> = (0..128).map(|i| format!("a{i:03}=1")).collect();
    let mut jobs = Vec::new();
    for extra in ["zleft", "zright"] {
        let path = format!("/app/hidden/report?{}&{extra}=1", names.join("&"));
        let flow = record(&w, "GET", &path, &[]);
        let (exit, value) = discover(&w, flow, "query", &["--max-candidates", "10000"]);
        assert_eq!(exit, 0, "{value:#}");
        let d = &value["discovered"];
        let found = &d["classes"][0]["found"][0];
        assert_eq!(found["name"], "debug", "{d:#}");
        assert_eq!(found["lead"], Value::Null, "{d:#}");
        assert_eq!(found["not_raised"], "shape-incomplete", "{d:#}");
        assert_eq!(d["leads"], serde_json::json!([]), "{d:#}");
        assert_eq!(d["leads_not_raised"], 1, "{d:#}");
        jobs.push(d["job"].as_u64().expect("a job"));
    }
    assert!(leads(&w).is_empty(), "{:#?}", leads(&w));
    let rows = params(&w, "debug");
    assert!(rows.is_empty(), "{rows:#?}");
    // Each job's own result says the same, in text and JSON.
    for job in jobs {
        let (exit, shown) = w.checked(&["jobs", "show", &job.to_string()]);
        assert_eq!(exit, 0, "{shown:#}");
        let found = &shown["job"]["discovery"]["found"][0];
        assert_eq!(found["name"], "debug", "{shown:#}");
        assert_eq!(found["lead"], Value::Null, "{shown:#}");
        assert_eq!(found["not_raised"], "shape-incomplete", "{shown:#}");
    }
}

/// A name that was only inconclusive is listed with its reason and is never
/// discovered: no lead, no marked row, no found line in the job's result.
#[test]
fn an_inconclusive_run_discovers_nothing() {
    let w = World::new(&[]);
    let flaky = record(&w, "GET", "/app/hidden/flaky", &[]);
    let (exit, value) = discover(&w, flaky, "query", &[]);
    assert_eq!(exit, 0, "{value:#}");
    let d = &value["discovered"];
    assert_eq!(d["classes"][0]["outcome"], "inconclusive", "{d:#}");
    assert_eq!(d["classes"][0]["found_total"], 0);
    assert_eq!(
        (d["leads_total"].as_u64(), d["leads_not_raised"].as_u64()),
        (Some(0), Some(0))
    );
    assert_eq!(d["leads"], serde_json::json!([]));
    assert_eq!(leads(&w), Vec::<Value>::new());
    for name in ["debug", "admin", "test"] {
        assert_eq!(params(&w, name), Vec::<Value>::new(), "{name}");
    }
    let job = d["job"].as_u64().expect("a job");
    let (exit, value) = w.checked(&["jobs", "show", &job.to_string()]);
    assert_eq!(exit, 0, "{value:#}");
    let stored = &value["job"]["discovery"];
    assert_eq!(stored["found_total"], 0, "{value:#}");
    assert_eq!(stored["found"], serde_json::json!([]));
    let reasons: Vec<&str> = stored["inconclusive"]
        .as_array()
        .expect("inconclusive")
        .iter()
        .filter_map(|g| g["reason"].as_str())
        .collect();
    assert_eq!(reasons, ["unstable-baseline"], "{value:#}");
}
