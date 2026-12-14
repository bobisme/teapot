//! CLI tests of `crawl start --from-api` (bn-35go, M6.5,
//! notes/m6-5-layout.md, plan 9.11): the command's checks, the dry run, the
//! confirmation and its estimate, the out-of-scope refusal, and a crawl of
//! the testbed's `OpenAPI` fixture (bn-cr34) counted at its counters.
//!
//! The engine and the testbed run in this test's process (nextest runs each
//! test in its own), so the testbed's counters are this test's alone.

use serde_json::Value;
use teapot_testbed::endpoints::app::api_docs::OPENAPI;
use teapot_testbed::endpoints::app::state;

use crate::macros_run::World;

fn reason(value: &Value) -> &str {
    value["error"]["reason"].as_str().unwrap_or_default()
}

/// Writes the fixture and imports it with `--server`.
fn import(w: &World, name: &str, server: &str) -> u64 {
    let path = w.root().join(name);
    std::fs::write(&path, OPENAPI).expect("write the fixture");
    let file = path.to_string_lossy().into_owned();
    let (exit, value) = w.json(&["api", "import", &file, "--server", server]);
    assert_eq!(exit, 0, "{value:#}");
    value["api"]["document"]
        .as_u64()
        .unwrap_or_else(|| panic!("a document: {value:#}"))
}

fn counters() -> [u64; 6] {
    [
        "docs_api_health",
        "docs_api_teas_list",
        "docs_api_teas_get",
        "docs_api_reviews",
        "docs_api_teas_create",
        "docs_api_teas_delete",
    ]
    .map(state::counter)
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "one project: the refusals, the dry run, the confirmation and the crawl, in order"
)]
fn from_api_checks_its_flags_dry_runs_confirms_with_the_estimate_and_crawls() {
    let w = World::new(&[]);
    // Nothing imported yet.
    let (exit, value) = w.json(&["crawl", "start", "--from-api", "all", "--dry-run"]);
    assert_eq!((exit, reason(&value)), (1, "no-api-document"), "{value:#}");
    // The flags that do not go with it.
    let (exit, value) = w.json(&["crawl", "start", "--api-methods", "all", "--dry-run"]);
    assert_eq!(
        (exit, reason(&value)),
        (1, "api-methods-without-from-api"),
        "{value:#}"
    );
    let (exit, value) = w.json(&["crawl", "start", "--from-api", "x1", "--dry-run"]);
    assert_eq!((exit, reason(&value)), (1, "bad-from-api"), "{value:#}");
    let doc = import(&w, "openapi3.json", &w.tb_origin());
    let (exit, value) = w.json(&[
        "crawl",
        "start",
        "--from-api",
        "all",
        "--mode",
        "browser",
        "--dry-run",
    ]);
    assert_eq!((exit, reason(&value)), (1, "api-needs-http"), "{value:#}");
    let (exit, value) = w.json(&[
        "crawl",
        "start",
        &w.tb_origin(),
        "--from-api",
        "all",
        "--dry-run",
    ]);
    assert_eq!((exit, reason(&value)), (1, "seed-and-from"), "{value:#}");
    let (exit, value) = w.json(&["crawl", "start", "--from-api", "99", "--dry-run"]);
    assert_eq!(
        (exit, reason(&value)),
        (1, "unknown-api-document"),
        "{value:#}"
    );

    // The dry run names the operations, their targets, the policy and the
    // estimate, and sends nothing.
    let (exit, value) = w.checked(&[
        "crawl",
        "start",
        "--from-api",
        &doc.to_string(),
        "--dry-run",
    ]);
    assert_eq!(exit, 0, "{value:#}");
    let api = &value["crawl"]["api"];
    assert_eq!(api["methods"], "safe", "{api:#}");
    assert_eq!(api["planned"], 4, "{api:#}");
    assert_eq!(api["state_changing"], 0, "{api:#}");
    assert_eq!(api["estimate"][0]["method"], "GET", "{api:#}");
    assert_eq!(api["estimate"][0]["count"], 4, "{api:#}");
    let ops = api["operations"].as_array().expect("operations");
    assert_eq!(ops.len(), 6, "{api:#}");
    let reviews = ops
        .iter()
        .find(|o| o["operation"] == "/app/docs-api/v1/teas/{id}/reviews")
        .expect("the documented-only operation");
    assert_eq!(reviews["outcome"], "queued");
    assert_eq!(
        reviews["target"],
        format!("{}/app/docs-api/v1/teas/1/reviews", w.tb_origin())
    );
    let delete = ops
        .iter()
        .find(|o| o["method"] == "DELETE")
        .expect("the DELETE");
    assert_eq!(delete["outcome"], "method-not-allowed");
    assert_eq!(counters(), [0; 6], "a dry run sends nothing");

    // The opt-in is level 2: its confirmation gives the exact estimate.
    let (exit, value) = w.json(&[
        "crawl",
        "start",
        "--from-api",
        "all",
        "--api-methods",
        "all",
    ]);
    assert_eq!(
        (exit, reason(&value)),
        (1, "confirmation-required"),
        "{value:#}"
    );
    let message = value["error"]["message"].as_str().expect("message");
    let origin = w.tb_origin();
    for part in [
        "2 state-changing request(s)".to_owned(),
        format!("1 POST to {origin}"),
        format!("1 DELETE to {origin}"),
        format!("4 GET to {origin}"),
    ] {
        assert!(message.contains(&part), "{part}: {message}");
    }
    assert_eq!(counters(), [0; 6], "nothing sent before the confirmation");

    // Confirmed: exactly the estimate reaches the testbed.
    let (exit, value) = w.checked(&[
        "crawl",
        "start",
        "--from-api",
        "all",
        "--api-methods",
        "all",
        "--yes",
        "--wait",
    ]);
    assert_eq!(exit, 0, "{value:#}");
    assert_eq!(value["crawl"]["state"], "completed", "{value:#}");
    assert_eq!(counters(), [1, 1, 1, 1, 1, 1], "{value:#}");
    let (exit, flows) = w.json(&["flows", "list", "tag:from-api"]);
    assert_eq!(exit, 0, "{flows:#}");
    assert_eq!(
        flows["flows"].as_array().map(Vec::len),
        Some(6),
        "{flows:#}"
    );

    // An origin out of scope sends nothing and is refused before a job.
    let other = import(&w, "elsewhere.json", "http://api.other.invalid");
    let (exit, value) = w.json(&["crawl", "start", "--from-api", &other.to_string(), "--wait"]);
    assert_eq!((exit, reason(&value)), (4, "out-of-scope"), "{value:#}");
    assert_eq!(counters(), [1, 1, 1, 1, 1, 1]);
}
