//! The CLI half of the uncertain-outcome and session-retry suite. Owner:
//! bn-3e49 (M4, notes/m4-layout.md).
//!
//! Every case of the bone's criteria runs on virtual time in
//! `crates/teapot-engine/tests/lab/m4_outcomes.rs`; the commands themselves
//! against act-then-drop are tested by their bones (`macros_run.rs`,
//! `macros_verify.rs`, `replay_macro.rs`, `requests.rs`). What is here
//! needs the real engine and cannot be a lab test: the job rows of a
//! command are written by the engine's `teapot-jobs` thread, and the
//! question is what a person who types the next command at once sees
//! (bn-2tqj: a job id is handed out only once its start row is readable,
//! and a command that waited for its job answers once the end row is).
//! `authz compare` without `--wait` has the same check in
//! `authz_compare.rs`, whose world has logged-in sessions.
//!
//! The fixture is `macros_run.rs`'s `World` (the built binary, a real
//! engine on loopback, the testbed in this process, private HOME and XDG
//! directories). No wait here is a fixed sleep: the commands are run back
//! to back, as a script would.

use serde_json::Value;

use crate::macros_run::{World, find};

/// Crawls started and looked up at once.
const ROUNDS: usize = 10;

fn has_id(list: &Value, id: u64) -> bool {
    list["jobs"]
        .as_array()
        .is_some_and(|rows| rows.iter().any(|r| r["id"].as_u64() == Some(id)))
}

/// `crawl start` (no `--wait`) hands out a job id; it, and the next
/// command (`crawl status <id>`, `jobs list`), must find the job, not
/// answer "no such job" because its row is still queued for the jobs
/// thread.
#[test]
fn a_crawl_job_id_is_found_by_status_and_jobs_list_right_after_start() {
    let world = World::new(&[]);
    let seed = format!("{}/app/home", world.tb_origin());
    let mut missed = Vec::new();
    let mut started_ok = 0;
    for round in 0..ROUNDS {
        let (exit, started) = world.json(&[
            "crawl",
            "start",
            &seed,
            "--mode",
            "http",
            "--session",
            "none",
            "--max-requests",
            "2",
        ]);
        let Some(id) = started["crawl"]["job"].as_u64().filter(|_| exit == 0) else {
            missed.push(format!(
                "round {round}: crawl start: exit {exit}: {started}"
            ));
            continue;
        };
        started_ok += 1;
        let (exit, status) = world.json(&["crawl", "status", &id.to_string()]);
        if exit != 0 || status["crawl"]["job"].as_u64() != Some(id) {
            missed.push(format!(
                "round {round}: crawl status {id}: exit {exit}: {status}"
            ));
        }
        let (exit, list) = world.json(&["jobs", "list", "--kind", "crawl"]);
        if exit != 0 || !has_id(&list, id) {
            missed.push(format!(
                "round {round}: jobs list: exit {exit}: no {id} in {list}"
            ));
        }
    }
    // Every crawl that was started ends, and has its row by then (even one
    // whose `crawl start` said there was no such job).
    let rows = world.jobs_of("crawl", ROUNDS);
    assert_eq!(rows.len(), ROUNDS, "{started_ok} started as reported");
    assert!(missed.is_empty(), "{missed:#?}");
}

/// One `GET`, nothing changed.
const HOME: &str = r#"format = 1

[[steps]]
state_changing = false

[steps.request]
method = "GET"
url = "http://TB/app/home"
"#;

/// `macros run` waits for its job; once it answered, `jobs list` shows the
/// job finished, not `running` or `ending` (its end row is written first).
#[test]
fn a_macro_run_is_finished_in_jobs_list_right_after_it_answers() {
    let world = World::new(&[]);
    world.macro_file("home", HOME);
    let mut missed = Vec::new();
    for round in 0..ROUNDS {
        let (exit, ran) = world.json(&["macros", "run", "home", "--session", "none", "--yes"]);
        let Some(id) = find(&ran, "job")
            .and_then(Value::as_u64)
            .filter(|_| exit == 0)
        else {
            missed.push(format!("round {round}: macros run: exit {exit}: {ran}"));
            continue;
        };
        let (exit, list) = world.json(&["jobs", "list", "--kind", "macro-run"]);
        let state = find(&list, "jobs")
            .and_then(Value::as_array)
            .and_then(|rows| {
                rows.iter()
                    .find(|r| r["id"].as_u64() == Some(id))
                    .map(|r| r["state"].clone())
            });
        if exit != 0 || state != Some(Value::from("completed")) {
            missed.push(format!(
                "round {round}: jobs list: exit {exit}: job {id} is {state:?} in {list}"
            ));
        }
    }
    let rows = world.jobs_of("macro-run", ROUNDS);
    assert_eq!(rows.len(), ROUNDS, "{rows:?}");
    assert!(missed.is_empty(), "{missed:#?}");
}
