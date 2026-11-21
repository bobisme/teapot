//! CLI tests of `flows replay --macro NAME --step N`. Owner: bn-wyh7 (M4,
//! notes/m4-layout.md).
//!
//! The fixture is `macros_run.rs`'s (`World`: a project, alice, a real
//! engine on loopback, the real testbed in this process, a pass that lists
//! only the loopback ports of the test, and the testbed checkout as the
//! macro `checkout`). The testbed's counters are one per process, so these
//! tests assert on what the peer answered (flows) and on `act_drop_get` only
//! (the GET variant of the act-then-drop endpoint, which no other test
//! calls), and never place an order. Every wait has a hang guard
//! of 30 s or more; nothing asserts a wall-clock duration; every send goes to
//! `127.0.0.1`.

use std::time::Duration;

use serde_json::Value;
use teapot_api::commands::all;
use teapot_api::commands::guide::command_of;
use teapot_api::registry::error_schema;
use teapot_testbed::endpoints::app::state;

use crate::exit_codes::{stderr, stdout};
use crate::json_schema::check;
use crate::macros_run::{
    CHECKOUT, GUARD, ORDERS, SECRET_MARK, World, find, nothing_connected, serve,
};

/// A value an origin answers, which the macro extracts: it must never be
/// printed or stored.
const TICKET_MARK: &str = "MARKER-replay-ticket-41c7aa90d2";

/// The testbed checkout with a second, ignored key in the basket body
/// reached by a substitution (step 4's `qty` has none: the edit adds the
/// tampered value where the macro wrote a literal).
fn world() -> World {
    let world = World::new(&[]);
    world.macro_file("checkout", CHECKOUT);
    let (exit, value) = world.json(&["sessions", "use", "alice"]);
    assert_eq!(exit, 0, "{value:#}");
    world
}

/// `flows replay <extra> --yes` as JSON, checked against the published
/// schema (the result on exit 0, the error otherwise).
fn replay(world: &World, extra: &[&str]) -> (i32, Value) {
    let mut args = vec!["flows", "replay"];
    args.extend_from_slice(extra);
    args.push("--yes");
    let (exit, value) = world.json(&args);
    let infos = all().expect("registry");
    let line = format!("teapot {}", args.join(" "));
    let info = command_of(&infos, &line).expect("flows replay is a command");
    let schema = if exit == 0 {
        info.schema().result.clone()
    } else {
        error_schema()
    };
    let errors = check(&schema, &value);
    assert!(errors.is_empty(), "{line}: {errors:#?}\n{value:#}");
    (exit, value)
}

/// The `macro_replay` object of a result.
fn replayed(value: &Value) -> &Value {
    find(value, "macro_replay").unwrap_or_else(|| panic!("no macro_replay in {value:#}"))
}

/// The `flows replay` job rows, once none is running (the end row is
/// written after the command answered; hang guard).
fn replay_jobs(world: &World) -> Vec<teapot_store::jobs::JobRow> {
    replay_jobs_at_least(world, 0)
}

/// The `replay-macro` job rows once there are `at_least` of them and none is
/// running. A job's row is written by the job row thread after the command
/// has answered, so right after the last call the newest job may have no
/// row yet (bn-39nr: a count read too early was one short under load).
/// Hang guard as everywhere.
fn replay_jobs_at_least(world: &World, at_least: usize) -> Vec<teapot_store::jobs::JobRow> {
    let began = std::time::Instant::now();
    loop {
        let rows: Vec<_> = world
            .jobs()
            .into_iter()
            .filter(|j| j.kind == "replay-macro")
            .collect();
        let settled = rows.len() >= at_least && rows.iter().all(|j| j.state != "running");
        if settled || began.elapsed() > GUARD {
            return rows;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// The `checkout_token` the page of a flow offered.
fn page_token(flow: &Value) -> String {
    let body = find(flow, "response_body")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let after = body
        .split("name=\"checkout_token\" value=\"")
        .nth(1)
        .unwrap_or_else(|| panic!("no checkout_token in {body}"));
    after.split('"').next().unwrap_or_default().to_owned()
}

fn answer(body: &str) -> String {
    format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
}

#[test]
fn step_four_with_a_tampered_qty_reaches_the_peer_with_a_fresh_nonce() {
    let world = world();

    // qty -1: the peer sees -1 and the nonce the page of THIS call offered.
    let mut tokens = Vec::new();
    for _ in 0..2 {
        let (exit, value) = replay(
            &world,
            &["--macro", "checkout", "--step", "4", "--set", "json:qty=-1"],
        );
        assert_eq!(exit, 0, "{value:#}");
        let run = replayed(&value);
        assert_eq!(run["step"], 4, "{value:#}");
        assert_eq!(run["units"], 4, "{value:#}");
        assert_eq!(value["flow"]["session"]["name"], "alice", "{value:#}");
        assert_eq!(value["flow"]["session"]["source"], "default", "{value:#}");
        let prep = run["preparatory"].as_array().expect("preparatory");
        assert_eq!(prep.len(), 3, "{value:#}");
        for row in prep {
            assert_eq!(row["outcome"], "complete", "{value:#}");
        }
        assert_eq!(run["replayed"]["outcome"], "complete", "{value:#}");
        // The peer refuses a negative quantity: a 400 for the tampered one.
        assert_eq!(run["replayed"]["status"], 400, "{value:#}");
        let page = page_token(&world.flow(prep[2]["flow"].as_u64().expect("page flow")));
        assert!(page.starts_with("chk-"), "{page}");
        let sent = world.flow(run["replayed"]["flow"].as_u64().expect("step flow"));
        let body = find(&sent, "request_body")
            .and_then(Value::as_str)
            .expect("request body");
        assert!(body.contains("\"qty\":-1"), "{body}");
        assert!(
            body.contains(&format!("\"checkout_token\":\"{page}\"")),
            "step 4 carried a token other than the page's: {body} / {page}"
        );
        tokens.push(page);
    }
    assert_ne!(tokens[0], tokens[1], "the nonce is fresh on every call");

    // The same step with a valid edit is accepted: the fresh nonce and the
    // fresh CSRF token of the earlier steps were good.
    let (exit, value) = replay(
        &world,
        &["--macro", "checkout", "--step", "4", "--set", "json:qty=2"],
    );
    assert_eq!(exit, 0, "{value:#}");
    assert_eq!(replayed(&value)["replayed"]["status"], 200, "{value:#}");
    // The peer made a basket of 2 (its answer is the proof).
    let answer = world.flow(
        replayed(&value)["replayed"]["flow"]
            .as_u64()
            .expect("step flow"),
    );
    let body = find(&answer, "response_body")
        .and_then(Value::as_str)
        .expect("response body");
    assert!(body.contains("\"qty\":2"), "{body}");

    // Three jobs of kind replay-macro, each with its settings and session.
    let jobs = replay_jobs_at_least(&world, 3);
    assert_eq!(jobs.len(), 3, "{jobs:?}");
    assert!(jobs.iter().all(|j| j.state == "completed"), "{jobs:?}");
    assert!(jobs.iter().all(|j| j.session.as_deref() == Some("alice")));
    assert!(jobs.iter().all(|j| j.settings["macro"] == "checkout"));
    assert!(jobs.iter().all(|j| j.settings["step"] == 4));
}

#[test]
fn dry_run_lists_the_steps_the_units_and_the_changing_ones_and_sends_nothing() {
    let world = World::new(&[]);
    world.macro_file(
        "probe",
        r#"format = 1

[[steps]]
state_changing = true

[steps.request]
method = "POST"
url = "http://ORIGIN_A/one"
headers = [["Content-Type", "text/plain"]]
body = { text = "a=1" }

[[steps]]
state_changing = false

[steps.request]
method = "GET"
url = "http://ORIGIN_A/two"

[[steps]]
state_changing = true

[steps.request]
method = "POST"
url = "http://ORIGIN_A/three"
headers = [["Content-Type", "application/json"]]
body = { text = '{"qty":1}' }
"#,
    );
    // No --yes: a dry run is level 1.
    let (exit, value) = world.json(&[
        "flows",
        "replay",
        "--macro",
        "probe",
        "--step",
        "3",
        "--set",
        "json:qty=-1",
        "--dry-run",
    ]);
    assert_eq!(exit, 0, "{value:#}");
    let run = replayed(&value);
    assert_eq!(run["units"], 3, "{value:#}");
    assert_eq!(
        run["state_changing"],
        serde_json::json!([1, 3]),
        "{value:#}"
    );
    assert_eq!(run["preparatory"].as_array().expect("prep").len(), 2);
    assert_eq!(run["replayed"]["outcome"], "planned");
    assert_eq!(run["job"], Value::Null);
    assert_eq!(value["flow"]["dry_run"], true, "{value:#}");
    assert!(nothing_connected(&world.a), "a dry run sent a request");
    assert!(replay_jobs(&world).is_empty(), "a dry run started a job");

    // Without --dry-run and without --yes it is level 2 and sends nothing.
    let (exit, value) = world.json(&["flows", "replay", "--macro", "probe", "--step", "3"]);
    assert_ne!(exit, 0, "{value:#}");
    assert_eq!(
        value["error"]["reason"], "confirmation-required",
        "{value:#}"
    );
    assert!(nothing_connected(&world.a), "an unconfirmed call sent");
}

#[test]
fn an_unknown_outcome_in_an_earlier_step_stops_before_step_n() {
    let _counters = ORDERS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let world = World::new(&[]);
    world.macro_file(
        "drop",
        r#"format = 1

[[steps]]
state_changing = true

[steps.request]
method = "GET"
url = "http://TB/app/api/act-drop"

[[steps]]
state_changing = true

[steps.request]
method = "POST"
url = "http://ORIGIN_A/second"
headers = [["Content-Type", "text/plain"]]
body = { text = "x=1" }
"#,
    );
    let before = state::counter("act_drop_get");
    let (exit, value) = replay(&world, &["--macro", "drop", "--step", "2"]);
    assert_eq!(exit, 2, "{value:#}");
    assert_eq!(value["error"]["reason"], "outcome-unknown", "{value:#}");
    // The server acted once: no retry; and step 2's endpoint was never
    // touched.
    assert_eq!(state::counter("act_drop_get"), before + 1);
    assert!(nothing_connected(&world.a), "step 2 was sent");
    let jobs = replay_jobs_at_least(&world, 1);
    assert_eq!(jobs.len(), 1, "{jobs:?}");
    assert_eq!(jobs[0].state, "failed", "{jobs:?}");
    assert_eq!(jobs[0].end_reason.as_deref(), Some("outcome-unknown"));
    let result = jobs[0].result.clone().expect("result");
    assert_eq!(result["units"], 1, "{result:#}");
    assert_eq!(result["preparatory"][0]["outcome"], "unknown", "{result:#}");
    assert_eq!(result["replayed"]["outcome"], "not-run", "{result:#}");
}

#[test]
fn a_missing_extraction_in_an_earlier_step_stops_before_step_n() {
    let world = World::new(&[]);
    world.macro_file(
        "missing",
        r#"format = 1

[[steps]]
state_changing = false

[steps.request]
method = "GET"
url = "http://TB/hello"

[[steps.extract]]
name = "gone"
from = "regex"
expr = "never-there-([0-9]+)"

[[steps]]
state_changing = true

[steps.request]
method = "POST"
url = "http://ORIGIN_A/second"
headers = [["Content-Type", "text/plain"]]
body = { text = "x={{gone}}" }
"#,
    );
    let (exit, value) = replay(&world, &["--macro", "missing", "--step", "2"]);
    assert_eq!(exit, 2, "{value:#}");
    assert_eq!(value["error"]["reason"], "extract-missing", "{value:#}");
    let message = value["error"]["message"].as_str().expect("message");
    assert!(
        message.contains("step 1") && message.contains("gone"),
        "{message}"
    );
    assert!(nothing_connected(&world.a), "step 2 was sent");
}

/// Step 3 sends the secret to listener A, which is not one of alice's
/// origins (the testbed is); step 2 sends it to the testbed, and no edit can
/// move that step to another host.
const SECRETS: &str = r#"format = 1

[[steps]]
state_changing = false

[steps.request]
method = "GET"
url = "http://TB/hello"

[[steps]]
state_changing = false

[steps.request]
method = "GET"
url = "http://TB/hello"
headers = [["X-Token", "{{secret:alice.token}}"]]

[[steps]]
state_changing = true

[steps.request]
method = "POST"
url = "http://ORIGIN_A/leak"
headers = [["X-Token", "{{secret:alice.token}}"], ["Content-Type", "text/plain"]]
body = { text = "t=1" }
"#;

#[test]
fn a_secret_toward_another_origin_stops_with_session_origin_and_edits_cannot_move_it() {
    let world = world();
    world.macro_file("secrets", SECRETS);

    // Step 2: the destination is not alice's: nothing is sent to A, the
    // preparatory step ran.
    let (exit, value) = replay(
        &world,
        &[
            "--macro",
            "secrets",
            "--step",
            "3",
            "--header",
            "X-Probe: 1",
        ],
    );
    assert_eq!(exit, 4, "{value:#}");
    assert_eq!(value["error"]["reason"], "session-origin", "{value:#}");
    assert!(nothing_connected(&world.a), "a secret went to A");
    let text = value.to_string();
    assert!(!text.contains(SECRET_MARK), "{text}");

    // Step 3 goes to the testbed (an origin): an edited Host header would
    // route the secret under another name, so it is refused, and so is
    // every edit that names another destination.
    for header in ["Host: evil.example:9", "host: 127.0.0.1:1"] {
        let (exit, value) = replay(
            &world,
            &["--macro", "secrets", "--step", "2", "--header", header],
        );
        assert_eq!(exit, 4, "{value:#}");
        assert_eq!(
            value["error"]["reason"], "edit-moves-destination",
            "{value:#}"
        );
        assert!(!value.to_string().contains(SECRET_MARK));
    }
    let jobs = replay_jobs_at_least(&world, 3);
    assert_eq!(jobs.len(), 3, "{jobs:?}");
    assert!(jobs.iter().all(|j| j.state == "failed"), "{jobs:?}");
    let refused = jobs
        .iter()
        .find(|j| j.end_reason.as_deref() == Some("edit-moves-destination"))
        .expect("a refused edit");
    let result = refused.result.clone().expect("result");
    assert_eq!(result["replayed"]["outcome"], "refused", "{result:#}");
    assert_eq!(result["replayed"]["flow"], Value::Null, "{result:#}");

    // A plain edit on the same step is sent, with the secret, to the
    // testbed.
    let (exit, value) = replay(
        &world,
        &[
            "--macro",
            "secrets",
            "--step",
            "2",
            "--header",
            "X-Probe: 1",
        ],
    );
    assert_eq!(exit, 0, "{value:#}");
    assert_eq!(replayed(&value)["replayed"]["outcome"], "complete");
    let all = format!("{value}");
    assert!(!all.contains(SECRET_MARK), "{all}");
}

#[test]
fn an_edit_replaces_the_substitution_of_its_location_and_the_result_says_so() {
    let world = World::new(&["http://ORIGIN_A"]);
    let (exit, value) = world.json(&["sessions", "use", "alice"]);
    assert_eq!(exit, 0, "{value:#}");
    world.macro_file(
        "sub",
        r#"format = 1

[[steps]]
state_changing = false

[steps.request]
method = "GET"
url = "http://ORIGIN_A/page"

[[steps.extract]]
name = "ticket"
from = "regex"
expr = "ticket=([A-Za-z0-9-]+)"

[[steps]]
state_changing = true

[steps.request]
method = "POST"
url = "http://ORIGIN_A/use"
headers = [["Content-Type", "application/json"], ["X-Token", "{{secret:alice.token}}"]]
body = { text = '{"ticket":"old","keep":"k"}' }

[[steps.substitute]]
at = "json:ticket"
value = "{{ticket}}"
"#,
    );
    let page = answer(&format!("ticket={TICKET_MARK}"));
    // Without an edit of that location the macro's value goes out.
    let server = serve(&world.a, vec![page.clone(), answer("ok")]);
    let (exit, value) = replay(
        &world,
        &["--macro", "sub", "--step", "2", "--set", "json:keep=z"],
    );
    assert_eq!(exit, 0, "{value:#}");
    assert_eq!(replayed(&value)["replaced"], serde_json::json!([]));
    let seen = server.join().expect("server");
    assert!(
        seen[1].contains(&format!("\"ticket\":\"{TICKET_MARK}\"")),
        "{}",
        seen[1]
    );
    assert!(seen[1].contains("\"keep\":\"z\""), "{}", seen[1]);
    assert!(
        seen[1].contains(SECRET_MARK),
        "the secret goes to its origin"
    );

    // An edit of json:ticket wins, and the result names the location.
    let server = serve(&world.a, vec![page, answer("ok")]);
    let (exit, value) = replay(
        &world,
        &[
            "--macro",
            "sub",
            "--step",
            "2",
            "--set",
            "json:ticket=tampered",
        ],
    );
    assert_eq!(exit, 0, "{value:#}");
    assert_eq!(
        replayed(&value)["replaced"],
        serde_json::json!(["json:ticket"]),
        "{value:#}"
    );
    let seen = server.join().expect("server");
    assert!(seen[1].contains("\"ticket\":\"tampered\""), "{}", seen[1]);
    assert!(!seen[1].contains(TICKET_MARK), "{}", seen[1]);

    // No value of a variable or a secret is in the output, a job row or an
    // audit row; the variable shows as a name and a length.
    let vars = replayed(&value)["variables"].to_string();
    assert!(vars.contains("ticket"), "{vars}");
    let mut texts = vec![value.to_string()];
    let out = world.run(&[
        "flows",
        "replay",
        "--macro",
        "sub",
        "--step",
        "2",
        "--yes",
        "--dry-run",
    ]);
    texts.push(format!("{}{}", stdout(&out), stderr(&out)));
    for job in replay_jobs(&world) {
        texts.push(format!(
            "{:?} {} {:?} {}",
            job.result, job.settings, job.end_reason, job.scope
        ));
    }
    for event in world.audited("flows.replay", 2) {
        if event.command == "flows.replay" {
            texts.push(format!("{} {:?}", event.args, event.reason));
        }
    }
    for text in &texts {
        for mark in [SECRET_MARK, TICKET_MARK] {
            assert!(!text.contains(mark), "{mark} printed: {text}");
        }
    }
}

#[test]
fn the_arguments_of_a_macro_step_are_checked() {
    let world = world();
    let cases: &[(&[&str], &str)] = &[
        (
            &["1", "--macro", "checkout", "--step", "2"],
            "invalid-arguments",
        ),
        (&["--macro", "checkout"], "invalid-arguments"),
        (&["--step", "2"], "invalid-arguments"),
        (&["--macro", "checkout", "--step", "9"], "bad-step"),
        (&["--macro", "checkout", "--step", "0"], "bad-step"),
        (
            &["--macro", "checkout", "--step", "2", "--times", "2"],
            "invalid-arguments",
        ),
        (
            &["--macro", "checkout", "--step", "2", "--as-sent"],
            "invalid-arguments",
        ),
        (&["--macro", "nope", "--step", "1"], "no-such-macro"),
        (&[], "invalid-arguments"),
    ];
    for (args, reason) in cases {
        let mut all = vec!["flows", "replay"];
        all.extend_from_slice(args);
        all.push("--yes");
        let (exit, value) = world.json(&all);
        assert_ne!(exit, 0, "{args:?}: {value:#}");
        assert_eq!(value["error"]["reason"], *reason, "{args:?}: {value:#}");
    }
    assert_eq!(replay_jobs(&world).len(), 0);
}

#[test]
fn the_session_flag_chooses_who_the_steps_go_as() {
    // No project default here: the flag is the only source.
    let world = World::new(&[]);
    world.macro_file("checkout", CHECKOUT);
    let (exit, value) = world.json(&[
        "flows",
        "replay",
        "--macro",
        "checkout",
        "--step",
        "4",
        "--session",
        "alice",
        "--dry-run",
    ]);
    assert_eq!(exit, 0, "{value:#}");
    assert_eq!(value["flow"]["session"]["name"], "alice", "{value:#}");
    assert_eq!(value["flow"]["session"]["source"], "flag", "{value:#}");
    // The macro names alice's secret: anon and none cannot carry it, bob is
    // another session's, and a stranger does not exist.
    for (session, reason) in [
        ("anon", "macro-foreign-secret"),
        ("none", "macro-foreign-secret"),
        ("bob", "macro-foreign-secret"),
        ("nobody", "no-such-session"),
    ] {
        let (exit, value) = world.json(&[
            "flows",
            "replay",
            "--macro",
            "checkout",
            "--step",
            "4",
            "--session",
            session,
            "--dry-run",
        ]);
        assert_ne!(exit, 0, "{session}: {value:#}");
        assert_eq!(value["error"]["reason"], reason, "{session}: {value:#}");
    }
    // Nothing was sent by any of them.
    assert_eq!(replay_jobs(&world).len(), 0);
}

#[test]
fn the_confirmation_names_the_steps_the_sends_and_the_changing_ones() {
    let world = world();
    let commands: [&[&str]; 2] = [
        &["flows", "replay", "--macro", "checkout", "--step", "4"],
        &[
            "macros",
            "run",
            "checkout",
            "--session",
            "alice",
            "--until",
            "4",
        ],
    ];
    for args in commands {
        let (exit, value) = world.json(args);
        assert_eq!(exit, 1, "{args:?}: {value:#}");
        assert_eq!(value["error"]["reason"], "confirmation-required");
        let message = value["error"]["message"].as_str().expect("message");
        for part in ["steps 1-4 of checkout (4 sends)", "steps 2, 4 change state"] {
            assert!(message.contains(part), "{args:?}: {message}");
        }
        let out = world.run(args);
        assert_eq!(out.status.code(), Some(1));
        let text = format!("{}{}", stdout(&out), stderr(&out));
        assert!(text.contains("steps 2, 4 change state"), "{text}");
        assert!(!text.contains(SECRET_MARK));
    }
    // Nothing started.
    assert_eq!(world.jobs().len(), 0);
}
