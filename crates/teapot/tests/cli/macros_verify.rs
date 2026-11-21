//! CLI tests of `macros verify` (bn-1ocx, M4, notes/m4-layout.md): the built
//! binary, a real engine on loopback, the real testbed in this process, a
//! private HOME and XDG directories, and the world of `macros_run.rs` (the
//! checkout macro and the harness are shared, not copied).
//!
//! The testbed's counters are one per process: every test that places orders
//! holds [`ORDERS`]. Every wait has a hang guard of 30 s or more; nothing
//! asserts a wall-clock duration. Sends only to `127.0.0.1`.

use std::fs;
use std::sync::PoisonError;

use serde_json::Value;
use teapot_testbed::endpoints::app::state;

use crate::exit_codes::{code, stderr, stdout};
use crate::macros_run::{CHECKOUT, ORDERS, SECRET_MARK, World, checkout_token, find, serve, steps};

/// The checkout with the `basket` rule taken out by hand and the recorded
/// basket id written where `{{basket}}` was: the id the server makes anew on
/// every run is replayed from the file. (A literal in a credential-named
/// field, `checkout_token`, would not load: the loader refuses it, which is
/// a usage error before anything runs.)
fn without_the_nonce_rule() -> String {
    let rule =
        "[[steps.extract]]\nname = \"basket\"\nfrom = \"json_pointer\"\nexpr = \"/basket_id\"\n";
    assert!(CHECKOUT.contains(rule), "the fixture changed");
    let text = CHECKOUT.replace(rule, "").replace(
        "\"basket_id\":\"{{basket}}\"",
        "\"basket_id\":\"basket-9999\"",
    );
    assert!(text.contains("basket-9999"), "the fixture changed");
    text
}

fn verify(world: &World, name: &str) -> (i32, Value) {
    world.checked(&["macros", "verify", name, "--session", "alice", "--yes"])
}

/// A macro of `n` steps that each answer exactly 1 MiB (bn-2pgl).
fn large_steps(n: usize) -> String {
    let step = "\n[[steps]]\nstate_changing = false\n\n[steps.request]\nmethod = \"GET\"\nurl = \"http://TB/large?bytes=1048576\"\n";
    format!("format = 1\n{}", step.repeat(n))
}

fn findings_of(value: &Value) -> Vec<Value> {
    find(value, "findings")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default()
}

#[test]
fn check_reads_at_most_the_body_budget_and_says_where_it_ended() {
    let world = World::new(&[]);
    world.macro_file("big", &large_steps(34));
    let (exit, run) = world.checked(&["macros", "run", "big", "--session", "alice", "--yes"]);
    assert_eq!(exit, 0, "{run:#}");
    let ids: Vec<String> = steps(&run)
        .iter()
        .map(|s| s["flow"].as_u64().expect("flow").to_string())
        .collect();
    let flows = ids.join(",");
    let (exit, value) = world.checked(&["macros", "check", "big", "--flows", &flows]);
    assert_eq!(exit, 3, "{value:#}");
    let details: Vec<String> = findings_of(&value)
        .iter()
        .filter(|f| f["kind"] == "incomplete")
        .filter_map(|f| f["detail"].as_str().map(str::to_owned))
        .collect();
    // 32 MiB read (counted), and the budget ended at step 33.
    assert!(
        details
            .iter()
            .any(|d| d.contains("(33554432 read)") && d.contains("ended at step 33")),
        "{details:?}"
    );
    assert!(
        details.iter().all(|d| !d.contains("(33554433")),
        "{details:?}"
    );
}

#[test]
fn verify_shares_one_body_budget_across_both_runs_and_writes_no_marker() {
    let world = World::new(&[]);
    world.macro_file("big", &large_steps(17));
    let (exit, value) = verify(&world, "big");
    assert_eq!(exit, 3, "{value:#}");
    assert_eq!(find(&value, "verified"), Some(&Value::from(false)));
    let details: Vec<String> = findings_of(&value)
        .iter()
        .filter(|f| f["kind"] == "incomplete")
        .filter_map(|f| f["detail"].as_str().map(str::to_owned))
        .collect();
    assert!(
        details
            .iter()
            .any(|d| d.contains("(33554432 read)") && d.contains("ended at step 16")),
        "{details:?}"
    );
    assert!(!macro_text(&world, "big").contains("[verified]"));
}

fn macro_text(world: &World, name: &str) -> String {
    fs::read_to_string(world.project().join(format!(".teapot/macros/{name}.toml"))).expect("file")
}

#[test]
fn the_testbed_checkout_verifies_places_two_orders_and_writes_the_marker() {
    let _orders = ORDERS.lock().unwrap_or_else(PoisonError::into_inner);
    let world = World::new(&[]);
    world.macro_file("checkout", CHECKOUT);
    let before = state::counter("orders_placed");

    let (exit, value) = verify(&world, "checkout");
    assert_eq!(exit, 0, "{value:#}");
    assert_eq!(state::counter("orders_placed"), before + 2, "{value:#}");
    assert_eq!(find(&value, "outcome"), Some(&Value::from("verified")));
    assert_eq!(find(&value, "verified"), Some(&Value::from(true)));
    assert_eq!(find(&value, "runs_started"), Some(&Value::from(2)));
    // Three state-changing steps, each sent twice; five steps in each run.
    assert_eq!(
        find(&value, "state_changing"),
        Some(&serde_json::json!([2, 4, 5]))
    );
    assert_eq!(find(&value, "state_changing_sends"), Some(&Value::from(6)));
    assert_eq!(find(&value, "units"), Some(&Value::from(10)));
    assert_eq!(find(&value, "findings"), Some(&serde_json::json!([])));
    let rows = steps(&value);
    assert_eq!(rows.len(), 5, "{value:#}");
    for row in &rows {
        assert_eq!(row["first"]["outcome"], "complete", "{value:#}");
        assert_eq!(row["second"]["outcome"], "complete", "{value:#}");
        assert_eq!(row["same_class"], true, "{value:#}");
    }
    // Each run's confirm carried the token its own basket step minted.
    let token =
        |run: &str| checkout_token(&world.flow(rows[4][run]["flow"].as_u64().expect("flow")));
    assert_ne!(token("first"), token("second"));

    // One job of the verify kind, completed, on alice, with the macro named.
    let jobs: Vec<_> = world
        .jobs()
        .into_iter()
        .filter(|j| j.kind == "macro-verify")
        .collect();
    assert_eq!(jobs.len(), 1, "{jobs:?}");
    assert_eq!(jobs[0].state, "completed", "{jobs:?}");
    assert_eq!(jobs[0].session.as_deref(), Some("alice"));
    assert_eq!(jobs[0].settings["macro"], "checkout");
    assert_eq!(jobs[0].settings["runs"], 2);

    // The marker is in the file and `macros list` shows verified.
    let text = macro_text(&world, "checkout");
    assert!(text.contains("[verified]"), "{text}");
    let (exit, listed) = world.json(&["macros", "list"]);
    assert_eq!(exit, 0, "{listed:#}");
    assert_eq!(find(&listed, "status"), Some(&Value::from("verified")));
    assert!(
        find(&value, "marker").is_some_and(|m| m["digest"]
            .as_str()
            .is_some_and(|d| d.starts_with("blake3:"))),
        "{value:#}"
    );

    // Editing what the macro sends clears it.
    let edited = text.replace("\"qty\":1", "\"qty\":2");
    assert_ne!(edited, text, "the quantity is in the file");
    fs::write(world.project().join(".teapot/macros/checkout.toml"), edited).expect("edit");
    let (exit, listed) = world.json(&["macros", "list"]);
    assert_eq!(exit, 0, "{listed:#}");
    assert_eq!(find(&listed, "status"), Some(&Value::from("unverified")));
    assert_eq!(find(&listed, "verified_cleared"), Some(&Value::from(true)));
}

#[test]
fn a_macro_with_the_nonce_rule_removed_fails_naming_step_and_location_exit_3() {
    let _orders = ORDERS.lock().unwrap_or_else(PoisonError::into_inner);
    let world = World::new(&[]);
    world.macro_file("stale", &without_the_nonce_rule());
    let before = state::counter("orders_placed");

    let (exit, value) = verify(&world, "stale");
    assert_eq!(exit, 3, "{value:#}");
    assert_eq!(
        find(&value, "verified"),
        Some(&Value::from(false)),
        "{value:#}"
    );
    let findings = find(&value, "findings")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let hit = findings
        .iter()
        .find(|f| f["kind"] == "unexplained")
        .unwrap_or_else(|| panic!("no unexplained finding: {value:#}"));
    assert_eq!(hit["step"], 5, "{hit:#}");
    assert_eq!(hit["location"], "json", "{hit:#}");
    assert!(
        hit["name"]
            .as_str()
            .is_some_and(|n| n.contains("basket_id")),
        "{hit:#}"
    );
    assert_eq!(hit["size"], "<11 bytes>", "{hit:#}");
    // The stale id made the confirm step fail and no order was placed; the
    // run's own reason is kept beside the finding.
    assert_eq!(state::counter("orders_placed"), before, "{value:#}");
    assert_eq!(
        value["verification"]["run_failure"]["reason"],
        "extract-missing"
    );
    // Never the value, in JSON or text; and no marker.
    assert!(!value.to_string().contains("basket-9999"), "{value:#}");
    let out = world.run(&["macros", "verify", "stale", "--session", "alice", "--yes"]);
    assert_eq!(code(&out), 3, "{}{}", stdout(&out), stderr(&out));
    let text = format!("{}{}", stdout(&out), stderr(&out));
    assert!(text.contains("basket_id"), "{text}");
    assert!(!text.contains("basket-9999"), "{text}");
    assert!(!macro_text(&world, "stale").contains("[verified]"));
    let (_, listed) = world.json(&["macros", "list"]);
    assert_eq!(find(&listed, "status"), Some(&Value::from("unverified")));
}

#[test]
fn without_yes_off_a_terminal_it_names_the_state_changing_steps_and_exits_1() {
    let world = World::new(&[]);
    world.macro_file("checkout", CHECKOUT);
    let out = world.run(&["macros", "verify", "checkout", "--session", "alice"]);
    assert_eq!(code(&out), 1, "{}{}", stdout(&out), stderr(&out));
    let text = stderr(&out);
    assert!(text.contains("will run 2 times"), "{text}");
    assert!(text.contains("steps 2, 4, 5"), "{text}");
    assert!(text.contains("6 state-changing sends"), "{text}");
    let (exit, value) = world.json(&["macros", "verify", "checkout", "--session", "alice"]);
    assert_eq!(exit, 1, "{value:#}");
    assert_eq!(
        value["error"]["reason"], "confirmation-required",
        "{value:#}"
    );
    assert!(
        value["error"]["message"]
            .as_str()
            .is_some_and(|m| m.contains("will run 2 times") && m.contains("2, 4, 5")),
        "{value:#}"
    );
    // Nothing ran: no job.
    assert!(world.jobs().iter().all(|j| j.kind != "macro-verify"));
}

#[test]
fn dry_run_says_how_many_steps_change_state_and_sends_nothing() {
    let _orders = ORDERS.lock().unwrap_or_else(PoisonError::into_inner);
    let world = World::new(&[]);
    world.macro_file("checkout", CHECKOUT);
    let before = state::counter("orders_placed");
    let (exit, value) = world.checked(&[
        "macros",
        "verify",
        "checkout",
        "--session",
        "alice",
        "--dry-run",
    ]);
    assert_eq!(exit, 0, "{value:#}");
    assert_eq!(state::counter("orders_placed"), before);
    assert_eq!(find(&value, "outcome"), Some(&Value::from("planned")));
    assert_eq!(find(&value, "runs"), Some(&Value::from(2)));
    assert_eq!(find(&value, "units"), Some(&Value::from(10)));
    assert_eq!(find(&value, "state_changing_sends"), Some(&Value::from(6)));
    assert!(value.to_string().contains("will run 2 times"), "{value:#}");
    let out = world.run(&[
        "macros",
        "verify",
        "checkout",
        "--session",
        "alice",
        "--dry-run",
    ]);
    assert_eq!(code(&out), 0, "{}{}", stdout(&out), stderr(&out));
    let text = format!("{}{}", stdout(&out), stderr(&out));
    assert!(text.contains("will run 2 times"), "{text}");
    assert!(world.jobs().iter().all(|j| j.kind != "macro-verify"));
    assert!(!macro_text(&world, "checkout").contains("[verified]"));
}

#[test]
fn an_unknown_outcome_in_the_first_run_means_the_second_never_starts() {
    let _counters = ORDERS.lock().unwrap_or_else(PoisonError::into_inner);
    let world = World::new(&[]);
    world.macro_file(
        "drop",
        r#"format = 1

[[steps]]
state_changing = true

[steps.request]
method = "POST"
url = "http://TB/app/api/act-drop"
headers = [["Content-Type", "application/x-www-form-urlencoded"]]
body = { text = "go=1" }

[[steps]]
state_changing = false

[steps.request]
method = "GET"
url = "http://TB/hello"
"#,
    );
    let before = state::counter("act_drop");
    let (exit, value) = verify(&world, "drop");
    assert_eq!(exit, 2, "{value:#}");
    assert_eq!(value["error"]["reason"], "outcome-unknown", "{value:#}");
    // The server acted exactly once: no retry, no second run.
    assert_eq!(state::counter("act_drop"), before + 1);
    let job = world
        .jobs()
        .into_iter()
        .find(|j| j.kind == "macro-verify")
        .expect("job");
    assert_eq!(job.state, "failed", "{job:?}");
    assert_eq!(
        job.end_reason.as_deref(),
        Some("outcome-unknown"),
        "{job:?}"
    );
    let result = job.result.expect("result");
    assert_eq!(
        find(&result, "runs_started"),
        Some(&Value::from(1)),
        "{result:#}"
    );
    assert_eq!(find(&result, "units"), Some(&Value::from(1)), "{result:#}");
    assert!(!macro_text(&world, "drop").contains("[verified]"));
}

#[test]
fn a_step_whose_response_class_changed_between_the_runs_is_a_finding() {
    let world = World::new(&["http://ORIGIN_A"]);
    world.macro_file(
        "flaky",
        r#"format = 1

[[steps]]
state_changing = false

[steps.request]
method = "GET"
url = "http://ORIGIN_A/page"
"#,
    );
    let answer = |status: &str| {
        format!(
            "HTTP/1.1 {status}\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
        )
    };
    let server = serve(&world.a, vec![answer("200 OK"), answer("403 Forbidden")]);
    let (exit, value) = verify(&world, "flaky");
    assert_eq!(exit, 3, "{value:#}");
    server.join().expect("server");
    let findings = find(&value, "findings")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    assert_eq!(findings.len(), 1, "{value:#}");
    assert_eq!(findings[0]["kind"], "class-changed", "{value:#}");
    assert_eq!(findings[0]["step"], 1, "{value:#}");
    let rows = steps(&value);
    assert_eq!(rows[0]["first"]["class"], "2xx", "{value:#}");
    assert_eq!(rows[0]["second"]["class"], "4xx", "{value:#}");
    assert_eq!(rows[0]["same_class"], false, "{value:#}");
    assert!(!macro_text(&world, "flaky").contains("[verified]"));
}

#[test]
fn a_ten_mebibyte_answer_twice_stays_within_bounds() {
    let world = World::new(&[]);
    world.macro_file(
        "large",
        r#"format = 1

[[steps]]
state_changing = false

[steps.request]
method = "GET"
url = "http://TB/large?bytes=10485760"
"#,
    );
    let out = world.run(&[
        "macros",
        "verify",
        "large",
        "--session",
        "alice",
        "--yes",
        "--json",
    ]);
    // Either verified or not comparable (a body past the read limit is
    // `incomplete`, never a pass by silence); never a crash, never a flood.
    assert!(
        matches!(code(&out), 0 | 3),
        "{}{}",
        stdout(&out),
        stderr(&out)
    );
    let printed = format!("{}{}", stdout(&out), stderr(&out));
    assert!(printed.len() < 64 * 1024, "{} bytes printed", printed.len());
    if code(&out) == 3 {
        assert!(printed.contains("incomplete"), "{printed}");
    }
    let (exit, status) = world.json(&["proxy", "status"]);
    assert_eq!(exit, 0, "{status:#}");
}

#[test]
fn no_token_cookie_or_secret_value_reaches_output_audit_or_job_rows() {
    let _orders = ORDERS.lock().unwrap_or_else(PoisonError::into_inner);
    let world = World::new(&[]);
    world.macro_file("checkout", CHECKOUT);
    let (exit, value) = verify(&world, "checkout");
    assert_eq!(exit, 0, "{value:#}");
    let rows = steps(&value);
    // The values this macro handled: the checkout tokens of both runs, and
    // the passwords and the session's secret.
    let marks: Vec<String> = ["first", "second"]
        .iter()
        .map(|run| checkout_token(&world.flow(rows[4][run]["flow"].as_u64().expect("flow"))))
        .chain(["alice-pass-1".to_owned(), SECRET_MARK.to_owned()])
        .collect();
    let text = world.run(&[
        "macros",
        "verify",
        "checkout",
        "--session",
        "alice",
        "--yes",
    ]);
    let dry = world.run(&[
        "macros",
        "verify",
        "checkout",
        "--session",
        "alice",
        "--dry-run",
    ]);
    let refused = world.run(&["macros", "verify", "checkout", "--session", "alice"]);
    let printed = format!(
        "{value}{}{}{}{}{}{}",
        stdout(&text),
        stderr(&text),
        stdout(&dry),
        stderr(&dry),
        stdout(&refused),
        stderr(&refused)
    );
    let file = macro_text(&world, "checkout");
    for mark in &marks {
        assert!(!printed.contains(mark.as_str()), "{mark} printed");
        assert!(!file.contains(mark.as_str()), "{mark} in the macro file");
        for job in world.jobs() {
            let row = format!(
                "{:?} {} {:?} {}",
                job.result, job.settings, job.end_reason, job.scope
            );
            assert!(!row.contains(mark.as_str()), "{mark} in a job row: {row}");
        }
        for event in world.audited("macros.verify", 2) {
            let row = format!("{} {:?} {}", event.args, event.reason, event.command);
            assert!(
                !row.contains(mark.as_str()),
                "{mark} in an audit row: {row}"
            );
        }
    }
}
