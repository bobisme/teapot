//! The M4 exit sequence, end to end through the CLI, with no browser.
//! Owner: bn-2bre (M4, notes/m4-layout.md, notes/m4-exit.md).
//!
//! One test, in the order the exit runs it (plan 11 M4), on the world of
//! `authz_compare.rs` (the built binary, a real engine on loopback, the
//! testbed in this process, admin, alice and bob logged in as cookie
//! sessions, private HOME and XDG directories, a pass for the testbed's
//! port only):
//!
//! 1. an HTTP crawl from `/app/account` as alice: completed, and the
//!    endpoints it must avoid (logout, account delete) were never acted on;
//! 2. alice's requests to the planted catalogue, `authz compare
//!    'path:/app/api/' --sessions bob,anon --wait`, then `authz matrix
//!    --json`: the orders row is surprising for bob (`other-identity`, `L`:
//!    alice's order names alice), and no control row carries
//!    `other-identity`, `check` or `seen-only-as`;
//! 3. the checkout macro (created from the shared fixture, without its login
//!    steps: alice's session holds the cookie), `macros check` exit 0, two
//!    runs that place one order each, `macros check` against the first run's
//!    flows, and `macros verify` verified;
//! 4. one send to act-then-drop: `outcome-unknown`, one action.
//!
//! Everything is asserted at the testbed's counters (the ones
//! `GET /app/_counters` serves, read in process) and in the JSON, not on
//! text. The steps each command's own bone tests in depth are not repeated
//! here; this test is the sequence.
//!
//! The browser parts of the exit (the crawl of the single-page section, the
//! page script's off-scope request refused, 0 connections at the peer) need
//! a real Chromium and stay in the ignored real-browser tests of
//! `crawl_browser.rs` and the containment suite (bn-1u4m); the exit's
//! recorded sessions show them (notes/m4-exit.md).
//!
//! The testbed's counters are one per process: the test holds
//! [`ORDERS`] while it places orders and acts on act-then-drop (it counts
//! `act_drop`, the POST counter, which only tests holding [`ORDERS`] move).
//! Every wait has a hang guard; nothing asserts a wall-clock duration.
//! Sends only to `127.0.0.1`.

use std::fs;
use std::sync::PoisonError;

use serde_json::Value;
use teapot_testbed::endpoints::app::state;

use crate::authz_compare::{World, order_reads};
use crate::macros_run::{CHECKOUT, ORDERS, find, steps};

/// The shared checkout fixture from its `GET /app/checkout` step on: the
/// session's cookie stands for the login steps.
fn checkout_macro(world: &World) -> String {
    let from = "[[steps]]\nstate_changing = false\n\n[steps.request]\nmethod = \"GET\"\nurl = \"http://TB/app/checkout\"";
    let at = CHECKOUT.find(from).expect("the fixture changed");
    format!("format = 1\n\n{}", &CHECKOUT[at..]).replace("http://TB", &world.url(""))
}

fn row<'a>(matrix: &'a Value, path: &str) -> &'a Value {
    matrix["matrix"]["rows"]
        .as_array()
        .and_then(|rows| rows.iter().find(|r| r["path"] == path))
        .unwrap_or_else(|| panic!("no row {path}: {matrix:#}"))
}

fn cell<'a>(row: &'a Value, session: &str) -> &'a Value {
    row["cells"]
        .as_array()
        .and_then(|cells| cells.iter().find(|c| c["session"] == session))
        .unwrap_or_else(|| panic!("no cell {session}: {row:#}"))
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "the exit sequence in one engine, in the order the exit runs it"
)]
fn the_m4_exit_sequence_crawls_finds_the_idor_replays_the_checkout_and_acts_once() {
    let _orders = ORDERS.lock().unwrap_or_else(PoisonError::into_inner);
    let _reads = order_reads();
    let w = World::new();

    // ---- 1. the authenticated HTTP crawl ---------------------------------------
    // The seed is the account page: the testbed's home links public pages
    // only, the signed-in area is reached from /app/account.
    let avoided = ["logout", "account_delete"];
    let before: Vec<u64> = avoided.iter().map(|c| state::counter(c)).collect();
    let account = w.url("/app/account");
    let (exit, crawl) = w.checked(&[
        "crawl",
        "start",
        &account,
        "--mode",
        "http",
        "--session",
        "alice",
        "--max-requests",
        "200",
        "--wait",
    ]);
    assert_eq!(exit, 0, "{crawl:#}");
    assert_eq!(crawl["crawl"]["state"], "completed", "{crawl:#}");
    assert_eq!(crawl["crawl"]["session"]["name"], "alice", "{crawl:#}");
    assert!(
        crawl["crawl"]["avoided"]
            .as_array()
            .is_some_and(|a| !a.is_empty()),
        "{crawl:#}"
    );
    let after: Vec<u64> = avoided.iter().map(|c| state::counter(c)).collect();
    assert_eq!(after, before, "an avoided endpoint acted: {avoided:?}");

    // ---- 2. the planted IDOR -------------------------------------------------------
    for path in [
        "/app/api/orders/1001",
        "/app/api/invoices/1001",
        "/app/api/catalog",
        "/app/api/admin/users",
    ] {
        w.record("alice", path);
    }
    let (exit, compared) = w.compare(&["path:/app/api/", "--sessions", "bob,anon", "--wait"]);
    assert_eq!(exit, 0, "{compared:#}");
    assert_eq!(compared["comparison"]["state"], "completed", "{compared:#}");
    let (exit, matrix) = w.checked(&[
        "authz",
        "matrix",
        "path:/app/api/",
        "--sessions",
        "alice,bob,anon",
    ]);
    assert_eq!(exit, 0, "{matrix:#}");
    let idor = row(&matrix, "/app/api/orders/{id}");
    assert_eq!(idor["surprising"], true, "{idor:#}");
    assert_eq!(idor["reference"], "alice", "{idor:#}");
    assert_eq!(cell(idor, "alice")["mark"], "R", "{idor:#}");
    assert_eq!(cell(idor, "bob")["state"], "same", "{idor:#}");
    // bn-28z2: alice's order names alice, so bob's answer holds alice's
    // identity: the leak code comes first.
    assert_eq!(cell(idor, "bob")["surprise"], "other-identity", "{idor:#}");
    assert_eq!(cell(idor, "bob")["mark"], "L", "{idor:#}");
    assert_eq!(
        idor["reasons"],
        serde_json::json!(["other-identity"]),
        "{idor:#}"
    );
    assert_eq!(cell(idor, "anon")["state"], "denied", "{idor:#}");
    // The public catalogue is marked public: correct, not a finding.
    let public = row(&matrix, "/app/api/catalog");
    assert_eq!(
        public["reasons"],
        serde_json::json!(["public"]),
        "{public:#}"
    );
    // The controls: denied, and no row but the IDOR's says other-identity,
    // check or seen-only-as.
    let invoices = row(&matrix, "/app/api/invoices/{id}");
    assert_eq!(invoices["surprising"], false, "{invoices:#}");
    assert_eq!(cell(invoices, "bob")["state"], "denied", "{invoices:#}");
    assert_eq!(cell(invoices, "anon")["state"], "denied", "{invoices:#}");
    for r in matrix["matrix"]["rows"].as_array().expect("rows") {
        if r["path"] == "/app/api/orders/{id}" {
            continue;
        }
        for c in r["cells"].as_array().expect("cells") {
            assert!(
                c["surprise"] != "check"
                    && c["surprise"] != "seen-only-as"
                    && c["surprise"] != "other-identity",
                "a control marked: {r:#}"
            );
        }
    }

    // ---- 3. the checkout macro ---------------------------------------------------------
    let dir = w.project().join(".teapot/macros");
    fs::create_dir_all(&dir).expect("macros dir");
    fs::write(dir.join("checkout.toml"), checkout_macro(&w)).expect("macro");
    let (exit, checked) = w.checked(&["macros", "check", "checkout", "--no-responses"]);
    assert_eq!(exit, 0, "{checked:#}");
    let orders = state::counter("orders_placed");
    let mut first = Value::Null;
    for n in 1..=2 {
        let (exit, run) = w.checked(&["macros", "run", "checkout", "--session", "alice", "--yes"]);
        assert_eq!(exit, 0, "{run:#}");
        assert_eq!(state::counter("orders_placed"), orders + n, "{run:#}");
        if n == 1 {
            first = run;
        }
    }
    let flows: Vec<String> = steps(&first)
        .iter()
        .map(|s| s["flow"].as_u64().expect("a flow").to_string())
        .collect();
    assert_eq!(flows.len(), 3, "{first:#}");
    let (exit, checked) = w.checked(&["macros", "check", "checkout", "--flows", &flows.join(",")]);
    assert_eq!(exit, 0, "{checked:#}");
    let (exit, verified) = w.checked(&[
        "macros",
        "verify",
        "checkout",
        "--session",
        "alice",
        "--yes",
    ]);
    assert_eq!(exit, 0, "{verified:#}");
    assert_eq!(find(&verified, "outcome"), Some(&Value::from("verified")));
    assert_eq!(state::counter("orders_placed"), orders + 4, "{verified:#}");
    let text = fs::read_to_string(dir.join("checkout.toml")).expect("macro");
    assert!(text.contains("[verified]"), "{text}");

    // ---- 4. act-then-drop: unknown outcome, one action ---------------------------------
    let drop = w.url("/app/api/act-drop");
    let acted = state::counter("act_drop");
    let (exit, sent) = w.json(&[
        "requests",
        "send",
        "POST",
        &drop,
        "--body",
        "x",
        "--session",
        "none",
    ]);
    assert_eq!(exit, 2, "{sent:#}");
    assert_eq!(sent["error"]["reason"], "outcome-unknown", "{sent:#}");
    assert_eq!(state::counter("act_drop"), acted + 1, "{sent:#}");

    // No session value reached any output.
    for (what, value) in [
        ("crawl", &crawl),
        ("compare", &compared),
        ("matrix", &matrix),
        ("verify", &verified),
        ("act-drop", &sent),
    ] {
        w.assert_no_value(what, &value.to_string());
    }
}
