//! Pass line snapshots: unbound; normal; last ten minutes; last tenth of the
//! ceiling; stopped by revocation; the reason leaving after `teapot resume`;
//! the line following a status change.
//!
//! Owner: bn-1i1.

use std::borrow::Cow;
use std::time::Duration;

use serde_json::{Value, json};
use teapot_api::registry::{Envelope, Exit};
use teapot_tui::app::App;
use teapot_tui::render_backend::{Event, Role, Simulator};

use super::support::{FakeClient, app_with, assert_snapshot, small};

/// The engine's clock in every status below.
const NOW: &str = "2026-11-20T10:00:00Z";

/// A `proxy status` result: `gate` is the gate's report, `requests` the
/// allocator's.
#[allow(
    clippy::needless_pass_by_value,
    reason = "test helper: call sites build the JSON inline"
)]
fn status(gate: Value, requests: Value, latched: Value) -> Envelope {
    Envelope {
        key: Cow::Borrowed("proxy"),
        value: json!({
            "running": true,
            "project": "/work/shop",
            "engine": {"project": "/work/shop", "listener": "127.0.0.1:8080"},
            "health": {
                "at": NOW,
                "capture": {"state": "capturing", "warning": null,
                    "writer": {"state": "running", "queued_records": 0,
                        "queue_records_limit": 1000, "queued_bytes": 0,
                        "queue_bytes_limit": 1_000_000, "oldest_uncommitted_ms": null}},
                "pending": {"index_backlog": null, "playpen_last_drops": null},
                "stop": {"latched": latched, "audit_dropped": 0, "in_flight": 0},
                "gate": gate,
                "requests": requests
            }
        }),
        advice: Vec::new(),
        exit: Exit::Success,
    }
}

#[allow(
    clippy::needless_pass_by_value,
    reason = "test helper: call sites build the JSON inline"
)]
fn bound(until: &str, stop_reason: Value) -> Value {
    json!({
        "state": if stop_reason.is_null() { "bound" } else { "stopped" },
        "pass": {"id": "example-2026-11"},
        "window": {"valid_until": until},
        "stop_reason": stop_reason
    })
}

fn requests(left: u64) -> Value {
    json!({"counter": "requests", "total": 500, "left": left})
}

const LATER: &str = "2026-11-20T17:00:00Z";

fn tick(sim: &mut Simulator<App>) {
    sim.event(&Event::Tick);
}

/// The app after its first status, which is `reply`.
fn with(client: &FakeClient, reply: Envelope) -> Simulator<App> {
    client.reply(Ok(reply));
    let mut sim = app_with(client);
    tick(&mut sim);
    sim
}

/// The next poll answers `reply`.
fn next(client: &FakeClient, sim: &mut Simulator<App>, reply: Envelope) {
    client.reply(Ok(reply));
    sim.model_mut().age_shell(Duration::from_secs(3));
    tick(sim);
}

fn pass_row(sim: &mut Simulator<App>) -> String {
    small(sim).row(1)
}

fn fg_of_row(sim: &mut Simulator<App>) -> Option<teapot_tui::render_backend::Color> {
    let screen = small(sim);
    let (x, y) = screen.find("pass example").expect("the pass line");
    screen.style_at(x, y).expect("cell").fg
}

#[test]
fn no_pass_says_so_in_the_header_and_has_no_row() {
    let client = FakeClient::new();
    let mut sim = with(
        &client,
        status(json!({"state": "unbound"}), Value::Null, Value::Null),
    );
    let screen = small(&mut sim);
    assert!(screen.row(0).contains("no pass"), "{}", screen.text());
    assert!(!screen.row(1).contains("pass"), "{}", screen.text());
    assert_snapshot("pass_line_unbound", &screen);
}

#[test]
fn a_pass_shows_time_and_requests_left() {
    let client = FakeClient::new();
    let mut sim = with(
        &client,
        status(bound(LATER, Value::Null), requests(412), Value::Null),
    );
    let screen = small(&mut sim);
    assert!(!screen.row(0).contains("no pass"));
    assert_eq!(
        screen.row(1).trim_end(),
        " pass example-2026-11  7 h left  412 of 500 requests left"
    );
    assert_snapshot("pass_line_normal", &screen);
    assert_ne!(fg_of_row(&mut sim), Role::Warning.style().fg);
}

#[test]
fn the_last_ten_minutes_turn_the_line_to_the_warning_colour() {
    let client = FakeClient::new();
    let mut sim = with(
        &client,
        status(
            bound("2026-11-20T10:10:00Z", Value::Null),
            requests(412),
            Value::Null,
        ),
    );
    let screen = small(&mut sim);
    assert!(screen.row(1).contains("10 min left"));
    assert_snapshot("pass_line_last_ten_minutes", &screen);
    assert_eq!(fg_of_row(&mut sim), Role::Warning.style().fg);
}

#[test]
fn the_last_tenth_of_the_ceiling_turns_the_line_to_the_warning_colour() {
    let client = FakeClient::new();
    let mut sim = with(
        &client,
        status(bound(LATER, Value::Null), requests(50), Value::Null),
    );
    let screen = small(&mut sim);
    assert!(screen.row(1).contains("50 of 500 requests left"));
    assert_snapshot("pass_line_last_tenth", &screen);
    assert_eq!(fg_of_row(&mut sim), Role::Warning.style().fg);
}

#[test]
fn a_revoked_pass_shows_the_stop_reason_until_resume_lifts_it() {
    let latched = json!({"reason": "pass-revoked", "fix": "teapot resume"});
    let client = FakeClient::new();
    let mut sim = with(
        &client,
        status(bound(LATER, json!("pass-revoked")), requests(412), latched),
    );
    let screen = small(&mut sim);
    assert!(
        screen
            .row(1)
            .contains("STOPPED pass-revoked - run: teapot resume"),
        "{}",
        screen.text()
    );
    assert_snapshot("pass_line_stopped_revoked", &screen);

    // `teapot resume` lifted the stop: the next status has no latch.
    next(
        &client,
        &mut sim,
        status(bound(LATER, Value::Null), requests(412), Value::Null),
    );
    let screen = small(&mut sim);
    assert!(!screen.contains("STOPPED"), "{}", screen.text());
    assert_snapshot("pass_line_resumed", &screen);
}

#[test]
fn the_line_follows_the_status_the_engine_reports() {
    let client = FakeClient::new();
    let mut sim = with(
        &client,
        status(bound(LATER, Value::Null), requests(412), Value::Null),
    );
    assert!(pass_row(&mut sim).contains("412 of 500"));
    next(
        &client,
        &mut sim,
        status(bound(LATER, Value::Null), requests(405), Value::Null),
    );
    assert!(pass_row(&mut sim).contains("405 of 500"));
    // The pass is detached: the row goes and the header says no pass.
    next(
        &client,
        &mut sim,
        status(json!({"state": "unbound"}), Value::Null, Value::Null),
    );
    let screen = small(&mut sim);
    assert!(screen.row(0).contains("no pass") && !screen.row(1).contains("pass"));
}

#[test]
fn text_from_the_pass_file_cannot_draw_escapes() {
    let client = FakeClient::new();
    let mut gate = bound(LATER, Value::Null);
    gate["pass"]["id"] = json!("x\u{1b}[2Jy");
    let mut sim = with(&client, status(gate, Value::Null, Value::Null));
    assert!(!small(&mut sim).text().contains('\u{1b}'));
}

/// `status` with the engine saying whether it runs under playpen (bn-2lnm).
fn status_enforced(enforced: bool, latched: Value) -> Envelope {
    let stop_reason = latched.get("reason").cloned().unwrap_or(Value::Null);
    let mut reply = status(bound(LATER, stop_reason), requests(412), latched);
    reply.value["engine"]["enforced"] = json!(enforced);
    reply
}

#[test]
fn a_pass_on_an_engine_without_playpen_says_not_enforced_in_words_in_the_warning_role() {
    // bn-2lnm (plan 1.5: teapot never silently drops enforcement). This is
    // the TUI's own in-process engine, or an attached one started with
    // --no-enforce.
    let client = FakeClient::new();
    let mut sim = with(&client, status_enforced(false, Value::Null));
    let screen = small(&mut sim);
    assert_eq!(
        screen.row(1).trim_end(),
        " pass example-2026-11 (not enforced)  7 h left  412 of 500 requests left"
    );
    assert_snapshot("pass_line_not_enforced", &screen);
    // Colour is not the only signal, but the words are in the warning role.
    let (x, y) = screen.find("(not enforced)").expect("the notice");
    assert_eq!(
        screen.style_at(x, y).expect("cell").fg,
        Role::Warning.style().fg
    );
}

#[test]
fn a_pass_on_an_enforced_engine_says_enforced() {
    let client = FakeClient::new();
    let mut sim = with(&client, status_enforced(true, Value::Null));
    let screen = small(&mut sim);
    assert_eq!(
        screen.row(1).trim_end(),
        " pass example-2026-11 (enforced)  7 h left  412 of 500 requests left"
    );
    assert!(!screen.contains("not enforced"), "{}", screen.text());
    assert_snapshot("pass_line_enforced", &screen);
}

#[test]
fn the_not_enforced_notice_stays_beside_a_stop() {
    let latched = json!({"reason": "pass-revoked", "fix": "teapot resume"});
    let client = FakeClient::new();
    let mut sim = with(&client, status_enforced(false, latched));
    let screen = small(&mut sim);
    assert!(
        screen
            .row(1)
            .contains("(not enforced)  STOPPED pass-revoked - run: teapot resume"),
        "{}",
        screen.text()
    );
}

#[test]
fn a_status_that_does_not_say_adds_no_enforcement_words() {
    let client = FakeClient::new();
    let mut sim = with(
        &client,
        status(bound(LATER, Value::Null), requests(412), Value::Null),
    );
    assert!(!small(&mut sim).row(1).contains("enforced"));
}

// bn-arg6: the header names a listener mode that is not regular, in words,
// at 80x24 (the header is the screen's first row, beside the pass line).

#[test]
fn a_reverse_engine_says_so_in_the_header_and_a_regular_one_says_nothing() {
    let client = FakeClient::new();
    let mut reply = status(json!({"state": "unbound"}), Value::Null, Value::Null);
    reply.value["engine"]["mode"] = json!("reverse:https://app.example.test");
    let mut sim = with(&client, reply);
    let screen = small(&mut sim);
    assert!(
        screen
            .row(0)
            .contains("proxy :8080  reverse -> https://app.example.test "),
        "{}",
        screen.text()
    );
    let (x, y) = screen.find("reverse -> ").expect("the mode");
    assert_eq!(
        screen.style_at(x, y).expect("cell").fg,
        Role::Warning.style().fg
    );
    // A text from the engine cannot draw escapes.
    let mut reply = status(json!({"state": "unbound"}), Value::Null, Value::Null);
    reply.value["engine"]["mode"] = json!("reverse:https://x\u{1b}[2Jy");
    let mut sim = with(&FakeClient::new(), reply);
    assert!(!small(&mut sim).text().contains('\u{1b}'));
    for mode in [json!("regular"), Value::Null] {
        let mut reply = status(json!({"state": "unbound"}), Value::Null, Value::Null);
        reply.value["engine"]["mode"] = mode;
        let mut sim = with(&FakeClient::new(), reply);
        let header = small(&mut sim).row(0);
        assert!(
            !header.contains("->") && !header.contains("regular"),
            "{header}"
        );
    }
}
