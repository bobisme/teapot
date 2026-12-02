//! Pass-through notices: a host the engine switched to pass-through for a
//! pinning client is an error toast and the status line, with the command;
//! it is told once; every change of its state is told again, a return to
//! the switch included; a host kept intercepted is a warning.
//!
//! Owner: bn-zir9.

use std::borrow::Cow;

use serde_json::{Value, json};
use teapot_api::registry::{Envelope, Exit};
use teapot_tui::app::App;
use teapot_tui::render_backend::{Event, Simulator};
use teapot_tui::shell::STATUS_EVERY;
use teapot_tui::shell::toasts::{ERROR_FOR, Level};

use super::support::{FakeClient, app_with, large};

const FIX: &str = "teapot config set ignore-hosts '[\"app.example.test\"]'";

/// A `proxy status` result whose pass-through report has `findings`.
#[allow(
    clippy::needless_pass_by_value,
    reason = "test helper: call sites build the JSON inline"
)]
fn status(findings: Value) -> Envelope {
    Envelope {
        key: Cow::Borrowed("proxy"),
        value: json!({
            "running": true,
            "project": "/work/shop",
            "engine": {"project": "/work/shop", "listener": "127.0.0.1:8080"},
            "health": {
                "at": "2026-11-20T10:00:00Z",
                "gate": {"state": "unbound"},
                "passthrough": {
                    "ignore_hosts": [],
                    "auto_switch_after": 3,
                    "client_trusts_ca": true,
                    "switched": [],
                    "findings": findings
                }
            }
        }),
        advice: Vec::new(),
        exit: Exit::Success,
    }
}

fn finding(code: &str) -> Value {
    finding_at(code, 1)
}

/// A finding with the engine's `generation` stamp.
fn finding_at(code: &str, generation: u64) -> Value {
    json!({
        "generation": generation,
        "code": code,
        "host": "app.example.test",
        "message": "its client rejected teapot's certificate 3 times in a row",
        "fix": FIX,
        "then": null,
        "at": "2026-11-20T10:00:00Z",
        "rejected_in_a_row": 3
    })
}

fn tick(sim: &mut Simulator<App>) {
    sim.event(&Event::Tick);
}

/// The next status poll answers `reply`.
fn poll(client: &FakeClient, sim: &mut Simulator<App>, reply: Envelope) {
    client.reply(Ok(reply));
    // One poll period: the toasts of the earlier polls are still up.
    sim.model_mut().age_shell(STATUS_EVERY);
    tick(sim);
}

fn toasts(sim: &Simulator<App>) -> Vec<String> {
    sim.model()
        .shell()
        .toasts()
        .items()
        .iter()
        .map(|t| t.text.clone())
        .collect()
}

fn levels(sim: &Simulator<App>) -> Vec<Level> {
    sim.model()
        .shell()
        .toasts()
        .items()
        .iter()
        .map(|t| t.level)
        .collect()
}

fn status_line(sim: &Simulator<App>) -> String {
    sim.model().shell().status().unwrap_or_default().to_owned()
}

#[test]
fn an_automatic_switch_is_a_toast_and_the_status_line_with_the_command() {
    let client = FakeClient::new();
    client.reply(Ok(status(json!([]))));
    let mut sim = app_with(&client);
    tick(&mut sim);
    assert!(toasts(&sim).is_empty(), "{:?}", toasts(&sim));

    poll(
        &client,
        &mut sim,
        status(json!([finding("pinned-client-switched")])),
    );
    let shown = toasts(&sim);
    assert_eq!(shown.len(), 1, "{shown:?}");
    assert!(
        shown[0].starts_with("app.example.test is passed through without interception")
            && shown[0].ends_with(&format!("to keep it so, run: {FIX}")),
        "{shown:?}"
    );
    let line = sim.model().shell().status().unwrap_or_default().to_owned();
    assert!(
        line.contains("passed through without interception"),
        "{line}"
    );
    let screen = large(&mut sim);
    assert!(
        screen.contains("app.example.test is passed through"),
        "{}",
        screen.text()
    );

    // The same finding at the next poll is not told again.
    poll(
        &client,
        &mut sim,
        status(json!([finding("pinned-client-switched")])),
    );
    assert_eq!(toasts(&sim).len(), 1, "{:?}", toasts(&sim));

    // The host came into scope: its finding changed, so it is told again.
    poll(
        &client,
        &mut sim,
        status(json!([finding("pinned-client-in-scope")])),
    );
    let shown = toasts(&sim);
    assert_eq!(shown.len(), 2, "{shown:?}");
    assert!(
        shown[1].starts_with("app.example.test is in scope, so teapot intercepts it")
            && shown[1].ends_with(&format!("to pass it through, run: {FIX}")),
        "{shown:?}"
    );
}

/// Review of bn-zir9: switched, then held (in scope, or on a destination
/// that lists names), then switched again. The engine passes the host
/// through again, so the TUI tells it again.
#[test]
fn a_switch_that_comes_back_after_a_hold_is_told_again() {
    let client = FakeClient::new();
    client.reply(Ok(status(json!([finding("pinned-client-switched")]))));
    let mut sim = app_with(&client);
    tick(&mut sim);
    poll(
        &client,
        &mut sim,
        status(json!([finding("pinned-client-in-scope")])),
    );
    assert!(
        status_line(&sim).contains("is in scope"),
        "{}",
        status_line(&sim)
    );
    poll(
        &client,
        &mut sim,
        status(json!([finding("pinned-client-switched")])),
    );
    let shown = toasts(&sim);
    assert_eq!(shown.len(), 3, "{shown:?}");
    assert!(shown[0].contains("passed through without interception"));
    assert!(shown[1].contains("is in scope"));
    assert!(
        shown[2].starts_with("app.example.test is passed through without interception again")
            && shown[2].contains(FIX),
        "{shown:?}"
    );
    assert_eq!(levels(&sim), [Level::Error, Level::Warning, Level::Error]);
    assert!(
        status_line(&sim).contains("passed through without interception"),
        "the status line is refreshed: {}",
        status_line(&sim)
    );
    // Later, once those toasts are gone: held on a destination that lists
    // names, then switched again.
    sim.model_mut().age_shell(ERROR_FOR);
    assert!(toasts(&sim).is_empty(), "{:?}", toasts(&sim));
    poll(
        &client,
        &mut sim,
        status(json!([finding("pinned-client-suggested")])),
    );
    poll(
        &client,
        &mut sim,
        status(json!([finding("pinned-client-switched")])),
    );
    let shown = toasts(&sim);
    assert_eq!(shown.len(), 2, "{shown:?}");
    assert!(shown[0].contains("lists names"), "{shown:?}");
    assert!(
        shown[1].starts_with("app.example.test is passed through without interception again"),
        "{shown:?}"
    );
    assert_eq!(levels(&sim), [Level::Warning, Level::Error]);
    assert!(
        status_line(&sim).contains("passed through without interception again"),
        "{}",
        status_line(&sim)
    );
}

/// Review of bn-zir9: the engine's memory bound forgot a switched host, and
/// its client's next rejection switched it again. Same code, new
/// generation: told again. A host gone from the findings is forgotten, so
/// its next finding is told even with the old stamp.
#[test]
fn a_switch_made_again_after_the_engine_forgot_the_host_is_told_again() {
    let client = FakeClient::new();
    client.reply(Ok(status(json!([finding_at("pinned-client-switched", 7)]))));
    let mut sim = app_with(&client);
    tick(&mut sim);
    assert_eq!(toasts(&sim).len(), 1, "{:?}", toasts(&sim));
    // The same instance again: nothing new.
    poll(
        &client,
        &mut sim,
        status(json!([finding_at("pinned-client-switched", 7)])),
    );
    assert_eq!(toasts(&sim).len(), 1, "{:?}", toasts(&sim));
    // Evicted, then switched anew: same code, a later generation.
    sim.model_mut().age_shell(ERROR_FOR);
    assert!(toasts(&sim).is_empty(), "{:?}", toasts(&sim));
    poll(
        &client,
        &mut sim,
        status(json!([finding_at("pinned-client-switched", 1031)])),
    );
    let shown = toasts(&sim);
    assert_eq!(shown.len(), 1, "{shown:?}");
    assert!(
        shown[0].starts_with("app.example.test is passed through without interception again"),
        "{shown:?}"
    );
    assert_eq!(levels(&sim), [Level::Error]);
    assert!(
        status_line(&sim).contains("passed through without interception again"),
        "{}",
        status_line(&sim)
    );
    // Gone from the findings (evicted while nothing was told), then back
    // with a stamp seen before: told, as for a host never seen.
    sim.model_mut().age_shell(ERROR_FOR);
    poll(&client, &mut sim, status(json!([])));
    poll(
        &client,
        &mut sim,
        status(json!([finding_at("pinned-client-switched", 1031)])),
    );
    let shown = toasts(&sim);
    assert_eq!(shown.len(), 1, "{shown:?}");
    assert!(
        shown[0].starts_with(
            "app.example.test is passed through without interception (proxy.auto-passthrough \
             is on):"
        ),
        "{shown:?}"
    );
}

/// bn-zir9: `proxy.auto-passthrough` off (the default): the host is kept
/// intercepted, and the toast says why, with the command.
#[test]
fn a_host_kept_intercepted_for_the_setting_is_told_with_the_command() {
    let client = FakeClient::new();
    client.reply(Ok(status(json!([finding("pinned-client-not-switched")]))));
    let mut sim = app_with(&client);
    tick(&mut sim);
    let shown = toasts(&sim);
    assert_eq!(shown.len(), 1, "{shown:?}");
    assert!(
        shown[0].contains("keeps intercepting it (proxy.auto-passthrough is off)"),
        "{shown:?}"
    );
    assert!(
        shown[0].ends_with(&format!("to pass it through, run: {FIX}")),
        "{shown:?}"
    );
    assert_eq!(
        levels(&sim),
        [Level::Warning],
        "kept intercepted: a warning"
    );
}

#[test]
fn an_in_scope_host_kept_intercepted_is_told_with_the_command() {
    let client = FakeClient::new();
    client.reply(Ok(status(json!([finding("pinned-client-in-scope")]))));
    let mut sim = app_with(&client);
    tick(&mut sim);
    let shown = toasts(&sim);
    assert_eq!(shown.len(), 1, "{shown:?}");
    assert!(shown[0].contains("does not pass it through"), "{shown:?}");
    assert!(shown[0].contains(FIX), "{shown:?}");
    assert_eq!(
        levels(&sim),
        [Level::Warning],
        "kept intercepted: a warning"
    );
}
