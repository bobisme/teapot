//! A send refused because a challenge switched its host to the impersonate
//! backend offers the clear of that runtime override (bn-2zg9): yes runs
//! `upstream.override.clear` for the host and nothing else, no runs nothing,
//! and the refused send is never sent again on its own.
//!
//! The command client is a recording stand-in, so the tests read what was
//! sent and how often.
//!
//! Owner: bn-2zg9.

use serde_json::json;
use teapot_api::commands::flows::FlowRow;
use teapot_api::registry::{ArgClass, CommandError, CommandLine};
use teapot_tui::app::App;
use teapot_tui::bridge::{Bridge, Feed};
use teapot_tui::overlays::override_offer::clear_host;
use teapot_tui::render_backend::{Event, Key, LogBuffer, Simulator};

use super::support::{FakeClient, LARGE};

const HOST: &str = "shop.example.test";

fn flow(id: u64) -> FlowRow {
    serde_json::from_value(json!({
        "id": id, "state": "complete", "started_at": "2026-11-20T10:00:00Z",
        "websocket": false, "method": "POST", "scheme": "https", "host": HOST,
        "port": 443, "path": "/orders", "status": 200, "size": "1.2kb",
        "length": 1234, "type": "json", "time": "83ms", "time_ms": 83,
    }))
    .expect("a flow row")
}

fn app_with(client: &FakeClient) -> (Simulator<App>, Feed) {
    let (bridge, feed) = Bridge::new(100);
    let app = App::new(LogBuffer::default())
        .with_bridge(bridge)
        .with_client(client.handle());
    let mut sim = Simulator::new(app);
    feed.commit(vec![flow(1)]);
    sim.event(&Event::Dirty);
    (sim, feed)
}

/// The engine's refusal of a send with a body to a switched host.
fn override_refusal(reason: &'static str, host: &str) -> CommandError {
    CommandError::refused(
        reason,
        format!(
            "the impersonate backend refused the request to {host}: a request body; nothing \
             was sent; {host} uses the impersonate backend on every port because a challenge \
             switched it for this engine"
        ),
    )
    .with_fix(CommandLine::with_classed(
        "teapot upstream override clear {}",
        &[(ArgClass::Filter, &host)],
    ))
}

/// The same refusal for a host config.toml sets: its fix is the config
/// change, which the TUI does not make.
fn configured_refusal() -> CommandError {
    CommandError::refused(
        "backend-refused",
        format!("the impersonate backend refused the request to {HOST}: a request body"),
    )
    .with_fix(CommandLine::with_classed(
        "teapot upstream backend unset {}",
        &[(ArgClass::Filter, &HOST)],
    ))
}

fn sent(client: &FakeClient, command: &str) -> Vec<serde_json::Value> {
    client
        .calls()
        .into_iter()
        .filter(|c| c.command == command)
        .map(|c| c.args)
        .collect()
}

fn top(sim: &Simulator<App>) -> Option<&'static str> {
    sim.model().overlays().top()
}

#[test]
fn a_refused_replay_offers_the_clear_and_yes_clears_only_that_host() {
    for reason in ["backend-refused", "native-required"] {
        let client = FakeClient::new();
        let (mut sim, _feed) = app_with(&client);
        client.reply(Err(override_refusal(reason, HOST)));
        sim.key(Key::char('r'));
        assert_eq!(top(&sim), Some("confirm"), "{reason}");
        let text = sim.screen(LARGE.0, LARGE.1).text();
        assert!(text.contains("Runtime backend override"), "{text}");
        assert!(text.contains("Clear the override?"), "{text}");
        assert!(text.contains("The request is"), "{text}");
        assert_eq!(
            sent(&client, "upstream.override.clear"),
            Vec::<serde_json::Value>::new()
        );

        sim.key(Key::char('y'));
        assert_eq!(
            sent(&client, "upstream.override.clear"),
            [json!({ "host": HOST })],
            "{reason}"
        );
        assert_eq!(sent(&client, "flows.replay").len(), 1, "never sent again");
        assert_eq!(top(&sim), None);
    }
}

#[test]
fn keep_clears_nothing_and_sends_nothing() {
    let client = FakeClient::new();
    let (mut sim, _feed) = app_with(&client);
    client.reply(Err(override_refusal("backend-refused", HOST)));
    sim.key(Key::char('r'));
    assert_eq!(top(&sim), Some("confirm"));
    sim.key(Key::char('n'));
    assert_eq!(top(&sim), None);
    assert_eq!(
        sent(&client, "upstream.override.clear"),
        Vec::<serde_json::Value>::new()
    );
    assert_eq!(sent(&client, "flows.replay").len(), 1);
}

#[test]
fn a_configured_backend_or_another_refusal_offers_nothing() {
    for error in [
        configured_refusal(),
        CommandError::refused("ceiling-reached", "the pass's ceiling is spent")
            .with_fix("teapot pass status"),
        // A host the fix does not give as one plain word is not offered.
        override_refusal("backend-refused", "--project=x"),
    ] {
        let client = FakeClient::new();
        let (mut sim, _feed) = app_with(&client);
        client.reply(Err(error.clone()));
        sim.key(Key::char('r'));
        assert_ne!(top(&sim), Some("confirm"), "{error:?}");
        assert_eq!(
            sent(&client, "upstream.override.clear"),
            Vec::<serde_json::Value>::new()
        );
    }
}

#[test]
fn the_offer_reads_the_host_from_the_fix_and_nothing_else() {
    assert_eq!(
        clear_host(&override_refusal("backend-refused", HOST)).as_deref(),
        Some(HOST)
    );
    assert_eq!(
        clear_host(&override_refusal("native-required", "::1")).as_deref(),
        Some("::1")
    );
    assert_eq!(clear_host(&configured_refusal()), None);
    let other = CommandError::refused("out-of-scope", "out of scope")
        .with_fix("teapot upstream override clear shop.example.test");
    assert_eq!(clear_host(&other), None, "the reason decides, not the fix");
}
