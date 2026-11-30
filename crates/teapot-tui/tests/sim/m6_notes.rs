//! bn-1gr8: Notes and overlay layout at 80 columns.

use serde_json::json;
use teapot_api::commands::flows::FlowRow;
use teapot_api::registry::Envelope;
use teapot_tui::app::App;
use teapot_tui::bridge::{Bridge, Feed};
use teapot_tui::render_backend::{Event, Key, KeyCode, LogBuffer, Simulator};
use teapot_tui::views::flows::message::Tab;

use super::support::{FakeClient, assert_narrow_modal_gutters, assert_snapshot, done, small};

fn one_flow() -> (Simulator<App>, Feed) {
    one_flow_in(App::new(LogBuffer::default()))
}

fn one_flow_in(app: App) -> (Simulator<App>, Feed) {
    let body = r#"{"order":7,"state":"paid"}"#;
    let client = FakeClient::new();
    client.reply(Ok(Envelope {
        value: json!({
            "id": 7, "state": "complete", "origin": "proxy", "provenance": "relayed",
            "method": "GET", "url": "https://api.example.com/v1/orders/7", "status": 200,
            "reason": "OK", "started_at": "2026-11-20T10:00:00Z", "time_ms": 83,
            "tags": ["checkout"], "note": "check the Origin header, then the CSRF token",
            "request_head": "GET /v1/orders/7 HTTP/1.1\nHost: api.example.com",
            "response_head": format!("HTTP/1.1 200 OK\nContent-Type: application/json\nContent-Length: {}\nServer: origin\nCache-Control: no-store", body.len()),
            "response_body": body,
            "response_body_info": {
                "kind": "json", "content_type": "application/json", "captured": body.len(),
                "observed": body.len(), "shown": body.len(), "capture": "complete",
                "decoding": "as-stored", "whole": true, "binary": false,
            },
        }),
        ..done()
    }));
    let row: FlowRow = serde_json::from_value(json!({
        "id": 7, "state": "complete", "started_at": "2026-11-20T10:00:00Z",
        "method": "GET", "scheme": "https", "host": "api.example.com",
        "port": 443, "path": "/v1/orders/7", "status": 200, "time_ms": 83, "websocket": false,
    }))
    .expect("flow row");
    let (bridge, feed) = Bridge::new(100);
    let mut sim = Simulator::new(app.with_bridge(bridge).with_client(client.handle()));
    feed.commit(vec![row]);
    sim.event(&Event::Dirty);
    assert_eq!(sim.model().selected_flow(), Some(7));
    (sim, feed)
}

#[test]
fn notes_tab_label_is_whole_and_clickable() {
    let (mut sim, _feed) = one_flow();
    let screen = small(&mut sim);
    let (x, y) = screen.find("Notes").unwrap_or_else(|| panic!("{screen}"));
    sim.click(x, y);
    assert_eq!(sim.model().message().tab(), Tab::Notes);
}

#[test]
fn notes_wrap_between_words() {
    let (mut sim, _feed) = one_flow();
    sim.key(Key::new(KeyCode::BackTab));
    assert_eq!(sim.model().message().tab(), Tab::Notes);
    let screen = small(&mut sim);
    assert!(screen.contains("check the Origin"), "{screen}");
    assert!(screen.contains("header, then the CSRF token"), "{screen}");
}

#[test]
fn the_log_clears_the_right_gutter() {
    let (mut sim, _feed) = one_flow();
    assert!(small(&mut sim).row(3).ends_with("/v"));
    sim.key(Key::char('L'));
    assert_eq!(sim.model().overlays().top(), Some("log"));
    let screen = small(&mut sim);
    assert!(screen.row(3).ends_with("│ "), "{screen}");
}

#[test]
fn the_tour_clears_the_right_gutter() {
    let dir = tempfile::tempdir().expect("tour directory");
    let app = App::new(LogBuffer::default()).with_tour(dir.path().join("tour.json"));
    let (mut sim, _feed) = one_flow_in(app);
    sim.key(Key::new(KeyCode::Esc));
    let before = small(&mut sim);
    assert!(before.row(3).ends_with("/v"), "{before}");
    // bn-3ax5: the docked tour is hidden after panel and line (`t` twice);
    // `T` opens every step as a dialog.
    sim.key(Key::char('t'));
    sim.key(Key::char('t'));
    sim.key(Key::char('T'));
    assert_eq!(sim.model().overlays().top(), Some("tour"));
    let screen = small(&mut sim);
    assert_narrow_modal_gutters(&screen, "Tour");
    assert_snapshot("tour_over_flow_80x24", &screen);
}

#[test]
fn the_header_picker_clears_the_right_gutter() {
    let (mut sim, _feed) = one_flow();
    sim.key(Key::new(KeyCode::Tab));
    let before = small(&mut sim);
    sim.key(Key::char('y'));
    sim.key(Key::char('h'));
    assert_eq!(sim.model().overlays().top(), Some("copy.header"));
    let screen = small(&mut sim);
    let (_, title) = screen.find("Copy a response header").expect("picker title");
    let mut body = ((title + 1)..screen.height()).take_while(|&y| screen.row(y).ends_with("│  "));
    assert!(
        body.any(|y| !before.row(y).ends_with(' ')),
        "{before}\n{screen}"
    );
    assert_narrow_modal_gutters(&screen, " Copy a response header");
}
