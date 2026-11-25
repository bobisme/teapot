//! bn-2ytv: Flow protocol column and detail.

use serde_json::{Value, json};
use teapot_api::commands::flows::FlowRow;
use teapot_tui::app::App;
use teapot_tui::bridge::Bridge;
use teapot_tui::render_backend::{Event, Key, KeyCode, LogBuffer, Simulator};

use super::support::{FakeClient, SMALL, assert_snapshot, done};

fn row(id: u64, proto: &str, path: &str) -> FlowRow {
    serde_json::from_value(json!({
        "id": id, "state": "complete", "started_at": "2026-11-20T10:00:00Z",
        "websocket": proto == "ws", "proto": proto, "method": "GET", "scheme": "https",
        "host": "example.test", "path": path, "status": 200,
    }))
    .expect("flow row")
}

#[test]
fn protocol_column_and_selected_stream_fit_an_80_column_screen() {
    const PATH: &str = "/h2/\u{1b}[2J\u{202e}end";
    let client = FakeClient::new();
    client.reply(Ok(teapot_api::registry::Envelope {
        value: json!({
            "id": 3, "state": "complete", "started_at": "2026-11-20T10:00:00Z",
            "origin": "proxy", "method": "GET", "url": format!("https://example.test{PATH}"),
            "status": 200, "tags": [], "http_version": "HTTP/2", "h2_stream": 7,
            "request_head": format!("GET {PATH} HTTP/2\nHost: example.test"),
            "websocket_messages": Value::Null,
        }),
        ..done()
    }));
    let (bridge, feed) = Bridge::new(10);
    let app = App::new(LogBuffer::default())
        .with_bridge(bridge)
        .with_client(client.handle());
    let mut sim = Simulator::new(app);
    feed.commit(vec![
        row(1, "h1", "/page"),
        row(2, "ws", "/socket"),
        row(3, "h2", PATH),
    ]);
    sim.event(&Event::Dirty);
    sim.key(Key::new(KeyCode::Tab));
    sim.key(Key::new(KeyCode::Tab));

    let screen = sim.screen(SMALL.0, SMALL.1);
    for seen in ["Proto", "h1", "ws", "#3 h2 GET", "HTTP/2", "h2 stream"] {
        assert!(screen.contains(seen), "missing {seen:?}\n{}", screen.text());
    }
    assert!(!screen.text().contains(['\u{1b}', '\u{202e}']));
    assert_snapshot("m6_flow_protocol_80x24", &screen);
}
