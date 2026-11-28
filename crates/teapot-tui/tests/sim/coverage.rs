//! Snapshots for the views and overlays that had a simulator test but no
//! snapshot: the log view, the scope list, the copy-a-header picker and the
//! message pane's Timing and Notes tabs, each at 160x48 and 80x24.
//!
//! Every other view and overlay is snapshotted by its own bone's file
//! (`flow_table`, `message`, `hex`, `shell`, `help`, `filter`, `values`,
//! `command`, `request_editor`, `intercept`, `diff`, `scope`, `quit`,
//! `backend`, `pass_line`).
//!
//! Owner: bn-191.

use std::future::Future;
use std::pin::pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};

use serde_json::{Value, json};
use teapot_api::commands::flows::FlowRow;
use teapot_api::registry::{
    Client, ClientKind, CollectItems, CommandError, Envelope, ItemSink, Request,
};
use teapot_engine::commands::{Offline, offline_registry};
use teapot_tui::app::App;
use teapot_tui::app::client::{Call, CommandClient, RegistryClient, SharedClient};
use teapot_tui::bridge::{Bridge, Feed};
use teapot_tui::render_backend::{Event, Key, KeyCode, Level, LogBuffer, Simulator};
use teapot_tui::views::flows::message::Tab;
use time::macros::datetime;

use super::support::{LARGE, SMALL, assert_snapshot, done};

/// Snapshots the app at both sizes, as `<name>_160x48` and `<name>_80x24`.
fn both(sim: &mut Simulator<App>, name: &str) {
    assert_snapshot(&format!("{name}_160x48"), &sim.screen(LARGE.0, LARGE.1));
    assert_snapshot(&format!("{name}_80x24"), &sim.screen(SMALL.0, SMALL.1));
}

// ---- the log view --------------------------------------------------------------

#[test]
fn the_log_view_at_both_sizes() {
    let buffer = LogBuffer::new(100);
    buffer.push(
        Level::Info,
        "teapot_engine::engine",
        "listening on 127.0.0.1:8080",
    );
    buffer.push(
        Level::Debug,
        "teapot_engine::relay",
        "pooled connection reused host=api.example.com",
    );
    buffer.push(
        Level::Warn,
        "teapot_store::writer",
        "commit took 210 ms queue_depth=812",
    );
    buffer.push(
        Level::Error,
        "teapot_engine::upstream",
        "connect failed host=down.example.com error=refused",
    );
    buffer.push(
        Level::Info,
        "teapot_engine::relay",
        "request cookie=session=abc123 authorization=Bearer xyz",
    );
    let mut sim = Simulator::new(App::new(buffer));
    sim.key(Key::char('L'));
    assert_eq!(sim.model().overlays().top(), Some("log"));
    let text = sim.screen(LARGE.0, LARGE.1).text();
    assert!(text.contains("connect failed"), "{text}");
    assert!(!text.contains("abc123"), "a cookie value is masked: {text}");
    both(&mut sim, "log_view");
}

// ---- the scope list ------------------------------------------------------------

fn block_on<F: Future>(future: F) -> F::Output {
    let mut cx = Context::from_waker(Waker::noop());
    match pin!(future).poll(&mut cx) {
        Poll::Ready(v) => v,
        Poll::Pending => panic!("a handler waited"),
    }
}

#[test]
fn the_scope_list_at_both_sizes() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let dir = tmp.path().join("acme");
    let at = datetime!(2026-11-20 12:00 UTC);
    let registry = || offline_registry(Some(dir.clone())).expect("registry");
    let context = || Offline::new(Some(dir.clone()));
    let cli = |command: &str, args: Value| {
        let request = Request::new(command, args, Client::new(ClientKind::Cli), at);
        block_on(registry().invoke(&context(), &request, &mut CollectItems::default()))
            .unwrap_or_else(|e| panic!("{command}: {}", e.message()));
    };
    cli("projects.init", json!({}));
    cli("scope.add", json!({"target": "https://app.example.com"}));
    cli(
        "scope.add",
        json!({"target": "api.example.com", "subdomains": true}),
    );
    let client = RegistryClient::new(registry(), context(), Box::new(move || at));
    let mut sim =
        Simulator::new(App::new(LogBuffer::default()).with_client(SharedClient::new(client)));
    sim.key(Key::char('s'));
    assert_eq!(sim.model().overlays().top(), Some("scope"));
    let text = sim.screen(SMALL.0, SMALL.1).text();
    assert!(text.contains("https://app.example.com"), "{text}");
    assert!(text.contains("with subdomains"), "{text}");
    super::support::assert_narrow_modal_gutters(&sim.screen(SMALL.0, SMALL.1), "Scope");
    both(&mut sim, "scope_list");

    sim.key(Key::new(KeyCode::Esc));
    assert_eq!(sim.model().overlays().top(), None);
    assert_eq!(sim.model().shell().status(), None);
    sim.key(Key::new(KeyCode::Down));
    assert_eq!(sim.model().shell().status(), None);
    assert_snapshot("scope_list_closed_80x24", &sim.screen(SMALL.0, SMALL.1));
}

// ---- one flow: the picker, Timing and Notes -------------------------------------

/// Answers `flows.show` with one fixed flow; records every call.
#[derive(Debug, Clone, Default)]
struct OneFlow {
    calls: Arc<Mutex<Vec<Call>>>,
}

impl CommandClient for OneFlow {
    fn invoke(
        &mut self,
        call: &Call,
        _items: &mut (dyn ItemSink + Send),
    ) -> Result<Envelope, CommandError> {
        self.calls.lock().expect("lock").push(call.clone());
        let value = match call.command.as_str() {
            "flows.show" => detail(),
            _ => json!({}),
        };
        Ok(Envelope { value, ..done() })
    }
}

const BODY: &str = r#"{"order":7,"state":"paid"}"#;

fn body_info(len: usize) -> Value {
    json!({
        "kind": "json", "content_type": "application/json", "captured": len, "observed": len,
        "shown": len, "capture": "complete", "decoding": "as-stored", "whole": true,
        "binary": false, "omitted": null, "rest": null,
    })
}

fn detail() -> Value {
    json!({
        "id": 7, "state": "complete", "origin": "proxy", "provenance": "relayed",
        "method": "GET", "url": "https://api.example.com/v1/orders/7", "status": 200,
        "reason": "OK", "refused": null, "started_at": "2026-11-20T10:00:00Z",
        "time_ms": 83, "error": null, "tags": ["checkout"], "websocket_messages": null,
        "note": "check the Origin header, then the CSRF token",
        "request_head": "GET /v1/orders/7 HTTP/1.1\nHost: api.example.com\nAccept: application/json\nX-Trace-ID: abc",
        "request_body_info": {
            "kind": "none", "content_type": null, "captured": 0, "observed": null,
            "shown": 0, "capture": "none", "decoding": "as-stored", "whole": false,
            "binary": false, "omitted": "no body captured (a GET request has no body)",
            "rest": null,
        },
        "response_head": format!("HTTP/1.1 200 OK\nContent-Type: application/json\nContent-Length: {}\nServer: origin\nCache-Control: no-store", BODY.len()),
        "response_representation": "physical_upstream",
        "response_body": BODY,
        "response_body_info": body_info(BODY.len()),
    })
}

fn row() -> FlowRow {
    serde_json::from_value(json!({
        "id": 7, "state": "complete", "started_at": "2026-11-20T10:00:00Z",
        "websocket": false, "method": "GET", "scheme": "https", "host": "api.example.com",
        "port": 443, "path": "/v1/orders/7", "status": 200, "size": "26b",
        "length": 26, "type": "json", "time": "83ms", "time_ms": 83,
    }))
    .expect("a flow row")
}

/// The app showing flow 7, on the Request tab.
fn one_flow() -> (Simulator<App>, OneFlow, Feed) {
    let client = OneFlow::default();
    let (bridge, feed) = Bridge::new(100);
    let app = App::new(LogBuffer::default())
        .with_bridge(bridge)
        .with_client(SharedClient::new(client.clone()));
    let mut sim = Simulator::new(app);
    feed.commit(vec![row()]);
    sim.event(&Event::Dirty);
    assert_eq!(sim.model().selected_flow(), Some(7));
    (sim, client, feed)
}

#[test]
fn the_copy_header_picker_at_both_sizes() {
    let (mut sim, _client, _feed) = one_flow();
    sim.key(Key::new(KeyCode::Tab));
    assert_eq!(sim.model().message().tab(), Tab::Response);
    sim.key(Key::char('y'));
    sim.key(Key::char('h'));
    assert_eq!(sim.model().overlays().top(), Some("copy.header"));
    let text = sim.screen(LARGE.0, LARGE.1).text();
    assert!(text.contains("Copy a response header of flow 7"), "{text}");
    assert!(text.contains("Cache-Control: no-store"), "{text}");
    both(&mut sim, "copy_header_picker");
}

#[test]
fn the_timing_and_notes_tabs_at_both_sizes() {
    let (mut sim, _client, _feed) = one_flow();
    sim.key(Key::new(KeyCode::Tab));
    sim.key(Key::new(KeyCode::Tab));
    assert_eq!(sim.model().message().tab(), Tab::Timing);
    let text = sim.screen(LARGE.0, LARGE.1).text();
    assert!(
        text.lines()
            .any(|l| l.contains("provenance") && l.contains("relayed")),
        "{text}"
    );
    both(&mut sim, "message_timing");
    sim.key(Key::new(KeyCode::Tab));
    assert_eq!(sim.model().message().tab(), Tab::Notes);
    let text = sim.screen(LARGE.0, LARGE.1).text();
    assert!(text.contains("check the Origin header"), "{text}");
    both(&mut sim, "message_notes");
}
