//! WebSocket history, captured bodies, and command routing in the simulator.

use std::sync::{Arc, Mutex};

use serde_json::{Value, json};
use teapot_api::registry::{Advice, AdviceLevel, CommandError, Confirmation, Envelope, ItemSink};
use teapot_tui::app::App;
use teapot_tui::app::client::{Call, CommandClient, SharedClient};
use teapot_tui::bridge::Bridge;
use teapot_tui::render_backend::{Event, Key, KeyCode, LogBuffer, Simulator};

use super::support::{LARGE, SMALL, assert_snapshot, done};

#[derive(Debug, Clone, Default)]
struct Engine {
    calls: Arc<Mutex<Vec<Call>>>,
    reject_edit: bool,
    messages: u64,
    paused: bool,
    uncaptured: bool,
}

impl Engine {
    fn calls(&self) -> Vec<Call> {
        self.calls.lock().expect("calls").clone()
    }
}

fn captured(seq: u64) -> Value {
    json!({
        "seq": seq, "direction": "client_to_server", "opcode": "text",
        "bytes": 20, "captured": 20, "completeness": "full",
        "provenance": "relayed", "at": "2026-11-20T10:00:00Z",
        "preview": "hello\u{1b}[31m"
    })
}

fn paused() -> Value {
    json!({
        "id": 7, "flow": 42, "seq": 4, "direction": "server_to_client", "opcode": "text",
        "rule": "echo", "held_at": "2026-11-20T10:00:00Z", "waited_secs": 1,
        "bytes": 7, "retained_bytes": 7,
    })
}

impl CommandClient for Engine {
    fn invoke(
        &mut self,
        call: &Call,
        _items: &mut (dyn ItemSink + Send),
    ) -> Result<Envelope, CommandError> {
        self.calls.lock().expect("calls").push(call.clone());
        let mut reply = done();
        reply.value = match call.command.as_str() {
            "flows.ws.list" => {
                let start = call.args["after"].as_u64().map_or(0, |seq| seq + 1);
                let limit = call.args["limit"].as_u64().expect("page size");
                assert!(limit <= 32);
                assert_eq!(call.args["preview"], true);
                let end = (start + limit).min(self.messages);
                if end < self.messages {
                    reply.advice.push(Advice::new(
                        AdviceLevel::Info,
                        "next-page",
                        format!("after {}", end - 1),
                    ));
                }
                json!((start..end).map(captured).collect::<Vec<_>>())
            }
            "flows.ws.show" => {
                let mut detail = captured(call.args["seq"].as_u64().expect("sequence"));
                detail["flow"] = json!(42);
                detail["payload"] = json!(r#"{"hello":[1,2]}"#);
                detail["cut"] = json!(false);
                detail
            }
            "intercept.ws.queue.list" if self.paused => {
                let mut row = paused();
                if self.uncaptured {
                    row["flow"] = Value::Null;
                }
                json!([row])
            }
            "intercept.ws.queue.list" => json!([]),
            "intercept.ws.queue.show" => {
                let mut detail = paused();
                detail["payload"] = json!("welcome");
                detail
            }
            "intercept.ws.edit" if self.reject_edit => {
                return Err(CommandError::refused(
                    "out-of-scope",
                    "The WebSocket target is outside scope",
                )
                .with_fix("teapot scope add echo.test"));
            }
            "intercept.ws.edit" | "intercept.ws.forward" | "intercept.ws.drop" => {
                self.paused = false;
                return Ok(reply);
            }
            _ => return Ok(reply),
        };
        Ok(reply)
    }
}

fn simulator(engine: &Engine) -> Simulator<App> {
    let (bridge, feed) = Bridge::new(100);
    let app = App::new(LogBuffer::default())
        .with_bridge(bridge)
        .with_client(SharedClient::new(engine.clone()));
    let mut sim = Simulator::new(app);
    feed.commit(vec![
        serde_json::from_value(json!({
            "id": 42, "state": "live", "started_at": "2026-11-20T10:00:00Z",
            "websocket": true, "proto": "ws", "method": "GET", "scheme": "http",
            "host": "echo.test", "port": 80, "path": "/ws", "status": 101,
        }))
        .expect("WebSocket flow"),
    ]);
    sim.event(&Event::Dirty);
    sim.key(Key::new(KeyCode::BackTab));
    sim
}

fn snapshots(name: &str, sim: &mut Simulator<App>) {
    assert_snapshot(
        &format!("m6_ws_{name}_80x24"),
        &sim.screen(SMALL.0, SMALL.1),
    );
    assert_snapshot(
        &format!("m6_ws_{name}_160x48"),
        &sim.screen(LARGE.0, LARGE.1),
    );
}

#[test]
fn messages_and_editors_at_both_sizes() {
    let engine = Engine {
        messages: 1,
        paused: true,
        ..Engine::default()
    };
    let mut sim = simulator(&engine);
    let screen = sim.screen(LARGE.0, LARGE.1);
    assert!(screen.contains("hello\\x1b[31m"));
    snapshots("messages", &mut sim);
    sim.key(Key::new(KeyCode::Enter));
    assert!(sim.screen(SMALL.0, SMALL.1).contains("\"hello\": ["));
    sim.key(Key::new(KeyCode::Esc));
    sim.key(Key::char('K'));
    let before = sim.screen(SMALL.0, SMALL.1);
    assert!(before.row(3).ends_with('→'), "{before}");
    sim.key(Key::new(KeyCode::Enter));
    let editor = sim.screen(SMALL.0, SMALL.1);
    for y in 1..editor.height() - 1 {
        let row = editor.row(y);
        assert!(row.starts_with(' ') && row.ends_with(' '), "row {y}: {row}");
    }
    snapshots("paused", &mut sim);
    sim.key(Key::new(KeyCode::Esc));
    sim.key(Key::char('I'));
    snapshots("inject", &mut sim);
}

#[test]
fn edited_pause_keeps_draft_and_scope_fix_when_refused() {
    let engine = Engine {
        paused: true,
        reject_edit: true,
        ..Engine::default()
    };
    let mut sim = simulator(&engine);
    sim.key(Key::new(KeyCode::Enter));
    sim.key(Key::char('X'));
    sim.key(Key::ctrl('s'));
    let calls = engine.calls();
    let edit = calls
        .iter()
        .find(|call| call.command == "intercept.ws.edit")
        .expect("edit command");
    assert_eq!(edit.args, json!({"id": 7, "text": "Xwelcome"}));
    let screen = sim.screen(SMALL.0, SMALL.1);
    assert!(screen.contains("Xwelcome"));
    assert!(screen.contains("Fix: teapot scope add echo.test"));
}

#[test]
fn history_fetches_only_a_page_when_crossing_message_boundaries() {
    let engine = Engine {
        messages: 100_000,
        ..Engine::default()
    };
    let mut sim = simulator(&engine);
    for _ in 0..32 {
        sim.key(Key::char('J'));
    }
    sim.key(Key::new(KeyCode::Enter));
    sim.key(Key::new(KeyCode::Esc));
    sim.key(Key::char('K'));
    sim.key(Key::new(KeyCode::Enter));
    let calls = engine.calls();
    let pages: Vec<_> = calls
        .iter()
        .filter(|call| call.command == "flows.ws.list")
        .map(|call| call.args["after"].clone())
        .collect();
    assert_eq!(pages, [Value::Null, json!(31), Value::Null]);
    let opened: Vec<_> = calls
        .iter()
        .filter(|call| call.command == "flows.ws.show")
        .map(|call| call.args["seq"].clone())
        .collect();
    assert_eq!(opened, [json!(32), json!(31)]);
}

#[test]
fn server_injection_sends_only_the_confirmed_payload() {
    let engine = Engine::default();
    let mut sim = simulator(&engine);
    sim.key(Key::char('I'));
    sim.event(&Event::Paste("ping".into()));
    sim.key(Key::ctrl('s'));
    assert!(
        engine
            .calls
            .lock()
            .expect("calls")
            .iter()
            .all(|call| call.command != "flows.ws.send")
    );
    sim.key(Key::char('y'));
    let calls = engine.calls();
    let send = calls
        .iter()
        .find(|call| call.command == "flows.ws.send")
        .expect("send command");
    assert_eq!(
        send.args,
        json!({"flow": "42", "to": "server", "text": "ping"})
    );
    assert_eq!(send.confirmation, Confirmation::Yes);
}

#[test]
fn uncaptured_message_can_be_edited_from_common_intercept_queue() {
    let engine = Engine {
        paused: true,
        uncaptured: true,
        ..Engine::default()
    };
    let mut sim = simulator(&engine);
    sim.key(Key::char('i'));
    sim.key(Key::char('w'));
    assert!(sim.screen(LARGE.0, LARGE.1).contains("not captured"));
    sim.key(Key::new(KeyCode::Enter));
    assert!(sim.screen(LARGE.0, LARGE.1).contains("Paused WebSocket #7"));
    sim.key(Key::char('X'));
    sim.key(Key::ctrl('s'));
    assert_eq!(sim.model().overlays().top(), Some("intercept"));
    assert!(
        sim.screen(LARGE.0, LARGE.1)
            .contains("Paused WebSocket messages (0)")
    );
    let calls = engine.calls();
    let edit = calls
        .iter()
        .find(|call| call.command == "intercept.ws.edit")
        .expect("edit");
    assert_eq!(edit.args, json!({"id": 7, "text": "Xwelcome"}));
}
