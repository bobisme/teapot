//! bn-dok4: under every overlay the footer lists the keys of that overlay
//! (and the stop key), never the keys of the view below, which the overlay
//! swallows.
//!
//! One test opens every overlay the TUI has, each the way a person opens it,
//! in the real `App` on a stand-in engine, and checks the footer. It also
//! reads the crate's source for every `Modal` implementation, so an overlay
//! added later without a case here fails the test.
//!
//! Owner: bn-dok4.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::{Arc, Mutex};

use serde_json::{Value, json};
use teapot_api::commands::flows::FlowRow;
use teapot_api::commands::sessions_capture::SessionsCaptureArgs;
use teapot_api::registry::{CommandError, Envelope, ItemSink};
use teapot_tui::app::client::{Call, CommandClient, SharedClient};
use teapot_tui::app::{App, Msg, actions};
use teapot_tui::bridge::{Bridge, Feed};
use teapot_tui::overlays::command_line::Request;
use teapot_tui::render_backend::{Confirm, Event, Key, KeyCode, LogBuffer, Simulator};

use super::support::{SMALL, done, noise_count_reply};

// ---- a stand-in engine that knows a little of everything ----------------------------

/// Answers each command from a table (an empty success for the rest) and
/// records every call.
#[derive(Debug, Clone, Default)]
pub struct Stage {
    calls: Arc<Mutex<Vec<Call>>>,
    answers: Arc<Mutex<BTreeMap<String, Value>>>,
}

impl Stage {
    pub fn handle(&self) -> SharedClient {
        SharedClient::new(self.clone())
    }

    pub fn answer(&self, command: &str, value: Value) {
        self.answers
            .lock()
            .expect("lock")
            .insert(command.to_owned(), value);
    }

    #[allow(dead_code, reason = "the mouse tests read it")]
    pub fn calls(&self, command: &str) -> Vec<Call> {
        self.calls
            .lock()
            .expect("lock")
            .iter()
            .filter(|c| c.command == command)
            .cloned()
            .collect()
    }
}

impl CommandClient for Stage {
    fn invoke(
        &mut self,
        call: &Call,
        _items: &mut (dyn ItemSink + Send),
    ) -> Result<Envelope, CommandError> {
        self.calls.lock().expect("lock").push(call.clone());
        if let Some(count) = noise_count_reply(call) {
            return Ok(count);
        }
        let value = self
            .answers
            .lock()
            .expect("lock")
            .get(&call.command)
            .cloned()
            .unwrap_or_else(|| json!({}));
        let mut value = value;
        if call.command == "flows.show"
            && let Some(id) = call.args["flow"]
                .as_str()
                .and_then(|s| s.parse::<u64>().ok())
        {
            value["id"] = json!(id);
        }
        Ok(Envelope { value, ..done() })
    }
}

pub fn row(id: u64) -> FlowRow {
    serde_json::from_value(json!({
        "id": id, "state": "complete", "started_at": "2026-11-20T10:00:00Z",
        "websocket": false, "method": "POST", "scheme": "http", "host": "shop.example.test",
        "port": 80, "path": "/v1/orders", "status": 200, "size": "41b",
        "length": 41, "type": "json", "time": "8ms", "time_ms": 8,
    }))
    .expect("a flow row")
}

pub const ORDER: &str = r#"{"items":[{"sku":"tea","qty":1}]}"#;

pub const HEAD: &str = "POST /v1/orders HTTP/1.1\nHost: shop.example.test\nContent-Type: application/json\nContent-Length: 34";

fn body_info(len: usize) -> Value {
    json!({
        "kind": "json", "content_type": "application/json", "captured": len, "observed": len,
        "shown": len, "capture": "complete", "decoding": "as-stored", "whole": true,
        "binary": false, "omitted": null, "rest": null,
    })
}

/// A `flows show` reply: a POST of `request` answered `200` with `response`.
pub fn detail(id: u64, request: &str, response: &str) -> Value {
    json!({
        "id": id, "state": "complete", "origin": "proxy", "provenance": "relayed",
        "method": "POST", "url": "http://shop.example.test/v1/orders", "status": 200,
        "reason": "OK", "refused": null, "started_at": "2026-11-20T10:00:00Z",
        "time_ms": 8, "error": null, "tags": [], "websocket_messages": null,
        "request_head": HEAD,
        "request_body": request,
        "request_body_info": body_info(request.len()),
        "response_head": format!("HTTP/1.1 200 OK\nContent-Type: application/json\nContent-Length: {}", response.len()),
        "response_representation": "physical_upstream",
        "response_body": response,
        "response_body_info": body_info(response.len()),
    })
}

/// What the stand-in answers: a flow's detail, a paused request and a paused
/// WebSocket message, two leads, two findings, sessions with a macro, an
/// untrusted and a running script, and an empty scope.
fn furnish(stage: &Stage) {
    // `flows.show` answers this for any flow, under the id asked for.
    stage.answer("flows.show", detail(1, ORDER, r#"{"order":7}"#));
    stage.answer("scope.list", json!({"scope": []}));
    stage.answer(
        "intercept.status",
        json!({"enabled": true, "change": null, "rules": 1, "active_rules": 1, "paused": 1,
            "timeout_secs": null, "on_timeout": "forward"}),
    );
    let paused = json!({
        "id": 1, "flow": 11, "direction": "request", "rule": "posts",
        "held_at": "2026-11-20T10:00:00Z", "waited_secs": 4, "method": "POST",
        "destination": "http://shop.example.test:80", "target": "/v1/orders", "status": null,
    });
    let mut held = paused.clone();
    held["request_head"] = json!(HEAD);
    held["request_body"] = json!(ORDER);
    held["request_body_base64"] = Value::Null;
    held["response_head"] = Value::Null;
    held["response_body"] = Value::Null;
    held["response_body_base64"] = Value::Null;
    stage.answer("intercept.queue.list", json!([paused]));
    stage.answer("intercept.queue.show", held);
    stage.answer("intercept.rules.list", json!([]));
    let ws = json!({
        "id": 7, "flow": 42, "seq": 4, "direction": "server_to_client", "opcode": "text",
        "rule": "echo", "held_at": "2026-11-20T10:00:00Z", "waited_secs": 1,
        "bytes": 7, "retained_bytes": 7,
    });
    let mut ws_detail = ws.clone();
    ws_detail["payload"] = json!("welcome");
    stage.answer("intercept.ws.queue.list", json!([ws]));
    stage.answer("intercept.ws.queue.show", ws_detail);
    let lead = |id: i64, rule: &str, path: &str| {
        json!({
            "id": id, "rank": 0.9, "weight": 3, "rule": rule, "source": "lua",
            "state": "open", "title": format!("{rule} on {path}"), "host": "shop.test",
            "method": "GET", "path": path, "point": null, "seen": 2, "tested": false,
            "follow_up": null, "finding": null, "last_seen": "2026-11-22T10:00:00Z",
        })
    };
    stage.answer(
        "leads.list",
        json!({"count": 2, "more": false, "rows": [
            lead(4, "cors.reflect", "/api/me"),
            lead(8, "idor.guess", "/api/orders/{id}"),
        ]}),
    );
    let finding = |id: i64, check: &str, path: &str| {
        json!({
            "id": id, "fingerprint": format!("f1-{id:032x}"), "check": check,
            "severity": "high", "confidence": "firm", "state": "open",
            "title": format!("{check} finding {id}"), "host": "shop.test", "method": "GET",
            "path": path, "point": null, "seen": 2, "group": null, "findings": 1,
            "endpoints": 1, "ids": [id], "last_seen": "2026-11-22T10:00:00Z",
        })
    };
    stage.answer(
        "findings.list",
        json!({"grouped": true, "total": 2, "groups": 2,
        "counts": {"critical": 0, "high": 2, "medium": 0, "low": 0, "info": 0},
        "failing": null, "more": false, "rows": [
            finding(3, "cors.reflect", "/api/me"),
            finding(5, "xss.reflected", "/search"),
        ]}),
    );
    let session = |name: &str, default: bool| {
        json!({"name": name, "default": default, "state": "active", "cookies": 1,
            "sends": "cookies-only", "origins": [], "headers": 1, "secrets": 1,
            "login": null, "rule": "status:401", "last_used": null})
    };
    stage.answer(
        "sessions.list",
        json!([session("alice", true), session("bob", false)]),
    );
    stage.answer(
        "macros.list",
        json!([{"name": "checkout", "status": "unverified", "steps": 3, "state_changing": 2,
            "last_run": null, "last_run_state": null, "verified_cleared": false,
            "reason": null, "line": null, "column": null, "error": null}]),
    );
    let script = |name: &str, source: &str, state: &str| {
        json!({"name": name, "source": source, "state": state, "file": null,
            "generation": 3, "hooks": [], "commands": [], "error": null, "error_line": null,
            "error_kind": null, "previous_running": false, "overridden_by": null,
            "note": null, "fix": null})
    };
    stage.answer(
        "scripts.list",
        json!([
            script("probe", "project", "untrusted"),
            script("orders", "user", "running")
        ]),
    );
}

/// The app on the stand-in with flows 1 and 2 in the table; the first tick
/// has read the intercept queue.
pub fn staged(stage: &Stage, tour: Option<&Path>) -> (Simulator<App>, Feed) {
    furnish(stage);
    let (bridge, feed) = Bridge::new(100);
    let mut app = App::new(LogBuffer::default())
        .with_bridge(bridge)
        .with_client(stage.handle());
    if let Some(path) = tour {
        app = app.with_tour(path.to_path_buf());
    }
    let mut sim = Simulator::new(app);
    feed.commit(vec![row(1), row(2)]);
    sim.event(&Event::Dirty);
    sim.event(&Event::Tick);
    (sim, feed)
}

fn key(sim: &mut Simulator<App>, code: KeyCode) {
    sim.key(Key::new(code));
}

/// Shows view `n` (its number key) and lets it read its list.
fn view(sim: &mut Simulator<App>, n: char) {
    sim.key(Key::char(n));
    sim.event(&Event::Tick);
}

// ---- every overlay ---------------------------------------------------------------

/// One overlay: where its `Modal` implementation is, the name it has on the
/// stack, and how a person opens it.
struct Case {
    /// `<file under src>::<type>`, as the source scan finds it.
    source: &'static str,
    name: &'static str,
    open: fn(&mut Simulator<App>),
}

const CASES: &[Case] = &[
    Case {
        source: "render_backend/modal.rs::Confirm",
        name: "confirm",
        open: |sim| {
            sim.model_mut()
                .confirm(Confirm::new("Quit", "Leave teapot?", Msg::Quit));
        },
    },
    Case {
        source: "overlays/palette.rs::PaletteOverlay",
        name: "palette",
        open: |sim| sim.key(Key::ctrl('p')),
    },
    Case {
        source: "overlays/help.rs::Help",
        name: "help",
        open: |sim| sim.key(Key::char('?')),
    },
    Case {
        source: "overlays/log_view.rs::LogView",
        name: "log",
        open: |sim| sim.key(Key::char('L')),
    },
    Case {
        source: "overlays/scope.rs::AddDialog",
        name: "scope",
        open: |sim| sim.key(Key::char('S')),
    },
    Case {
        source: "overlays/scope.rs::ScopeList",
        name: "scope",
        open: |sim| sim.key(Key::char('s')),
    },
    Case {
        source: "overlays/scan_dialog.rs::Dialog",
        name: "scan.dialog",
        open: |sim| sim.key(Key::char('a')),
    },
    Case {
        source: "overlays/command_line.rs::CommandLine",
        name: "command",
        open: |sim| sim.key(Key::char(':')),
    },
    Case {
        source: "overlays/result.rs::ResultView",
        name: "result",
        open: |sim| {
            sim.key(Key::char(':'));
            sim.type_text("scope list");
            key(sim, KeyCode::Enter);
        },
    },
    Case {
        source: "overlays/result/waiting.rs::Note",
        name: "waiting",
        open: |sim| {
            let args = SessionsCaptureArgs {
                name: "alice".to_owned(),
                wait: true,
                timeout: Some(90),
                ..SessionsCaptureArgs::default()
            };
            let call = Call::new(
                "sessions.capture",
                serde_json::to_value(&args).expect("args serialise"),
            );
            sim.send(Msg::Line(Request::Run(call)));
        },
    },
    Case {
        source: "overlays/filter_bar.rs::FilterOverlay",
        name: "filter",
        open: |sim| sim.key(Key::char('/')),
    },
    Case {
        source: "overlays/diff.rs::DiffView",
        name: "diff",
        open: |sim| {
            // Two flows marked, then `d`.
            key(sim, KeyCode::Home);
            sim.key(Key::char(' '));
            sim.key(Key::char('j'));
            sim.key(Key::char(' '));
            sim.key(Key::char('d'));
        },
    },
    Case {
        source: "overlays/request_editor.rs::RequestEditor",
        name: "editor",
        open: |sim| sim.key(Key::char('e')),
    },
    Case {
        source: "overlays/intercept.rs::QueueOverlay",
        name: "intercept",
        open: |sim| sim.key(Key::char('i')),
    },
    Case {
        source: "overlays/intercept.rs::HeldEditor",
        name: "intercept-edit",
        open: |sim| {
            sim.key(Key::char('i'));
            key(sim, KeyCode::Enter);
        },
    },
    Case {
        source: "overlays/websocket_intercept.rs::Overlay",
        name: "websocket-editor",
        open: |sim| {
            sim.key(Key::char('i'));
            sim.key(Key::char('w'));
            sim.event(&Event::Tick);
            key(sim, KeyCode::Enter);
        },
    },
    Case {
        source: "overlays/tour/mod.rs::Tour",
        name: "tour",
        open: |sim| sim.key(Key::char('T')),
    },
    Case {
        source: "views/flows/copy.rs::Picker",
        name: "copy.header",
        open: |sim| {
            sim.key(Key::char('y'));
            sim.key(Key::char('h'));
        },
    },
    Case {
        source: "views/scripts.rs::TrustInfo",
        name: "scripts.trust",
        open: |sim| {
            view(sim, '2');
            sim.key(Key::char('t'));
        },
    },
    Case {
        source: "views/sessions/dialog.rs::CompareDialog",
        name: "sessions.compare",
        open: |sim| {
            view(sim, '4');
            sim.key(Key::char('a'));
        },
    },
    Case {
        source: "views/sessions/dialog.rs::MacroAsDialog",
        name: "sessions.macro-as",
        open: |sim| {
            view(sim, '4');
            key(sim, KeyCode::BackTab);
            sim.event(&Event::Tick);
            sim.key(Key::char('r'));
        },
    },
    Case {
        source: "views/findings/dialog.rs::ReasonDialog",
        name: "findings.dismiss",
        open: |sim| {
            view(sim, '5');
            sim.key(Key::char('d'));
        },
    },
    Case {
        source: "views/leads/dialog.rs::DismissDialog",
        name: "leads.dismiss",
        open: |sim| {
            view(sim, '6');
            sim.key(Key::char('d'));
        },
    },
];

/// Every `impl Modal<…> for <Type>` in the crate's source, as
/// `<file under src>::<Type>` (test modules left out).
fn modal_types() -> BTreeSet<String> {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut found = BTreeSet::new();
    let mut dirs = vec![src.clone()];
    while let Some(dir) = dirs.pop() {
        for entry in std::fs::read_dir(&dir).expect("read the source").flatten() {
            let path = entry.path();
            if path.is_dir() {
                dirs.push(path);
                continue;
            }
            if path.extension().is_none_or(|e| e != "rs") {
                continue;
            }
            let text = std::fs::read_to_string(&path).expect("read a source file");
            // The code above the unit tests.
            let code = text.split("#[cfg(test)]").next().unwrap_or("");
            let file = path
                .strip_prefix(&src)
                .expect("under src")
                .to_string_lossy()
                .replace('\\', "/");
            for line in code.lines() {
                let line = line.trim_start();
                let Some(rest) = line
                    .strip_prefix("impl Modal<Msg> for ")
                    .or_else(|| line.strip_prefix("impl<M> Modal<M> for "))
                else {
                    continue;
                };
                let name: String = rest
                    .chars()
                    .take_while(|c| c.is_alphanumeric() || *c == '_')
                    .collect();
                found.insert(format!("{file}::{name}"));
            }
        }
    }
    found
}

#[test]
fn the_cases_cover_every_overlay_in_the_source() {
    let cases: BTreeSet<String> = CASES.iter().map(|c| c.source.to_owned()).collect();
    assert_eq!(
        modal_types(),
        cases,
        "every Modal needs a case in CASES (bn-dok4)"
    );
}

/// The heart of bn-dok4's footer rule: open each overlay over the Flows
/// view (or the view it belongs to) and the footer names the stop key and
/// that overlay's keys, nothing of the view below.
#[test]
fn under_every_overlay_the_footer_lists_only_that_overlays_keys() {
    let tour = tempfile::tempdir().expect("tempdir");
    for case in CASES {
        let stage = Stage::default();
        let path = tour.path().join("tour.json");
        let (mut sim, _feed) = staged(&stage, (case.name == "tour").then_some(path.as_path()));
        (case.open)(&mut sim);
        assert_eq!(
            sim.model().overlays().top(),
            Some(case.name),
            "{}: the overlay did not open",
            case.source
        );
        let app = sim.model();
        let view_keys: Vec<String> = app
            .keymap()
            .footer(&[app.shell().context()])
            .into_iter()
            .filter(|k| k.action != actions::STOP)
            .map(|k| format!("{} {}", k.chord, k.hint))
            .collect();
        assert!(!view_keys.is_empty(), "{}", case.source);
        let keys = app.footer_keys();
        for k in &keys {
            assert!(
                k.action == actions::STOP || k.action == App::OVERLAY_KEY,
                "{}: the footer lists the view's key {} {}",
                case.source,
                k.chord,
                k.hint
            );
        }
        assert!(
            keys.iter().any(|k| k.chord.contains("Esc")),
            "{}: the footer says how to leave: {keys:?}",
            case.source
        );
        let footer = sim.screen(SMALL.0, SMALL.1).row(SMALL.1 - 1);
        // The footer's entries, as `chord hint`, two spaces apart.
        let entries: Vec<&str> = footer
            .split("  ")
            .map(str::trim)
            .filter(|e| !e.is_empty())
            .collect();
        for shown in &view_keys {
            assert!(
                !entries.contains(&shown.as_str()),
                "{}: the footer shows the view's `{shown}`: {footer}",
                case.source
            );
        }
        // The overlays that draw the footer row themselves (the `:` line and
        // the filter bar) put their own hint there; the rest show the keys.
        if !matches!(case.name, "command" | "filter") {
            for k in &keys {
                let entry = format!("{} {}", k.chord, k.hint);
                assert!(
                    entries.contains(&entry.as_str()),
                    "{}: `{entry}` is not in the footer: {footer}",
                    case.source
                );
            }
        }
    }
}
