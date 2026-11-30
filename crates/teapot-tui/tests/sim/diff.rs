//! Diff view snapshots and keys: a JSON-value change, a header change, a
//! truncated body, the unified layout, the diff against a parent, hostile
//! bytes.
//!
//! The fake engine answers `flows.diff` with the real shape: two in-memory
//! flows go through `teapot_core::diff::diff_flows` and the reply is that
//! diff as JSON (the `flows diff --json` form). The replay-then-diff path
//! runs for real in bn-191 and the exit session (bn-3lf's lead decision).
//!
//! Owner: bn-3lf.

use std::sync::{Arc, Mutex};

use serde_json::{Value, json};
use teapot_api::commands::flows::FlowRow;
use teapot_api::registry::{CommandError, Envelope, ItemSink};
use teapot_core::diff::{DiffOptions, NoStore, diff_flows};
use teapot_core::flow::{
    Annotations, Body, Completeness, ConnectionFacts, Delivery, Flow, FlowId, FlowState,
    HttpVersion, Origin, Provenance, Request, RequestLine, Response, StatusLine, Timing, WireBytes,
};
use teapot_tui::app::App;
use teapot_tui::app::client::{Call, CommandClient, SharedClient};
use teapot_tui::bridge::{Bridge, Feed};
use teapot_tui::render_backend::{Event, Key, KeyCode, LogBuffer, Simulator};

use super::support::{LARGE, SMALL, assert_snapshot, done};

/// A fake engine that answers by command name and records every call.
#[derive(Debug, Clone, Default)]
struct Engine {
    calls: Arc<Mutex<Vec<Call>>>,
    diff: Arc<Mutex<Option<Value>>>,
    original_diff: Arc<Mutex<Option<Value>>>,
}

impl Engine {
    fn handle(&self) -> SharedClient {
        SharedClient::new(self.clone())
    }

    fn diffs(&self) -> Vec<Call> {
        self.calls
            .lock()
            .expect("lock")
            .iter()
            .filter(|c| c.command == "flows.diff")
            .cloned()
            .collect()
    }
}

impl CommandClient for Engine {
    fn invoke(
        &mut self,
        call: &Call,
        _items: &mut (dyn ItemSink + Send),
    ) -> Result<Envelope, CommandError> {
        self.calls.lock().expect("lock").push(call.clone());
        match call.command.as_str() {
            "flows.diff" => {
                let original = if call.args["original"] == true {
                    self.original_diff.lock().expect("lock").clone()
                } else {
                    None
                };
                original
                    .or_else(|| self.diff.lock().expect("lock").clone())
                    .map(|value| Envelope { value, ..done() })
                    .ok_or_else(|| CommandError::system("no-flow", "no such flow"))
            }
            _ => Err(CommandError::system("not-faked", "not faked")),
        }
    }
}

fn flow(
    id: u64,
    request_headers: &[(&str, &str)],
    status: u16,
    response_headers: &[(&str, &str)],
    response_body: Option<Body>,
) -> Flow {
    let at = time::OffsetDateTime::UNIX_EPOCH;
    let request = Request {
        line: Some(RequestLine {
            method: "GET".into(),
            target: "/v1/orders/7".into(),
            version: HttpVersion::Http11,
        }),
        headers: request_headers.iter().copied().collect(),
        body: None,
        trailers: None,
        raw_head: WireBytes::default(),
        anomalies: vec![],
        timing: Timing::starting(at),
    };
    let response = Response {
        line: Some(StatusLine {
            version: HttpVersion::Http11,
            status,
            reason: "OK".into(),
        }),
        headers: response_headers.iter().copied().collect(),
        body: response_body,
        trailers: None,
        raw_head: WireBytes::default(),
        anomalies: vec![],
        timing: Timing {
            start: at,
            headers_done: Some(at + time::Duration::milliseconds(80)),
            body_done: Some(at + time::Duration::milliseconds(83)),
        },
    };
    Flow {
        http_version: None,
        h2_stream: None,
        id: FlowId(id),
        state: FlowState::Complete,
        origin: Origin::Proxy,
        parent: None,
        provenance: Provenance::Relayed,
        destination: None,
        connection: ConnectionFacts::default(),
        request,
        request_sent: None,
        response: Some(response),
        response_sent: None,
        tunnel: None,
        websocket: None,
        error: None,
        annotations: Annotations::default(),
    }
}

fn json_body(text: &str) -> Option<Body> {
    Some(Body::complete_bytes(text.as_bytes().to_vec()))
}

const BASE: &[(&str, &str)] = &[("Host", "api.example.com"), ("Accept", "*/*")];
const JSON: &[(&str, &str)] = &[("Content-Type", "application/json")];

/// The reply the engine gives for `a` against `b`.
fn reply(a: &Flow, b: &Flow) -> Value {
    let diff = diff_flows(a, b, &NoStore, &DiffOptions::default());
    let mut value = serde_json::to_value(&diff).expect("the diff serializes");
    value["a"] = json!(a.id.0);
    value["b"] = json!(b.id.0);
    value["text"] = json!("");
    value
}

fn row(id: u64, parent: Option<u64>) -> FlowRow {
    serde_json::from_value(json!({
        "id": id, "state": "complete", "started_at": "2026-11-20T10:00:00Z",
        "websocket": false, "method": "GET", "scheme": "https", "host": "api.example.com",
        "port": 443, "path": "/v1/orders/7", "status": 200, "size": "1.2kb",
        "length": 1234, "type": "json", "time": "83ms", "time_ms": 83, "parent": parent,
    }))
    .expect("a flow row")
}

/// The app with flows 1 and 2 in the table, the engine answering `diff`.
fn app_with(engine: &Engine, parent_of_two: Option<u64>) -> (Simulator<App>, Feed) {
    let (bridge, feed) = Bridge::new(100);
    let app = App::new(LogBuffer::default())
        .with_bridge(bridge)
        .with_client(engine.handle());
    let mut sim = Simulator::new(app);
    feed.commit(vec![row(1, None), row(2, parent_of_two)]);
    sim.event(&Event::Dirty);
    (sim, feed)
}

/// Marks flow 1 and leaves flow 2 selected.
fn mark_first(sim: &mut Simulator<App>) {
    sim.key(Key::new(KeyCode::Home));
    sim.key(Key::char(' '));
    sim.key(Key::char('j'));
    assert_eq!(sim.model().marked_flows(), [1]);
    assert_eq!(sim.model().selected_flow(), Some(2));
}

fn open_diff(engine: &Engine, a: &Flow, b: &Flow) -> Simulator<App> {
    *engine.diff.lock().expect("lock") = Some(reply(a, b));
    let (mut sim, _feed) = app_with(engine, None);
    mark_first(&mut sim);
    sim.key(Key::char('d'));
    sim
}

#[test]
fn a_json_value_change_is_shown_by_path_in_colour() {
    let engine = Engine::default();
    let a = flow(
        1,
        BASE,
        200,
        JSON,
        json_body(r#"{"order":7,"status":"pending","total":10,"items":[{"sku":"tea"}]}"#),
    );
    let b = flow(
        2,
        BASE,
        200,
        JSON,
        json_body(r#"{"order":7,"status":"paid","total":12,"items":[{"sku":"tea"}]}"#),
    );
    let mut sim = open_diff(&engine, &a, &b);
    let calls = engine.diffs();
    assert_eq!(calls.len(), 2, "one call for each form");
    assert_eq!(calls[0].args["a"], "1");
    assert_eq!(calls[0].args["b"], "2");
    assert_eq!(sim.model().overlays().top(), Some("diff"));
    let screen = sim.screen(LARGE.0, LARGE.1);
    assert!(screen.contains("\"pending\""), "{}", screen.text());
    assert!(screen.contains("\"paid\""), "{}", screen.text());
    assert!(
        !screen.contains("\"order\""),
        "unchanged paths are not listed"
    );
    assert_snapshot("diff_json_value", &screen);
    // The removed side and the added side are marked in different colours,
    // and the value is highlighted as JSON.
    let (rx, ry) = screen.find("- ").expect("removed marker");
    let (ax, ay) = screen.find("+ ").expect("added marker");
    assert_ne!(screen.style_at(rx, ry), screen.style_at(ax, ay));
    let (sx, sy) = screen.find("\"paid\"").expect("the string");
    let (nx, ny) = screen.find("12").expect("the number");
    assert_ne!(screen.style_at(sx, sy), screen.style_at(nx, ny));
    // Still usable at the small size.
    assert!(sim.screen(SMALL.0, SMALL.1).contains("Diff #1 and #2"));
}

#[test]
fn a_header_change_is_shown_with_the_status() {
    let engine = Engine::default();
    let a = flow(
        1,
        &[
            ("Host", "api.example.com"),
            ("X-Trace-ID", "abc"),
            ("Accept", "*/*"),
        ],
        200,
        &[("Content-Type", "text/plain"), ("Server", "origin")],
        json_body("hello\n"),
    );
    let b = flow(
        2,
        &[
            ("Host", "api.example.com"),
            ("X-Trace-ID", "def"),
            ("Accept", "*/*"),
            ("X-Debug", "1"),
        ],
        404,
        &[("Content-Type", "text/plain")],
        json_body("hello\n"),
    );
    let mut sim = open_diff(&engine, &a, &b);
    let screen = sim.screen(LARGE.0, LARGE.1);
    for needle in [
        "X-Trace-ID: abc",
        "X-Trace-ID: def",
        "X-Debug: 1",
        "Server: origin",
        "status changed",
    ] {
        assert!(screen.contains(needle), "{needle}\n{}", screen.text());
    }
    assert_snapshot("diff_header", &screen);
}

#[test]
fn a_truncated_body_is_labelled_and_never_called_equal() {
    let engine = Engine::default();
    let a = flow(1, BASE, 200, JSON, json_body("line one\nline two\n"));
    let mut cut = Body::complete_bytes(b"line one\nline two\n".to_vec());
    cut.completeness = Completeness::Truncated;
    cut.observed_len = Some(9_000_000);
    cut.delivery = Delivery::Buffered;
    let b = flow(2, BASE, 200, JSON, Some(cut));
    let mut sim = open_diff(&engine, &a, &b);
    let screen = sim.screen(LARGE.0, LARGE.1);
    assert!(screen.contains("NOT COMPARED WHOLE"), "{}", screen.text());
    assert!(
        screen.contains("body of B cut at the capture limit"),
        "{}",
        screen.text()
    );
    assert!(screen.contains("not fully compared"), "{}", screen.text());
    assert!(!screen.contains("response body: same"), "{}", screen.text());
    assert!(!screen.contains("identical"), "{}", screen.text());
    assert_snapshot("diff_truncated", &screen);
}

#[test]
fn unified_and_side_by_side_toggle_with_s() {
    let engine = Engine::default();
    let a = flow(1, BASE, 200, JSON, json_body(r#"{"status":"pending"}"#));
    let b = flow(2, BASE, 200, JSON, json_body(r#"{"status":"paid"}"#));
    let mut sim = open_diff(&engine, &a, &b);
    let split = sim.screen(LARGE.0, LARGE.1);
    assert!(split.contains("side by side"));
    let (_, y1) = split.find("\"pending\"").expect("A's value");
    let (_, y2) = split.find("\"paid\"").expect("B's value");
    assert_eq!(y1, y2, "side by side puts both on one row");
    sim.key(Key::char('s'));
    let unified = sim.screen(LARGE.0, LARGE.1);
    assert!(unified.contains("unified"));
    let (_, y1) = unified.find("\"pending\"").expect("A's value");
    let (_, y2) = unified.find("\"paid\"").expect("B's value");
    assert_eq!(y2, y1 + 1, "unified puts B's line under A's");
    assert_snapshot("diff_unified", &unified);
    sim.key(Key::char('s'));
    assert!(sim.screen(LARGE.0, LARGE.1).contains("side by side"));
    // Esc closes the overlay.
    sim.key(Key::new(KeyCode::Esc));
    assert_eq!(sim.model().overlays().top(), None);
}

#[test]
fn capital_d_compares_a_replay_with_its_parent() {
    let engine = Engine::default();
    let a = flow(1, BASE, 200, JSON, json_body(r#"{"n":1}"#));
    let b = flow(2, BASE, 500, JSON, json_body(r#"{"n":2}"#));
    *engine.diff.lock().expect("lock") = Some(reply(&a, &b));
    let (mut sim, _feed) = app_with(&engine, Some(1));
    assert_eq!(sim.model().selected_flow(), Some(2));
    sim.key(Key::char('D'));
    let calls = engine.diffs();
    assert_eq!(calls.len(), 2);
    assert_eq!(
        (calls[0].args["a"].as_str(), calls[0].args["b"].as_str()),
        (Some("1"), Some("2"))
    );
    let screen = sim.screen(LARGE.0, LARGE.1);
    assert!(screen.contains("Diff #1 and #2"), "{}", screen.text());
    assert!(screen.contains("$.n: 2"), "{}", screen.text());
    // bn-uhe4: the diff owns the keys; the footer shows only stop and Esc.
    let small = sim.screen(SMALL.0, SMALL.1);
    assert_eq!(small.row(SMALL.1 - 1).trim_end(), " Ctrl+x stop  Esc close");
    // `d` with nothing marked does the same.
    sim.key(Key::new(KeyCode::Esc));
    assert!(
        sim.screen(SMALL.0, SMALL.1)
            .row(SMALL.1 - 1)
            .contains("q quit"),
        "the flow keys are back"
    );
    sim.key(Key::char('d'));
    assert_eq!(engine.diffs().len(), 4);
}

#[test]
fn without_a_pair_d_says_what_to_do() {
    let engine = Engine::default();
    let (mut sim, _feed) = app_with(&engine, None);
    sim.key(Key::char('d'));
    assert_eq!(engine.diffs().len(), 0);
    assert_eq!(sim.model().overlays().top(), None);
    assert!(
        sim.screen(LARGE.0, LARGE.1)
            .contains("mark a flow with Space")
    );
}

#[test]
fn captured_bytes_are_escaped_and_failures_are_shown() {
    let engine = Engine::default();
    let a = flow(
        1,
        &[("Host", "h"), ("X-A", "plain")],
        200,
        JSON,
        json_body("{}"),
    );
    let b = flow(
        2,
        &[("Host", "h"), ("X-A", "\u{1b}[31mred\u{7}")],
        200,
        JSON,
        json_body("{}"),
    );
    let mut sim = open_diff(&engine, &a, &b);
    let screen = sim.screen(LARGE.0, LARGE.1);
    assert!(screen.contains("\\x1b[31mred\\x07"), "{}", screen.text());
    assert!(!screen.text().contains('\u{1b}'));
    // An engine that cannot find the flow: the overlay says so.
    let engine = Engine::default();
    let (mut sim, _feed) = app_with(&engine, Some(1));
    sim.key(Key::char('D'));
    assert!(
        sim.screen(LARGE.0, LARGE.1)
            .contains("Not compared: no such flow")
    );
}

#[test]
fn a_long_report_scrolls_and_draws_only_what_fits() {
    let engine = Engine::default();
    let lines = |tag: &str| {
        use std::fmt::Write as _;
        (0..300).fold(String::new(), |mut out, i| {
            let _ = writeln!(out, "{tag} {i}");
            out
        })
    };
    let a = flow(
        1,
        BASE,
        200,
        &[("Content-Type", "text/plain")],
        json_body(&lines("old")),
    );
    let b = flow(
        2,
        BASE,
        200,
        &[("Content-Type", "text/plain")],
        json_body(&lines("new")),
    );
    let mut sim = open_diff(&engine, &a, &b);
    let top = sim.screen(SMALL.0, SMALL.1);
    assert!(top.contains("old 0"), "{}", top.text());
    assert!(!top.contains("old 100"));
    sim.key(Key::new(KeyCode::End));
    let end = sim.screen(SMALL.0, SMALL.1);
    assert!(!end.contains("old 0\n") && !end.contains("old 0 "));
    assert!(end.contains("lines "), "{}", end.text());
    sim.key(Key::new(KeyCode::Home));
    assert!(sim.screen(SMALL.0, SMALL.1).contains("old 0"));
}

/// bn-2u5o: the diff of an edited flow says which form of the request it
/// compared and how to see the other.
#[test]
fn a_diff_of_an_edited_flow_says_the_request_is_as_sent_upstream() {
    let engine = Engine::default();
    let a = flow(1, BASE, 500, JSON, json_body(r#"{"items":[{"qty":-1}]}"#));
    let b = flow(2, BASE, 200, JSON, json_body(r#"{"items":[{"qty":2}]}"#));
    let mut reply = reply(&a, &b);
    reply["request_form"] = json!("sent");
    reply["a_edited"] = json!(true);
    reply["b_edited"] = json!(false);
    reply["a_request_representation"] = json!("logical_checked");
    reply["b_request_representation"] = json!("client_received");
    reply["request_note"] = json!(
        "flow 1 uses the logical checked request (physical form unavailable); the other uses the client-received request: teapot flows diff 1 2 --original"
    );
    *engine.diff.lock().expect("lock") = Some(reply);
    let (mut sim, _feed) = app_with(&engine, None);
    mark_first(&mut sim);
    sim.key(Key::char('d'));
    let screen = sim.screen(LARGE.0, LARGE.1);
    assert!(
        screen.contains("logical checked request"),
        "{}",
        screen.text()
    );
    assert!(screen.contains("--original"), "{}", screen.text());
    assert_snapshot("diff_edited_flow_as_sent", &screen);
}

#[test]
fn a_diff_labels_a_parsed_rebuilt_response_as_non_physical() {
    let engine = Engine::default();
    let a = flow(1, BASE, 500, JSON, json_body(r#"{"error":"old"}"#));
    let b = flow(2, BASE, 200, JSON, json_body(r#"{"ok":true}"#));
    let mut reply = reply(&a, &b);
    reply["a_response_representation"] = json!("parsed_rebuilt");
    reply["b_response_representation"] = json!("physical_upstream");
    reply["response_note"] =
        json!("flow 1 uses a parsed/rebuilt response (physical origin response unavailable)");
    *engine.diff.lock().expect("lock") = Some(reply);
    let (mut sim, _feed) = app_with(&engine, None);
    mark_first(&mut sim);
    sim.key(Key::char('d'));
    let text = sim.screen(LARGE.0, LARGE.1).text();
    assert!(text.contains("parsed/rebuilt response"), "{text}");
    assert!(
        text.contains("physical origin response unavailable"),
        "{text}"
    );
}

#[test]
fn u_switches_between_real_sent_and_original_diff_models() {
    let engine = Engine::default();
    let mut sent = flow(1, BASE, 200, JSON, None);
    sent.request.headers = std::iter::once(("Host", "sent.example")).collect();
    let mut original = sent.clone();
    original.request.headers = std::iter::once(("Host", "original.example")).collect();
    let other = flow(2, BASE, 200, JSON, None);
    let mut sent_reply = reply(&sent, &other);
    sent_reply["request_form"] = json!("sent");
    sent_reply["a_edited"] = json!(true);
    sent_reply["b_edited"] = json!(false);
    sent_reply["a_request_representation"] = json!("physical_upstream");
    sent_reply["b_request_representation"] = json!("client_received");
    sent_reply["request_note"] = json!("requests use the physical upstream request");
    let mut original_reply = reply(&original, &other);
    original_reply["request_form"] = json!("original");
    original_reply["a_request_representation"] = json!("client_received");
    original_reply["b_request_representation"] = json!("client_received");
    original_reply["request_note"] = json!("client-received requests");
    *engine.diff.lock().expect("lock") = Some(sent_reply);
    *engine.original_diff.lock().expect("lock") = Some(original_reply);
    let (mut sim, _feed) = app_with(&engine, None);
    mark_first(&mut sim);
    sim.key(Key::char('d'));
    let screen = sim.screen(LARGE.0, LARGE.1);
    assert!(screen.contains("sent.example"));
    assert!(screen.contains("mixed request forms"));
    sim.key(Key::char('u'));
    let screen = sim.screen(LARGE.0, LARGE.1);
    assert!(screen.contains("original.example"), "{}", screen.text());
    assert!(screen.contains("client-received requests"));
    assert!(screen.contains("client requests"));
    assert_snapshot("diff_edited_flow_original", &screen);
    let small = sim.screen(SMALL.0, SMALL.1);
    assert!(small.contains("client requests"), "{}", small.text());
    assert!(small.contains("u request form"), "{}", small.text());
    assert_snapshot("diff_edited_flow_original_80x24", &small);
    sim.key(Key::char('u'));
    assert!(sim.screen(LARGE.0, LARGE.1).contains("sent.example"));
    let calls = engine.diffs();
    assert_eq!(calls.len(), 2);
    assert_eq!(calls[0].args["original"], false);
    assert_eq!(calls[1].args["original"], true);
}

#[test]
fn a_diff_with_no_sent_forms_labels_the_client_requests() {
    let engine = Engine::default();
    let a = flow(1, BASE, 200, JSON, None);
    let b = flow(2, BASE, 200, JSON, None);
    let mut value = reply(&a, &b);
    value["request_form"] = json!("sent");
    value["a_edited"] = json!(false);
    value["b_edited"] = json!(false);
    *engine.diff.lock().expect("lock") = Some(value);
    let (mut sim, _feed) = app_with(&engine, None);
    mark_first(&mut sim);
    sim.key(Key::char('d'));
    let screen = sim.screen(LARGE.0, LARGE.1);
    assert!(screen.contains("client requests"), "{}", screen.text());
    assert!(!screen.contains("sent requests"));
}
