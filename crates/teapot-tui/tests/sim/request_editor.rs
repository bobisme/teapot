//! Request editor: edit, send, see the response, diff; refusals; the scope
//! dialog; the stop key; identical bytes to the CLI.
//!
//! Two kinds of test. A fake engine (answers by command name, records every
//! call) checks what the editor sends and shows. A real engine in this
//! process, with its proxy and control socket, sends to the testbed or to a
//! recording origin on loopback, so the acceptance criteria are checked at
//! the peer: the testbed's orders API answers `500` for `qty` `-1`, an edited
//! `Host` out of scope reaches no peer, "yes" in the scope dialog adds the
//! host and the request arrives, and the editor's send and the CLI's
//! `flows replay --request -` arrive as the same bytes.
//!
//! Owner: bn-14o.

use std::collections::BTreeMap;
use std::io::{Read as _, Write as _};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::Path;
use std::sync::{Arc, Mutex, mpsc};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use teapot_api::commands::flows::FlowRow;
use teapot_api::commands::flows_replay::resolve_input;
use teapot_api::registry::{
    ClientKind, CollectItems, CommandError, Confirmation, Envelope, ItemSink,
};
use teapot_api::socket::client::{ClientConfig, Connection};
use teapot_api::socket::protocol::Hello;
use teapot_core::dirs::Env;
use teapot_engine::engine::{self, EngineError, EngineOptions, Started, Stopped};
use teapot_store::project::ProjectDir;
use teapot_testbed::server::Testbed;
use teapot_tui::app::App;
use teapot_tui::app::client::{Call, CommandClient, SharedClient, SocketClient};
use teapot_tui::bridge::{Bridge, Feed};
use teapot_tui::overlays::request_editor::{self, send_call};
use teapot_tui::render_backend::{Event, Key, KeyCode, LogBuffer, Simulator};

use super::support::{LARGE, SMALL, assert_snapshot, done, long_scope_refusal};
use teapot_test_support::sock::bounded_within;

/// Hang guard for every wait: never a performance bound.
const HANG: Duration = Duration::from_secs(60);

const fn ctrl(c: char) -> Key {
    Key::ctrl(c)
}

fn top(sim: &Simulator<App>) -> Option<&'static str> {
    sim.model().overlays().top()
}

// ---- a fake engine -----------------------------------------------------------

/// Answers `flows.show` from a map, `flows.replay` from a queue, everything
/// else with an empty success; records every call.
#[derive(Debug, Clone, Default)]
struct Fake {
    calls: Arc<Mutex<Vec<Call>>>,
    flows: Arc<Mutex<BTreeMap<u64, Value>>>,
    replays: Arc<Mutex<Vec<Result<Value, CommandError>>>>,
}

impl Fake {
    fn handle(&self) -> SharedClient {
        SharedClient::new(self.clone())
    }

    fn flow(&self, id: u64, detail: Value) {
        self.flows.lock().expect("lock").insert(id, detail);
    }

    fn replay(&self, reply: Result<Value, CommandError>) {
        self.replays.lock().expect("lock").push(reply);
    }

    fn calls(&self, command: &str) -> Vec<Call> {
        self.calls
            .lock()
            .expect("lock")
            .iter()
            .filter(|c| c.command == command)
            .cloned()
            .collect()
    }
}

impl CommandClient for Fake {
    fn invoke(
        &mut self,
        call: &Call,
        _items: &mut (dyn ItemSink + Send),
    ) -> Result<Envelope, CommandError> {
        self.calls.lock().expect("lock").push(call.clone());
        let value = match call.command.as_str() {
            "flows.show" => {
                let id: u64 = call.args["flow"]
                    .as_str()
                    .and_then(|s| s.parse().ok())
                    .expect("a flow id");
                self.flows
                    .lock()
                    .expect("lock")
                    .get(&id)
                    .cloned()
                    .ok_or_else(|| CommandError::usage("unknown-flow", "no such flow"))?
            }
            "flows.replay" => {
                let mut replays = self.replays.lock().expect("lock");
                assert!(!replays.is_empty(), "an unexpected send");
                replays.remove(0)?
            }
            _ => json!({}),
        };
        Ok(Envelope { value, ..done() })
    }
}

fn row(id: u64) -> FlowRow {
    serde_json::from_value(json!({
        "id": id, "state": "complete", "started_at": "2026-11-20T10:00:00Z",
        "websocket": false, "method": "POST", "scheme": "http", "host": "shop.example.test",
        "port": 80, "path": "/v1/orders", "status": 200, "size": "41b",
        "length": 41, "type": "json", "time": "8ms", "time_ms": 8,
    }))
    .expect("a flow row")
}

const ORDER: &str = r#"{"items":[{"sku":"tea","qty":1}]}"#;

fn body_info(len: usize) -> Value {
    json!({
        "kind": "json", "content_type": "application/json", "captured": len, "observed": len,
        "shown": len, "capture": "complete", "decoding": "as-stored", "whole": true,
        "binary": false, "omitted": null, "rest": null,
    })
}

/// A `flows show` reply: a POST of `request_body` answered `status` with
/// `response_body`.
fn detail(id: u64, head: &str, request_body: &str, status: u16, response_body: &str) -> Value {
    json!({
        "id": id, "state": "complete", "origin": "proxy", "provenance": "relayed",
        "method": "POST", "url": "http://shop.example.test/v1/orders", "status": status,
        "reason": "OK", "refused": null, "started_at": "2026-11-20T10:00:00Z",
        "time_ms": 8, "error": null, "tags": [], "websocket_messages": null,
        "request_head": head,
        "request_body": request_body,
        "request_body_info": body_info(request_body.len()),
        "response_head": format!("HTTP/1.1 {status} X\nContent-Type: application/json\nContent-Length: {}", response_body.len()),
        "response_representation": "physical_upstream",
        "response_body": response_body,
        "response_body_info": body_info(response_body.len()),
    })
}

const HEAD: &str = "POST /v1/orders HTTP/1.1\nHost: shop.example.test\nContent-Type: application/json\nContent-Length: 34";

fn replayed(id: u64, status: u16) -> Value {
    json!({
        "id": id, "parent": 1, "status": status, "length": 120, "time_ms": 9,
        "diff": {"status": "changed", "body_similarity": 0.25, "identical": false},
        "dry_run": false, "destination": "http://shop.example.test:80", "notes": [],
        "flows": [], "ended_by": null, "plan": null, "text": "",
        "session": {"name": null, "source": "none"}, "withheld": null,
    })
}

/// The app on the fake with flow 1 selected.
fn fake_app(fake: &Fake) -> (Simulator<App>, Feed) {
    fake.flow(1, detail(1, HEAD, ORDER, 200, r#"{"order":7}"#));
    let (bridge, feed) = Bridge::new(100);
    let app = App::new(LogBuffer::default())
        .with_bridge(bridge)
        .with_client(fake.handle());
    let mut sim = Simulator::new(app);
    feed.commit(vec![row(1)]);
    sim.event(&Event::Dirty);
    assert_eq!(sim.model().selected_flow(), Some(1));
    (sim, feed)
}

/// Moves the cursor to the `qty` value on the last line and makes it `-1`.
fn edit_qty(sim: &mut Simulator<App>) {
    for _ in 0..10 {
        sim.key(Key::new(KeyCode::Down));
    }
    sim.key(Key::new(KeyCode::End));
    for _ in 0..3 {
        sim.key(Key::new(KeyCode::Left));
    }
    sim.key(Key::new(KeyCode::Backspace));
    sim.type_text("-1");
}

#[test]
fn e_opens_the_request_as_text_and_the_footer_says_what_a_send_costs() {
    let fake = Fake::default();
    let (mut sim, _feed) = fake_app(&fake);
    sim.key(Key::char('e'));
    assert_eq!(top(&sim), Some("editor"));
    let shows = fake.calls("flows.show");
    let last = shows.last().expect("the editor read the flow");
    assert_eq!(
        last.args["max_body"],
        1024 * 1024,
        "as much as flows show gives"
    );
    assert_eq!(
        request_editor::open_text().as_deref(),
        Some(format!("{HEAD}\n\n{ORDER}").as_str())
    );
    let screen = sim.screen(SMALL.0, SMALL.1);
    assert!(screen.contains("send (1 unit)"), "{}", screen.text());
    assert_snapshot("request_editor_80x24", &screen);
    assert_snapshot("request_editor_160x48", &sim.screen(LARGE.0, LARGE.1));
    sim.key(Key::new(KeyCode::Esc));
    assert_eq!(top(&sim), None);
}

/// bn-uhe4: while the editor owns the keys the footer shows only what still
/// works (stop, Esc), never `q quit`; `q` is typed into the request; closing
/// the editor brings the view's keys back.
#[test]
fn the_editor_hides_the_global_keys_and_q_is_typed_not_quit() {
    let fake = Fake::default();
    let (mut sim, _feed) = fake_app(&fake);
    let footer = |sim: &mut Simulator<App>| sim.screen(SMALL.0, SMALL.1).row(SMALL.1 - 1);
    assert!(footer(&mut sim).contains("q quit"));
    sim.key(Key::char('e'));
    assert_eq!(top(&sim), Some("editor"));
    let line = footer(&mut sim);
    assert_eq!(line.trim_end(), " Ctrl+x stop  Esc close");
    sim.key(Key::new(KeyCode::Home));
    sim.key(Key::char('q'));
    assert!(sim.is_running(), "q did not quit");
    assert_eq!(top(&sim), Some("editor"));
    assert!(
        request_editor::open_text().is_some_and(|t| t.starts_with("qPOST ")),
        "{:?}",
        request_editor::open_text()
    );
    let screen = sim.screen(SMALL.0, SMALL.1);
    assert!(!screen.contains("q quit"), "{}", screen.text());
    sim.key(Key::new(KeyCode::Esc));
    assert_eq!(top(&sim), None);
    assert!(
        footer(&mut sim).contains("q quit"),
        "the view's keys are back"
    );
}

/// bn-2u5o: an intercept-edited flow opens as the request that was sent
/// upstream (qty -1, the one that got the 500), and says so.
#[test]
fn an_edited_flow_opens_as_sent_upstream_and_says_so() {
    let fake = Fake::default();
    let (mut sim, _feed) = fake_app(&fake);
    let sent = ORDER.replace("\"qty\":1", "\"qty\":-1");
    let mut edited = detail(1, HEAD, ORDER, 500, "boom");
    edited["tags"] = json!(["edited-content", "intercept-edited"]);
    edited["request_sent_representation"] = json!("logical_checked");
    edited["request_sent_body"] = json!(sent);
    edited["request_sent_body_info"] = body_info(sent.len());
    fake.flow(1, edited);
    sim.key(Key::char('e'));
    assert_eq!(top(&sim), Some("editor"));
    assert_eq!(
        request_editor::open_text().as_deref(),
        Some(format!("{HEAD}\n\n{sent}").as_str())
    );
    let screen = sim.screen(LARGE.0, LARGE.1);
    assert!(
        screen.contains("Opened the logical checked request; physical upstream form unavailable"),
        "{}",
        screen.text()
    );
    assert_snapshot("request_editor_edited_flow_160x48", &screen);
}

#[test]
fn a_send_carries_the_edited_text_and_the_response_and_diff_follow() {
    let fake = Fake::default();
    let (mut sim, _feed) = fake_app(&fake);
    fake.flow(
        2,
        detail(
            2,
            HEAD,
            ORDER,
            500,
            "java.lang.IllegalStateException: quantity -1",
        ),
    );
    fake.replay(Ok(replayed(2, 500)));
    sim.key(Key::char('e'));
    edit_qty(&mut sim);
    sim.key(ctrl('s'));
    let sends = fake.calls("flows.replay");
    assert_eq!(sends.len(), 1);
    let edited = format!("{HEAD}\n\n{}", ORDER.replace("\"qty\":1", "\"qty\":-1"));
    assert_eq!(sends[0], send_call(1, &edited));
    assert_eq!(sends[0].args["flow"], "1");
    let screen = sim.screen(LARGE.0, LARGE.1);
    let text = screen.text();
    assert!(text.contains("Sent as #2 · 500"), "{text}");
    assert!(text.contains("body similarity 0.25"), "{text}");
    assert!(
        text.contains("IllegalStateException"),
        "the response: {text}"
    );
    assert_snapshot("request_editor_sent_160x48", &screen);
    sim.key(ctrl('d'));
    assert_eq!(top(&sim), Some("diff"));
    let diffs = fake.calls("flows.diff");
    assert_eq!(diffs.len(), 2);
    assert_eq!(
        (&diffs[0].args["a"], &diffs[0].args["b"]),
        (&json!("1"), &json!("2"))
    );
    // Back in the editor, the history holds the send; Ctrl+R puts the
    // original back.
    sim.key(Key::new(KeyCode::Esc));
    assert_eq!(top(&sim), Some("editor"));
    sim.key(ctrl('r'));
    assert_eq!(
        request_editor::open_text().as_deref(),
        Some(format!("{HEAD}\n\n{ORDER}").as_str())
    );
    sim.key(ctrl('p'));
    assert_eq!(
        request_editor::open_text().as_deref(),
        Some(edited.as_str())
    );
}

/// bn-2fu7: a send keeps the cursor; the focused pane says so in words, and
/// Ctrl+o back to the request finds the cursor where it was.
#[test]
fn a_send_keeps_the_cursor_and_the_focus_is_said_in_words() {
    let fake = Fake::default();
    let (mut sim, _feed) = fake_app(&fake);
    fake.flow(2, detail(2, HEAD, ORDER, 500, "boom"));
    fake.replay(Ok(replayed(2, 500)));
    sim.key(Key::char('e'));
    edit_qty(&mut sim);
    let cursor = request_editor::open_cursor().expect("open");
    assert_ne!(cursor, (0, 0));
    sim.key(ctrl('s'));
    assert_eq!(request_editor::open_cursor(), Some(cursor), "a send");
    let text = sim.screen(LARGE.0, LARGE.1).text();
    assert!(text.contains("typing · session"), "{text}");
    assert!(!text.contains("▶ Response"), "{text}");

    // Ctrl+o: the keys go to the response, and the screen says so.
    sim.key(ctrl('o'));
    let text = sim.screen(LARGE.0, LARGE.1).text();
    assert!(text.contains("▶ Response of #2"), "{text}");
    assert!(text.contains("reading · session"), "{text}");
    let before = request_editor::open_text();
    sim.type_text("zz");
    assert_eq!(request_editor::open_text(), before, "typing is not an edit");

    // Back: the same cursor, and typing edits again.
    sim.key(ctrl('o'));
    assert_eq!(request_editor::open_cursor(), Some(cursor));
    let text = sim.screen(LARGE.0, LARGE.1).text();
    assert!(text.contains("typing · session"), "{text}");
    sim.type_text("7");
    assert_ne!(request_editor::open_text(), before);
}

/// bn-1k0b: at 80 columns the footer shows whole keys, lower-priority ones
/// dropped first, never one cut in the middle.
#[test]
fn the_editor_footer_drops_whole_keys_and_keeps_send_session_and_close() {
    let fake = Fake::default();
    let (mut sim, _feed) = fake_app(&fake);
    sim.key(Key::char('e'));
    let screen = sim.screen(80, 24);
    let text = screen.text();
    let footer = text
        .lines()
        .find(|l| l.contains("Ctrl+s send"))
        .expect("a footer");
    for kept in ["Ctrl+s send (1 unit)", "Ctrl+t session", "Esc close"] {
        assert!(footer.contains(kept), "{footer}");
    }
    assert!(!footer.contains("Ctrl+n"), "{footer}");
}

fn sent_advice(count: &str) -> teapot_api::registry::Advice {
    teapot_api::registry::Advice::new(
        teapot_api::registry::AdviceLevel::Info,
        teapot_api::registry::REQUESTS_SENT,
        count,
    )
}

fn scope_refusal(advice: Option<&str>) -> CommandError {
    let error = CommandError::refused(
        "out-of-scope",
        "evil.test (the Host header) is out of scope, so the request was not sent.",
    )
    .with_fix("teapot scope add evil.test");
    match advice {
        Some(count) => error.with_advice(sent_advice(count)),
        None => error,
    }
}

/// bn-e3up: a refusal that says helper requests were written, or says
/// nothing, only adds the host: the editor's send is not repeated.
#[test]
fn a_refusal_without_a_zero_count_only_adds_the_host_in_the_editor() {
    for advice in [None, Some("1"), Some("3")] {
        let fake = Fake::default();
        let (mut sim, _feed) = fake_app(&fake);
        fake.replay(Err(scope_refusal(advice)));
        sim.key(Key::char('e'));
        sim.key(ctrl('s'));
        assert_eq!(top(&sim), Some("scope"), "{advice:?}");
        let text = sim.screen(LARGE.0, LARGE.1).text();
        assert!(
            text.contains("Add evil.test to scope? It is not sent again"),
            "{advice:?}: {text}"
        );
        assert!(!text.contains("and send?"), "{advice:?}: {text}");
        sim.key(Key::new(KeyCode::Enter));
        assert_eq!(fake.calls("scope.add").len(), 1, "{advice:?}");
        assert_eq!(
            fake.calls("flows.replay").len(),
            1,
            "{advice:?}: the send is not repeated"
        );
    }
}

/// bn-e3up: the yes of an editor's scope dialog sends what that editor
/// asked about, whatever editor is open when it is answered. Editor A is
/// refused (its dialog stays open), B opens above and is refused too, and is
/// closed; the answer to A's dialog sends A's request, once, and never B's.
#[test]
fn a_scope_dialogs_yes_sends_the_request_of_the_editor_that_asked() {
    let fake = Fake::default();
    let (mut sim, feed) = fake_app(&fake);
    fake.flow(2, detail(2, HEAD, ORDER, 200, r#"{"order":8}"#));
    feed.commit(vec![row(1), row(2)]);
    sim.event(&Event::Dirty);
    sim.send(teapot_tui::app::Msg::Action("flows.up"));
    assert_eq!(sim.model().selected_flow(), Some(1));

    // A: flow 1, refused; its dialog is open.
    fake.replay(Err(scope_refusal(Some("0"))));
    sim.key(Key::char('e'));
    sim.key(ctrl('s'));
    assert_eq!(top(&sim), Some("scope"));
    // B: flow 2 opens above it and is refused; its dialog is declined and
    // the editor closed.
    sim.send(teapot_tui::app::Msg::Action("flows.down"));
    assert_eq!(sim.model().selected_flow(), Some(2));
    sim.send(teapot_tui::app::Msg::Action("editor.open"));
    fake.replay(Err(scope_refusal(Some("0"))));
    sim.key(ctrl('s'));
    assert_eq!(top(&sim), Some("scope"));
    sim.key(Key::new(KeyCode::Esc));
    assert_eq!(top(&sim), Some("editor"));
    sim.key(Key::new(KeyCode::Esc));
    assert_eq!(top(&sim), Some("scope"), "A's dialog again");
    assert_eq!(fake.calls("flows.replay").len(), 2);

    // The yes: A's request goes, with A's flow.
    fake.replay(Ok(replayed(3, 200)));
    sim.key(Key::new(KeyCode::Enter));
    let replays = fake.calls("flows.replay");
    assert_eq!(replays.len(), 3, "{replays:#?}");
    assert_eq!(replays[2].args["flow"], "1", "{replays:#?}");
    assert_eq!(replays[2].args["request"], replays[0].args["request"]);
}

#[test]
fn an_out_of_scope_refusal_opens_the_scope_dialog_and_escape_sends_nothing() {
    let fake = Fake::default();
    let (mut sim, _feed) = fake_app(&fake);
    fake.replay(Err(CommandError::refused(
        "out-of-scope",
        "teapot sends its own requests, and requests it changed, only to hosts in scope; evil.test (the Host header) is out of scope, so the request to http://shop.example.test:80 was not sent.",
    )
    .with_fix("teapot scope add evil.test")
    .with_advice(sent_advice("0"))));
    sim.key(Key::char('e'));
    sim.key(ctrl('s'));
    assert_eq!(top(&sim), Some("scope"));
    let text = sim.screen(LARGE.0, LARGE.1).text();
    assert!(text.contains("Add evil.test to scope and send?"), "{text}");
    assert!(
        text.contains("Not sent (out-of-scope, exit 4)"),
        "the refusal is shown too: {text}"
    );
    sim.key(Key::new(KeyCode::Esc));
    assert_eq!(top(&sim), Some("editor"));
    for (size, snapshot) in [
        (SMALL, "request_editor_refused_80x24"),
        (LARGE, "request_editor_refused_160x48"),
    ] {
        let screen = sim.screen(size.0, size.1);
        let text = screen.text();
        assert!(text.contains("sent."), "{text}");
        assert!(text.contains("Fix: teapot scope add evil.test"), "{text}");
        assert_snapshot(snapshot, &screen);
    }
    assert_eq!(fake.calls("scope.add"), []);
    assert_eq!(fake.calls("flows.replay").len(), 1, "nothing more was sent");
    // Once the editor has a key again the refused text is dropped: the
    // action only the dialog's yes delivers does nothing now.
    sim.key(Key::new(KeyCode::Right));
    sim.send(teapot_tui::app::Msg::Action(request_editor::SEND_CONFIRMED));
    assert_eq!(fake.calls("flows.replay").len(), 1);
}

#[test]
fn a_long_scope_fix_wraps_in_the_request_editor() {
    let fake = Fake::default();
    let (mut sim, _feed) = fake_app(&fake);
    fake.replay(Err(long_scope_refusal()));
    sim.key(Key::char('e'));
    sim.key(ctrl('s'));
    assert_eq!(top(&sim), Some("editor"));
    let screen = sim.screen(SMALL.0, SMALL.1);
    assert!(
        screen.contains("Fix: teapot scope add"),
        "{}",
        screen.text()
    );
    assert!(
        screen.contains("--path '/v1/orders/*'"),
        "{}",
        screen.text()
    );
    assert_snapshot("request_editor_long_fix_80x24", &screen);
}

#[test]
fn other_refusals_and_an_unknown_outcome_are_shown_inline_with_their_fix_and_not_retried() {
    let fake = Fake::default();
    let (mut sim, _feed) = fake_app(&fake);
    fake.replay(Err(CommandError::refused(
        "ceiling-reached",
        "the pass's requests ceiling is spent (100 of 100)",
    )
    .with_fix("teapot pass status")));
    fake.replay(Err(CommandError::system(
        "outcome-unknown",
        "flow 2: the request was written but no complete response came; it was not sent again",
    )
    .with_fix("teapot flows show 2")));
    sim.key(Key::char('e'));
    sim.key(ctrl('s'));
    assert_eq!(top(&sim), Some("editor"), "no dialog for a pass refusal");
    let text = sim.screen(LARGE.0, LARGE.1).text();
    assert!(
        text.contains("Not sent (ceiling-reached, exit 4)"),
        "{text}"
    );
    assert!(text.contains("Fix: teapot pass status"), "{text}");
    sim.key(ctrl('s'));
    let text = sim.screen(LARGE.0, LARGE.1).text();
    assert!(text.contains("outcome-unknown, exit 2"), "{text}");
    assert!(text.contains("flow 2: the request was written"), "{text}");
    assert_eq!(
        fake.calls("flows.replay").len(),
        2,
        "one call per key press"
    );
}

/// bn-2zg9: a send refused because a challenge switched the host to the
/// impersonate backend offers the clear of that override from the editor;
/// yes clears the host and does not send the request again.
#[test]
fn a_backend_refusal_in_the_editor_offers_the_override_clear_and_sends_nothing_again() {
    let fake = Fake::default();
    let (mut sim, _feed) = fake_app(&fake);
    fake.replay(Err(CommandError::refused(
        "backend-refused",
        "the impersonate backend refused the request to shop.example.test: a request body; nothing was sent",
    )
    .with_fix("teapot upstream override clear shop.example.test")));
    sim.key(Key::char('e'));
    sim.key(ctrl('s'));
    assert_eq!(top(&sim), Some("confirm"));
    let text = sim.screen(LARGE.0, LARGE.1).text();
    assert!(text.contains("Clear the override?"), "{text}");
    sim.key(Key::char('y'));
    let clears = fake.calls("upstream.override.clear");
    assert_eq!(clears.len(), 1, "{clears:#?}");
    assert_eq!(clears[0].args, json!({ "host": "shop.example.test" }));
    assert_eq!(fake.calls("flows.replay").len(), 1, "not sent again");
    assert_eq!(top(&sim), Some("editor"));
}

#[test]
fn the_stop_key_works_while_the_editor_is_open() {
    let fake = Fake::default();
    let (mut sim, _feed) = fake_app(&fake);
    sim.key(Key::char('e'));
    sim.key(ctrl('x'));
    assert_eq!(fake.calls("stop").len(), 1);
    assert_eq!(top(&sim), Some("editor"), "the editor stays open");
}

#[test]
fn f1_shows_the_editors_keys() {
    let fake = Fake::default();
    let (mut sim, _feed) = fake_app(&fake);
    sim.key(Key::char('e'));
    sim.key(Key::new(KeyCode::F(1)));
    assert_eq!(top(&sim), Some("help"));
    let screen = sim.screen(SMALL.0, SMALL.1);
    assert!(screen.contains("Ctrl+s"), "{}", screen.text());
    assert!(
        screen.contains("flows replay <id> --request -"),
        "{}",
        screen.text()
    );
    assert_snapshot("help_editor_80x24", &screen);
}

#[test]
fn captured_control_characters_are_shown_escaped_and_a_binary_body_is_not_edited() {
    let fake = Fake::default();
    let (mut sim, _feed) = fake_app(&fake);
    fake.flow(
        1,
        detail(
            1,
            "POST /v1/orders HTTP/1.1\nX-Evil: \u{1b}]0;owned\u{7}\nHost: shop.example.test",
            ORDER,
            200,
            "{}",
        ),
    );
    sim.key(Key::char('e'));
    let screen = sim.screen(LARGE.0, LARGE.1);
    let text = screen.text();
    assert!(text.contains("X-Evil: \\x1b]0;owned\\x07"), "{text}");
    assert!(!text.contains('\u{1b}'));
    sim.key(Key::new(KeyCode::Esc));

    let mut binary = detail(1, HEAD, "", 200, "{}");
    binary["request_body"] = Value::Null;
    binary["request_body_info"]["binary"] = json!(true);
    fake.flow(1, binary);
    sim.key(Key::char('e'));
    let text = sim.screen(LARGE.0, LARGE.1).text();
    assert!(
        text.contains("Cannot edit: flow 1's request body is binary"),
        "{text}"
    );
    sim.key(ctrl('s'));
    assert_eq!(fake.calls("flows.replay"), []);
}

// ---- a real engine -----------------------------------------------------------

struct Running {
    started: Started,
    thread: Option<JoinHandle<Result<Stopped, EngineError>>>,
}

impl Running {
    /// An engine whose config is `config` (plus an ephemeral port).
    fn start(root: &Path, config: &str) -> Self {
        let project = root.join("p");
        std::fs::create_dir_all(project.join(".teapot")).expect("project dir");
        std::fs::create_dir_all(root.join("run")).expect("run dir");
        std::fs::write(
            project.join(".teapot/config.toml"),
            format!("[proxy]\nport = 0\nworkers = 2\n{config}"),
        )
        .expect("config");
        let env = Env::new()
            .with("XDG_RUNTIME_DIR", root.join("run"))
            .with("XDG_DATA_HOME", root.join("data"))
            .with("XDG_STATE_HOME", root.join("state"));
        let mut options = EngineOptions::new(ProjectDir::new(&project), env);
        options.handle_signals = false;
        options.log = None;
        let (tx, rx) = mpsc::channel();
        let thread = thread::spawn(move || {
            engine::run(options, |started| {
                tx.send(started.clone()).expect("send started");
            })
        });
        let started = rx.recv_timeout(HANG).expect("the engine started");
        Self {
            started,
            thread: Some(thread),
        }
    }

    fn connect(&self, kind: ClientKind) -> Connection {
        Connection::connect(
            &self.started.control_socket,
            &Hello::new(kind, Some(self.started.project_id.to_string())),
            &ClientConfig::default(),
        )
        .expect("control socket")
    }

    /// POSTs an order to `origin` through the proxy.
    fn post(&self, origin: SocketAddr, body: &str) {
        let mut stream = bounded_within(
            TcpStream::connect(self.started.listener).expect("connect"),
            HANG,
        );
        write!(
            stream,
            "POST http://{origin}/v1/orders HTTP/1.1\r\nhost: {origin}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
            body.len()
        )
        .expect("write");
        let mut reply = Vec::new();
        stream.read_to_end(&mut reply).expect("read");
    }

    fn rows(&self) -> Vec<FlowRow> {
        let mut cli = self.connect(ClientKind::Cli);
        let listed = cli
            .call(
                "flows.list",
                &json!({}),
                Confirmation::None,
                &mut CollectItems::default(),
            )
            .expect("flows list");
        serde_json::from_value(listed.value).expect("rows")
    }

    /// Waits until the store has a finished flow; its row.
    fn stored(&self) -> FlowRow {
        let began = Instant::now();
        loop {
            if let Some(row) = self.rows().into_iter().find(|r| r.state == "complete") {
                return row;
            }
            assert!(began.elapsed() < HANG, "no finished flow");
            thread::sleep(Duration::from_millis(20));
        }
    }

    /// The TUI on this engine, with the store holding `row` selected.
    fn tui(&self, row: FlowRow) -> (Simulator<App>, Feed) {
        let (bridge, feed) = Bridge::new(100);
        let client = SharedClient::new(SocketClient::new(self.connect(ClientKind::Tui)));
        let mut sim = Simulator::new(
            App::new(LogBuffer::default())
                .with_bridge(bridge)
                .with_client(client),
        );
        let id = row.id;
        feed.commit(vec![row]);
        sim.event(&Event::Dirty);
        assert_eq!(sim.model().selected_flow(), Some(id));
        (sim, feed)
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        self.started.shutdown.request();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// Connections the testbed has accepted.
fn connections(testbed: &Testbed) -> usize {
    testbed.recorder().connections().len()
}

/// Puts the cursor at the end of the `Host` line (line 1) and makes it
/// `Host: <host>`.
fn edit_host(sim: &mut Simulator<App>, host: &str) {
    sim.key(Key::new(KeyCode::Down));
    sim.key(Key::new(KeyCode::End));
    sim.key(Key::ctrl('k'));
    sim.key(Key::new(KeyCode::Home));
    sim.key(Key::ctrl('k'));
    sim.type_text(&format!("Host: {host}"));
}

#[test]
fn qty_minus_one_is_sent_to_the_testbed_its_500_shown_and_the_diff_opens() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let testbed = Testbed::start().expect("testbed");
    let origin = testbed.http_addr();
    let engine = Running::start(tmp.path(), "\n[[scope]]\nhost = \"127.0.0.1\"\n");
    engine.post(origin, ORDER);
    let row = engine.stored();
    assert_eq!(row.status, Some(200));
    let (mut sim, _feed) = engine.tui(row);
    sim.key(Key::char('e'));
    let text = request_editor::open_text().expect("the editor is open");
    assert!(text.ends_with(ORDER), "{text}");
    edit_qty(&mut sim);
    sim.key(ctrl('s'));
    let screen = sim.screen(LARGE.0, LARGE.1).text();
    assert!(screen.contains("Sent as #2 · 500"), "{screen}");
    assert!(screen.contains("vs #1: status changed"), "{screen}");
    assert!(
        screen.contains("quantity -1 below zero for items[0]"),
        "the testbed's stack trace in the response split: {screen}"
    );
    sim.key(ctrl('d'));
    assert_eq!(top(&sim), Some("diff"));
    let screen = sim.screen(LARGE.0, LARGE.1).text();
    assert!(screen.contains("Diff #1 and #2"), "{screen}");
    assert!(!screen.contains("Not compared"), "{screen}");
    let new = engine
        .rows()
        .into_iter()
        .find(|r| r.id == 2)
        .expect("flow 2");
    assert_eq!(new.status, Some(500));
    assert_eq!(new.parent, Some(1));
    drop(sim);
    drop(engine);
    testbed.shutdown();
}

#[test]
fn an_edited_host_out_of_scope_is_refused_and_reaches_no_peer() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let testbed = Testbed::start().expect("testbed");
    let origin = testbed.http_addr();
    let engine = Running::start(tmp.path(), "\n[[scope]]\nhost = \"127.0.0.1\"\n");
    engine.post(origin, ORDER);
    let row = engine.stored();
    let before = connections(&testbed);
    let (mut sim, _feed) = engine.tui(row);
    sim.key(Key::char('e'));
    edit_host(&mut sim, teapot_testbed::endpoints::orders::OTHER_HOST);
    assert!(
        request_editor::open_text().is_some_and(|t| t.contains("\nHost: other.testbed.test\n")),
        "{:?}",
        request_editor::open_text()
    );
    // The captured target is absolute-form (`POST http://127.0.0.1:N/...`),
    // so a Host that names another host disagrees with it: refused.
    sim.key(ctrl('s'));
    assert_eq!(top(&sim), Some("editor"));
    let screen = sim.screen(LARGE.0, LARGE.1).text();
    assert!(
        screen.contains("Not sent (host-disagrees, exit 4)"),
        "{screen}"
    );
    assert_eq!(
        connections(&testbed),
        before,
        "no connection reached the peer"
    );

    // The target names it too: the host is out of scope, and the refusal is
    // the scope dialog.
    sim.key(Key::new(KeyCode::Up));
    sim.key(Key::new(KeyCode::Home));
    sim.key(Key::ctrl('k'));
    sim.type_text(&format!(
        "POST http://{}:{}/v1/orders HTTP/1.1",
        teapot_testbed::endpoints::orders::OTHER_HOST,
        origin.port()
    ));
    sim.key(ctrl('s'));
    assert_eq!(
        top(&sim),
        Some("scope"),
        "{}",
        sim.screen(LARGE.0, LARGE.1).text()
    );
    let screen = sim.screen(LARGE.0, LARGE.1).text();
    assert!(
        screen.contains("Add other.testbed.test to scope and send?"),
        "{screen}"
    );
    assert!(
        screen.contains("Not sent (out-of-scope, exit 4)"),
        "{screen}"
    );
    sim.key(Key::new(KeyCode::Esc));
    assert_eq!(top(&sim), Some("editor"));
    assert_eq!(
        connections(&testbed),
        before,
        "no connection reached the peer"
    );
    assert_eq!(engine.rows().len(), 1, "no new flow");
    let config = std::fs::read_to_string(tmp.path().join("p/.teapot/config.toml")).expect("config");
    assert!(
        !config.contains("other.testbed.test"),
        "nothing added: {config}"
    );
    drop(sim);
    drop(engine);
    testbed.shutdown();
}

#[test]
fn a_refused_send_with_yes_in_the_scope_dialog_adds_the_host_and_reaches_the_peer() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let testbed = Testbed::start().expect("testbed");
    let origin = testbed.http_addr();
    // An empty scope: the capture is relayed, the send refused.
    let engine = Running::start(tmp.path(), "");
    engine.post(origin, ORDER);
    let row = engine.stored();
    let before = connections(&testbed);
    let (mut sim, _feed) = engine.tui(row);
    sim.key(Key::char('e'));
    sim.key(ctrl('s'));
    assert_eq!(top(&sim), Some("scope"));
    let screen = sim.screen(LARGE.0, LARGE.1).text();
    assert!(
        screen.contains("Add 127.0.0.1 to scope and send?"),
        "{screen}"
    );
    assert_eq!(connections(&testbed), before, "refused before dialling");
    sim.key(Key::new(KeyCode::Enter));
    assert_eq!(top(&sim), Some("editor"));
    let screen = sim.screen(LARGE.0, LARGE.1).text();
    assert!(screen.contains("Sent as #2 · 200"), "{screen}");
    assert_eq!(
        connections(&testbed),
        before + 1,
        "the request reached the peer"
    );
    let rows = engine.rows();
    assert!(
        rows.iter().any(|r| r.id == 2 && r.parent == Some(1)),
        "{rows:?}"
    );
    let config = std::fs::read_to_string(tmp.path().join("p/.teapot/config.toml")).expect("config");
    assert!(config.contains("127.0.0.1"), "scope add saved it: {config}");
    drop(sim);
    drop(engine);
    testbed.shutdown();
}

/// An origin on loopback that records every request's bytes (head and
/// `Content-Length` body) and answers `200` with a small JSON body.
/// Every request an origin received, in order.
type Seen = Arc<Mutex<Vec<Vec<u8>>>>;

fn recording_origin(count: usize) -> (SocketAddr, Seen, JoinHandle<()>) {
    recording_origin_on("127.0.0.1", count)
}

/// [`recording_origin`] on loopback address `ip` (`127.0.0.2`: another host).
fn recording_origin_on(ip: &str, count: usize) -> (SocketAddr, Seen, JoinHandle<()>) {
    let listener = TcpListener::bind((ip, 0)).expect("bind");
    let addr = listener.local_addr().expect("addr");
    let seen: Seen = Arc::default();
    let record = Arc::clone(&seen);
    let thread = thread::spawn(move || {
        for stream in listener.incoming().take(count) {
            let Ok(stream) = stream else { continue };
            let mut stream = bounded_within(stream, HANG);
            let mut bytes = Vec::new();
            let mut byte = [0_u8; 1];
            while !bytes.ends_with(b"\r\n\r\n") && stream.read(&mut byte).is_ok_and(|n| n == 1) {
                bytes.push(byte[0]);
            }
            let head = String::from_utf8_lossy(&bytes).to_ascii_lowercase();
            let len = head
                .lines()
                .find_map(|l| l.strip_prefix("content-length:"))
                .and_then(|v| v.trim().parse::<usize>().ok())
                .unwrap_or(0);
            let mut body = vec![0_u8; len];
            let _ = stream.read_exact(&mut body);
            bytes.extend_from_slice(&body);
            record.lock().expect("lock").push(bytes);
            let _ = stream.write_all(
                b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 11\r\nConnection: close\r\n\r\n{\"order\":7}",
            );
        }
    });
    (addr, seen, thread)
}

#[test]
fn the_editors_send_and_the_clis_replay_request_arrive_as_the_same_bytes() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let (origin, seen, served) = recording_origin(3);
    let engine = Running::start(tmp.path(), "\n[[scope]]\nhost = \"127.0.0.1\"\n");
    engine.post(origin, ORDER);
    let row = engine.stored();
    let (mut sim, _feed) = engine.tui(row);
    sim.key(Key::char('e'));
    // Edit the body and add a header: Content-Length is wrong now and the
    // engine corrects it on both paths.
    edit_qty(&mut sim);
    sim.keys(&[
        Key::new(KeyCode::Up),
        Key::new(KeyCode::Up),
        Key::new(KeyCode::End),
    ]);
    sim.key(Key::new(KeyCode::Enter));
    sim.type_text("X-Edited: yes");
    let text = request_editor::open_text().expect("open");
    assert!(text.contains("\nX-Edited: yes\n\n"), "{text:?}");
    sim.key(ctrl('s'));
    let screen = sim.screen(LARGE.0, LARGE.1).text();
    assert!(screen.contains("Sent as #2 · 200"), "{screen}");

    // The CLI: `teapot flows replay 1 --request -` with the same text on
    // standard input, resolved as the CLI resolves it, over a CLI connection.
    let mut args = json!({"flow": "1", "request": "-"});
    resolve_input(&mut args, &mut text.as_bytes(), tmp.path()).expect("resolve");
    assert_eq!(
        args,
        send_call(1, &text).args,
        "the editor sends what the CLI sends"
    );
    let mut cli = engine.connect(ClientKind::Cli);
    let sent = cli
        .call(
            "flows.replay",
            &args,
            Confirmation::None,
            &mut CollectItems::default(),
        )
        .expect("the CLI's replay");
    assert_eq!(sent.value["id"], 3);

    drop(sim);
    drop(engine);
    served.join().expect("origin");
    let seen = std::mem::take(&mut *seen.lock().expect("lock"));
    assert_eq!(seen.len(), 3, "the capture, the editor's send, the CLI's");
    assert_eq!(
        String::from_utf8_lossy(&seen[1]),
        String::from_utf8_lossy(&seen[2]),
        "identical bytes at the peer"
    );
    assert_eq!(seen[1], seen[2]);
    let wire = String::from_utf8_lossy(&seen[1]);
    assert!(wire.contains("X-Edited: yes\r\n"), "{wire}");
    assert!(
        wire.ends_with(r#"{"items":[{"sku":"tea","qty":-1}]}"#),
        "{wire}"
    );
    let corrected = format!("content-length: {}\r\n", ORDER.len() + 1);
    assert!(
        wire.to_ascii_lowercase().contains(&corrected),
        "corrected: {wire}"
    );
}

/// bn-19hu, the M2 exit's case: the request line and `Host` edited to
/// another host. The title names where the send goes before it is sent;
/// the host is out of scope, so the scope dialog asks to add it; yes sends
/// the text there, and the flow's own destination gets nothing more.
#[test]
fn an_absolute_target_to_another_host_moves_the_send_and_the_title_says_where() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let (first, first_seen, first_served) = recording_origin(1);
    let (second, second_seen, second_served) = recording_origin_on("127.0.0.2", 1);
    let engine = Running::start(
        tmp.path(),
        &format!(
            "\n[[scope]]\nhost = \"127.0.0.1\"\nscheme = \"http\"\nport = {}\n",
            first.port()
        ),
    );
    engine.post(first, ORDER);
    let row = engine.stored();
    let (mut sim, _feed) = engine.tui(row);
    sim.key(Key::char('e'));
    let screen = sim.screen(LARGE.0, LARGE.1).text();
    assert!(
        screen.contains(&format!("to http://{first}")),
        "the title names the flow's destination: {screen}"
    );
    // The request line, then the Host.
    sim.key(Key::new(KeyCode::Home));
    sim.key(Key::ctrl('k'));
    sim.type_text(&format!("POST http://{second}/v1/orders HTTP/1.1"));
    edit_host(&mut sim, &second.to_string());
    let screen = sim.screen(LARGE.0, LARGE.1).text();
    assert!(
        screen.contains(&format!("to http://{second}")),
        "the title follows the edited target: {screen}"
    );
    sim.key(ctrl('s'));
    assert_eq!(
        top(&sim),
        Some("scope"),
        "{}",
        sim.screen(LARGE.0, LARGE.1).text()
    );
    let screen = sim.screen(LARGE.0, LARGE.1).text();
    assert!(
        screen.contains("Add 127.0.0.2 to scope and send?"),
        "{screen}"
    );
    assert!(
        !screen.contains("teapot scope add http://127.0.0.1"),
        "the fix is not the entry already in scope: {screen}"
    );
    assert!(
        second_seen.lock().expect("lock").is_empty(),
        "refused first"
    );
    sim.key(Key::new(KeyCode::Enter));
    assert_eq!(top(&sim), Some("editor"));
    let screen = sim.screen(LARGE.0, LARGE.1).text();
    assert!(screen.contains("Sent as #2 · 200"), "{screen}");
    drop(sim);
    drop(engine);
    second_served.join().expect("second origin");
    let at_second = std::mem::take(&mut *second_seen.lock().expect("lock"));
    assert_eq!(at_second.len(), 1, "the send reached 127.0.0.2");
    let wire = String::from_utf8_lossy(&at_second[0]).to_ascii_lowercase();
    assert!(wire.contains(&format!("host: {second}\r\n")), "{wire}");
    // The first origin saw the capture only.
    first_served.join().expect("first origin");
    assert_eq!(first_seen.lock().expect("lock").len(), 1);
}

#[test]
fn an_edited_flow_with_a_removed_body_opens_empty() {
    let fake = Fake::default();
    let (mut sim, _feed) = fake_app(&fake);
    let mut edited = detail(1, HEAD, ORDER, 500, "boom");
    edited["tags"] = json!(["edited-content", "intercept-edited"]);
    edited["request_sent_body_info"] = json!({
        "kind": "none", "captured": 0, "shown": 0, "capture": "none",
        "decoding": "as-stored", "whole": true, "binary": false,
        "omitted": "no body captured"
    });
    fake.flow(1, edited);
    sim.key(Key::char('e'));
    assert_eq!(
        request_editor::open_text().as_deref(),
        Some(format!("{HEAD}\n\n").as_str())
    );
}

#[test]
fn an_edited_flow_with_missing_sent_capture_cannot_open_the_old_body() {
    let fake = Fake::default();
    let (mut sim, _feed) = fake_app(&fake);
    let mut edited = detail(1, HEAD, ORDER, 500, "boom");
    edited["tags"] = json!(["edited-content"]);
    edited["request_sent_body_info"] = json!({
        "kind": "unknown", "captured": 0, "shown": 0, "capture": "none",
        "decoding": "as-stored", "whole": false, "binary": false,
        "omitted": "sent body unavailable"
    });
    fake.flow(1, edited);
    sim.key(Key::char('e'));
    let screen = sim.screen(LARGE.0, LARGE.1);
    assert!(screen.contains("Cannot edit:"), "{}", screen.text());
    assert!(screen.contains("not kept whole"), "{}", screen.text());
}
