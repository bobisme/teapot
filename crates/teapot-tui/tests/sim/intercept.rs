//! Intercept in the TUI: the queue, the switch, rules, and the editor that
//! forwards a paused message unchanged or edited, with its unit cost shown.
//!
//! Two kinds of test. A fake engine (answers by command name, keeps a queue,
//! records every call) checks what the TUI sends and shows. A real engine in
//! this process, with its proxy and control socket, pauses a client's
//! request on its way to the testbed, so the acceptance criteria are checked
//! at the peer and in the store: the edit reaches the testbed, an unchanged
//! forward stays relayed, and an out-of-scope edit is refused with the flow
//! still paused for another try.
//!
//! Owner: bn-317.

use std::collections::BTreeMap;
use std::io::{Read as _, Write as _};
use std::net::{SocketAddr, TcpStream};
use std::path::Path;
use std::sync::{Arc, Mutex, mpsc};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use teapot_api::commands::flows::FlowRow;
use teapot_api::registry::{
    Advice, AdviceLevel, ClientKind, CollectItems, CommandError, Confirmation, Envelope, ItemSink,
    REQUESTS_SENT,
};
use teapot_api::socket::client::{ClientConfig, Connection};
use teapot_api::socket::dir::ProjectKey;
use teapot_api::socket::protocol::Hello;
use teapot_core::dirs::Env;
use teapot_engine::engine::{self, EngineError, EngineOptions, Started, Stopped};
use teapot_store::project::ProjectDir;
use teapot_testbed::server::Testbed;
use teapot_tui::app::attach::{Attachment, Endpoint};
use teapot_tui::app::client::{Call, CommandClient, SharedClient, SocketClient};
use teapot_tui::app::{App, Msg};
use teapot_tui::bridge::{Bridge, Feed};
use teapot_tui::overlays::intercept::{self, Cost};
use teapot_tui::render_backend::{Event, Key, KeyCode, LogBuffer, Simulator};

use super::support::{LARGE, LONG_SCOPE_HOST, SMALL, assert_snapshot, done, long_scope_refusal};

/// Hang guard for every wait: never a performance bound.
const HANG: Duration = Duration::from_secs(60);

fn top(sim: &Simulator<App>) -> Option<&'static str> {
    sim.model().overlays().top()
}

const fn key(code: KeyCode) -> Key {
    Key::new(code)
}

fn text_of(sim: &Simulator<App>) -> Option<String> {
    intercept::handle(sim.model()).editor_text()
}

// ---- a fake engine -----------------------------------------------------------

/// Keeps a switch, rules and a queue, answers the intercept commands from
/// them (a resume or a drop takes the flow out of the queue), takes
/// `resume` replies from a queue first, and records every call.
#[derive(Debug, Clone)]
struct Fake {
    calls: Arc<Mutex<Vec<Call>>>,
    enabled: Arc<Mutex<bool>>,
    rules: Arc<Mutex<Vec<Value>>>,
    queue: Arc<Mutex<Vec<Value>>>,
    shows: Arc<Mutex<BTreeMap<u64, Value>>>,
    resumes: Arc<Mutex<Vec<Result<Value, CommandError>>>>,
    /// The next `intercept.rules.add` is refused with this.
    refuse_rule: Arc<Mutex<Option<CommandError>>>,
}

impl Fake {
    fn new() -> Self {
        Self {
            calls: Arc::default(),
            enabled: Arc::new(Mutex::new(true)),
            rules: Arc::new(Mutex::new(vec![json!({
                "n": 1, "name": "posts", "filter": "method:POST", "direction": "request",
                "enabled": true,
            })])),
            queue: Arc::default(),
            shows: Arc::default(),
            resumes: Arc::default(),
            refuse_rule: Arc::default(),
        }
    }

    fn handle(&self) -> SharedClient {
        SharedClient::new(self.clone())
    }

    /// Pauses a request: its row in the queue and its `queue show`.
    fn pause(&self, id: u64, head: &str, body: Option<&str>) {
        let row = paused_row(id, "request");
        let mut detail = row.clone();
        detail["request_head"] = json!(head);
        detail["request_body"] = json!(body);
        detail["request_body_base64"] = Value::Null;
        detail["response_head"] = Value::Null;
        detail["response_body"] = Value::Null;
        detail["response_body_base64"] = Value::Null;
        self.queue.lock().expect("lock").push(row);
        self.shows.lock().expect("lock").insert(id, detail);
    }

    fn show(&self, id: u64, f: impl FnOnce(&mut Value)) {
        let mut shows = self.shows.lock().expect("lock");
        f(shows.get_mut(&id).expect("paused"));
    }

    fn resume_reply(&self, reply: Result<Value, CommandError>) {
        self.resumes.lock().expect("lock").push(reply);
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

    fn status(&self) -> Value {
        let rules = self.rules.lock().expect("lock").len();
        let on = *self.enabled.lock().expect("lock");
        json!({
            "enabled": on, "change": null, "rules": rules,
            "active_rules": if on { rules } else { 0 },
            "paused": self.queue.lock().expect("lock").len(),
            "timeout_secs": null, "on_timeout": "forward",
        })
    }

    fn take(&self, id: u64) -> Option<Value> {
        let mut queue = self.queue.lock().expect("lock");
        let at = queue.iter().position(|r| r["id"] == id)?;
        Some(queue.remove(at))
    }
}

fn paused_row(id: u64, direction: &str) -> Value {
    json!({
        "id": id, "flow": id + 10, "direction": direction, "rule": "posts",
        "held_at": "2026-11-20T10:00:00Z", "waited_secs": 4, "method": "POST",
        "destination": "http://shop.example.test:80", "target": "/v1/orders",
        "status": if direction == "response" { json!(200) } else { Value::Null },
    })
}

fn decision(id: u64, decision: &str) -> Value {
    json!({
        "id": id, "flow": id + 10, "direction": "request", "decision": decision,
        "destination": "http://shop.example.test:80", "request": null, "response": null,
    })
}

impl CommandClient for Fake {
    fn invoke(
        &mut self,
        call: &Call,
        _items: &mut (dyn ItemSink + Send),
    ) -> Result<Envelope, CommandError> {
        self.calls.lock().expect("lock").push(call.clone());
        let id = call.args["id"].as_u64().unwrap_or(0);
        let value = match call.command.as_str() {
            "intercept.status" => self.status(),
            "intercept.queue.list" => Value::Array(self.queue.lock().expect("lock").clone()),
            "intercept.rules.list" => Value::Array(self.rules.lock().expect("lock").clone()),
            "intercept.queue.show" => self
                .shows
                .lock()
                .expect("lock")
                .get(&id)
                .cloned()
                .ok_or_else(|| CommandError::usage("not-held", "not paused"))?,
            "intercept.queue.resume" => {
                let queued = {
                    let mut resumes = self.resumes.lock().expect("lock");
                    (!resumes.is_empty()).then(|| resumes.remove(0))
                };
                if let Some(reply) = queued {
                    reply?
                } else {
                    let dry = call.args["dry_run"] == true;
                    let edited =
                        call.args.get("request").is_some() || call.args.get("response").is_some();
                    let word = match (dry, edited) {
                        (true, true) => "would-send-edited",
                        (true, false) => "would-forward",
                        (false, true) => "edited",
                        (false, false) => "forwarded",
                    };
                    if !dry {
                        self.take(id)
                            .ok_or_else(|| CommandError::usage("not-held", "not paused"))?;
                    }
                    decision(id, word)
                }
            }
            "intercept.queue.drop" => {
                self.take(id)
                    .ok_or_else(|| CommandError::usage("not-held", "not paused"))?;
                decision(id, "dropped")
            }
            "intercept.on" | "intercept.off" => {
                *self.enabled.lock().expect("lock") = call.command == "intercept.on";
                self.status()
            }
            "intercept.rules.add" => {
                let refusal = self.refuse_rule.lock().expect("lock").take();
                if let Some(e) = refusal {
                    return Err(e);
                }
                let mut rules = self.rules.lock().expect("lock");
                let n = rules.len() + 1;
                let mut rule = json!({
                    "n": n, "name": format!("intercept-{n}"), "filter": call.args["filter"],
                    "direction": "request", "enabled": true,
                });
                rules.push(rule.clone());
                drop(rules);
                rule["change"] = json!("added");
                json!([rule])
            }
            "intercept.rules.remove" => {
                let removed = self.rules.lock().expect("lock").remove(0);
                json!([removed])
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

const HEAD: &str = "POST /v1/orders HTTP/1.1\r\nHost: shop.example.test\r\nContent-Type: application/json\r\nContent-Length: 34\r\n";

/// The text the editor starts with for [`HEAD`] and [`ORDER`].
fn held() -> String {
    format!("{}\n\n{ORDER}", HEAD.replace("\r\n", "\n").trim_end())
}

/// The app on the fake with flow 1 in the table (selected) and paused flow 1
/// in the queue; the first tick has read the queue.
fn fake_app(fake: &Fake) -> (Simulator<App>, Feed) {
    fake.pause(1, HEAD, Some(ORDER));
    let (bridge, feed) = Bridge::new(100);
    let app = App::new(LogBuffer::default())
        .with_bridge(bridge)
        .with_client(fake.handle());
    let mut sim = Simulator::new(app);
    feed.commit(vec![row(1)]);
    sim.event(&Event::Dirty);
    sim.event(&Event::Tick);
    (sim, feed)
}

/// Moves the cursor to the `qty` value on the last line and makes it `-1`.
fn edit_qty(sim: &mut Simulator<App>) {
    for _ in 0..10 {
        sim.key(key(KeyCode::Down));
    }
    sim.key(key(KeyCode::End));
    for _ in 0..3 {
        sim.key(key(KeyCode::Left));
    }
    sim.key(key(KeyCode::Backspace));
    sim.type_text("-1");
}

/// From the first line, makes the `Host` line (line 1) `Host: <host>`.
fn edit_host(sim: &mut Simulator<App>, host: &str) {
    sim.key(key(KeyCode::Down));
    sim.key(key(KeyCode::Home));
    sim.key(Key::ctrl('k'));
    sim.type_text(&format!("Host: {host}"));
}

/// Replaces the first request line with one targeting an absolute URL.
fn edit_target(sim: &mut Simulator<App>, url: &str) {
    sim.key(key(KeyCode::Home));
    sim.key(Key::ctrl('k'));
    sim.type_text(&format!("POST {url} HTTP/1.1"));
}

#[test]
fn a_paused_flow_is_a_toast_and_the_header_count_and_i_lists_it() {
    let fake = Fake::new();
    let (mut sim, _feed) = fake_app(&fake);
    // The first tick read the queue: the header counts it, a toast says so.
    assert_eq!(fake.calls("intercept.queue.list").len(), 1);
    let text = sim.screen(LARGE.0, LARGE.1).text();
    assert!(text.contains("intercept on, 1 held"), "{text}");
    assert!(
        text.contains("1 flow(s) paused: i opens the queue"),
        "{text}"
    );

    sim.key(Key::char('i'));
    assert_eq!(top(&sim), Some("intercept"));
    let screen = sim.screen(LARGE.0, LARGE.1);
    let text = screen.text();
    assert!(text.contains("Intercept on"), "{text}");
    assert!(text.contains("Paused (1)"), "{text}");
    assert!(
        text.contains("> #1 POST /v1/orders  flow 11  waited 4s  rule posts"),
        "{text}"
    );
    assert!(text.contains("1 posts  method:POST  request"), "{text}");
    assert_snapshot("intercept_queue_160x48", &screen);
    assert_snapshot("intercept_queue_80x24", &sim.screen(SMALL.0, SMALL.1));

    // A second pause, as the next read finds it: one toast for it.
    fake.pause(2, HEAD, Some(ORDER));
    sim.send(Msg::Action(intercept::POLL));
    let text = sim.screen(LARGE.0, LARGE.1).text();
    assert!(text.contains("Paused (2)"), "{text}");
    assert!(text.contains("intercept on, 2 held"), "{text}");
    sim.key(key(KeyCode::Esc));
    assert_eq!(top(&sim), None);
    let text = sim.screen(LARGE.0, LARGE.1).text();
    assert!(
        text.contains("Paused #2 POST /v1/orders: i opens the queue"),
        "{text}"
    );
    assert!(fake.take(2).is_some());
    sim.send(Msg::Action(intercept::POLL));
    let text = sim.screen(LARGE.0, LARGE.1).text();
    assert!(text.contains("intercept on, 1 held"), "{text}");
    assert!(!text.contains("Paused #2 POST"), "{text}");
}

#[test]
fn a_dirty_that_changes_the_intercepted_flows_reads_the_queue_again() {
    let fake = Fake::new();
    let (mut sim, feed) = fake_app(&fake);
    let before = fake.calls("intercept.queue.list").len();
    // A flow that finished: nothing paused changed.
    feed.commit(vec![row(2)]);
    sim.event(&Event::Dirty);
    assert_eq!(fake.calls("intercept.queue.list").len(), before);
    // A flow in state `intercepted`: read again.
    let mut paused = row(3);
    paused.state = "intercepted".to_owned();
    feed.commit(vec![paused]);
    sim.event(&Event::Dirty);
    assert_eq!(fake.calls("intercept.queue.list").len(), before + 1);
    // It finished (left the queue): read again.
    feed.commit(vec![row(3)]);
    sim.event(&Event::Dirty);
    assert_eq!(fake.calls("intercept.queue.list").len(), before + 2);
}

#[test]
fn editor_shows_no_cost_for_a_host_edit_and_one_unit_for_a_new_destination() {
    let fake = Fake::new();
    let (mut sim, _feed) = fake_app(&fake);
    sim.key(Key::char('i'));
    sim.key(key(KeyCode::Enter));
    assert_eq!(top(&sim), Some("intercept-edit"));
    assert_eq!(fake.calls("intercept.queue.show")[0].args, json!({"id": 1}));
    assert_eq!(text_of(&sim).as_deref(), Some(held().as_str()));
    let screen = sim.screen(LARGE.0, LARGE.1);
    let text = screen.text();
    assert!(text.contains("Ctrl+s forward unchanged"), "{text}");
    assert!(text.contains("the flow stays relayed"), "{text}");
    assert_snapshot("intercept_editor_unchanged_160x48", &screen);

    // A content edit: originated, and no unit cost shown.
    edit_qty(&mut sim);
    assert_eq!(
        intercept::handle(sim.model()).editor_cost(),
        Some(Cost::Content)
    );
    let screen = sim.screen(LARGE.0, LARGE.1);
    let text = screen.text();
    assert!(text.contains("Ctrl+s forward edited  "), "{text}");
    assert!(text.contains("Becomes originated"), "{text}");
    assert!(
        !text.contains("unit"),
        "a content edit shows no cost: {text}"
    );
    assert_snapshot("intercept_editor_content_160x48", &screen);
    assert_snapshot(
        "intercept_editor_content_80x24",
        &sim.screen(SMALL.0, SMALL.1),
    );

    // A Host-only edit changes content and leaves the destination alone.
    sim.key(Key::ctrl('r'));
    edit_host(&mut sim, "api.example.test");
    assert_eq!(
        intercept::handle(sim.model()).editor_cost(),
        Some(Cost::Content)
    );

    // An absolute target naming another destination costs one unit.
    sim.key(Key::ctrl('r'));
    edit_target(&mut sim, "http://api.example.test/v1/orders");
    assert_eq!(
        intercept::handle(sim.model()).editor_cost(),
        Some(Cost::Destination)
    );
    let screen = sim.screen(LARGE.0, LARGE.1);
    let text = screen.text();
    assert!(text.contains("Ctrl+s forward edited (1 unit)"), "{text}");
    assert!(
        text.contains("takes 1 unit of the pass's requests ceiling"),
        "{text}"
    );
    assert_snapshot("intercept_editor_destination_160x48", &screen);

    // Ctrl+R puts it back: unchanged again.
    sim.key(Key::ctrl('r'));
    assert_eq!(text_of(&sim).as_deref(), Some(held().as_str()));
    assert_eq!(
        intercept::handle(sim.model()).editor_cost(),
        Some(Cost::Unchanged)
    );
    // Esc goes back to the queue; nothing was sent.
    sim.key(key(KeyCode::Esc));
    assert_eq!(top(&sim), Some("intercept"));
    assert_eq!(fake.calls("intercept.queue.resume"), []);
}

#[test]
fn an_absolute_target_retargets_an_unchanged_host_when_forwarded() {
    let fake = Fake::new();
    let (mut sim, _feed) = fake_app(&fake);
    sim.key(Key::char('i'));
    sim.key(key(KeyCode::Enter));
    edit_target(&mut sim, "http://api.example.test/v1/orders");
    sim.key(Key::ctrl('s'));
    let calls = fake.calls("intercept.queue.resume");
    assert_eq!(calls.len(), 2, "dry run and forward");
    let sent = calls[1].args["request"].as_str().expect("edited request");
    assert!(sent.starts_with("POST http://api.example.test/v1/orders HTTP/1.1"));
    assert!(sent.contains("Host: api.example.test:80"));
    assert_eq!(calls[0].args["request"], calls[1].args["request"]);
}

#[test]
fn an_unchanged_forward_is_a_plain_resume_and_an_edit_is_checked_with_dry_run_first() {
    let fake = Fake::new();
    let (mut sim, _feed) = fake_app(&fake);
    fake.pause(2, HEAD, Some(ORDER));
    sim.key(Key::char('i'));
    sim.key(key(KeyCode::Enter));
    sim.key(Key::ctrl('s'));
    assert_eq!(
        fake.calls("intercept.queue.resume")
            .iter()
            .map(|c| c.args.clone())
            .collect::<Vec<_>>(),
        [json!({"id": 1})],
        "no request text: it stays relayed"
    );
    assert_eq!(top(&sim), Some("intercept"), "the editor closed");
    let text = sim.screen(LARGE.0, LARGE.1).text();
    assert!(text.contains("#1 forwarded (flow #11)"), "{text}");
    assert!(text.contains("Paused (1)"), "{text}");

    // The next one, edited.
    sim.key(key(KeyCode::Enter));
    edit_qty(&mut sim);
    let edited = text_of(&sim).expect("open");
    sim.key(Key::ctrl('s'));
    let resumes: Vec<Value> = fake
        .calls("intercept.queue.resume")
        .into_iter()
        .skip(1)
        .map(|c| c.args)
        .collect();
    assert_eq!(
        resumes,
        [
            json!({"id": 2, "request": edited, "dry_run": true}),
            json!({"id": 2, "request": edited}),
        ]
    );
    assert!(edited.ends_with(r#""qty":-1}]}"#), "{edited}");
    let text = sim.screen(LARGE.0, LARGE.1).text();
    assert!(text.contains("#2 edited (flow #12)"), "{text}");
    assert!(text.contains("Paused (0)"), "{text}");
    // bn-31vi: the header no longer ends with `session -`.
    assert!(text.contains("intercept on"), "{text}");
}

#[test]
fn an_out_of_scope_edit_opens_the_scope_dialog_and_escape_leaves_it_paused() {
    let fake = Fake::new();
    let (mut sim, _feed) = fake_app(&fake);
    fake.resume_reply(Err(CommandError::refused(
        "out-of-scope",
        "teapot sends its own requests, and requests it changed, only to hosts in scope; evil.test (the Host header) is out of scope, so the request was not forwarded.",
    )
    .with_fix("teapot scope add evil.test")
    .with_advice(Advice::new(AdviceLevel::Info, REQUESTS_SENT, "0"))));
    sim.key(Key::char('i'));
    sim.key(key(KeyCode::Enter));
    edit_target(&mut sim, "http://evil.test/v1/orders");
    sim.key(Key::ctrl('s'));
    assert_eq!(top(&sim), Some("scope"));
    let text = sim.screen(LARGE.0, LARGE.1).text();
    assert!(text.contains("Add evil.test to scope and send?"), "{text}");
    assert!(
        text.contains("Not forwarded (out-of-scope, exit 4)"),
        "{text}"
    );
    let resumes = fake.calls("intercept.queue.resume");
    assert_eq!(resumes.len(), 1, "only the check ran");
    assert_eq!(resumes[0].args["dry_run"], true);
    sim.key(key(KeyCode::Esc));
    assert_eq!(top(&sim), Some("intercept-edit"));
    for (size, snapshot) in [
        (SMALL, "intercept_editor_refused_80x24"),
        (LARGE, "intercept_editor_refused_160x48"),
    ] {
        let screen = sim.screen(size.0, size.1);
        let text = screen.text();
        assert!(text.contains("not forwarded."), "{text}");
        assert!(text.contains("Fix: teapot scope add evil.test"), "{text}");
        assert!(text.contains("#1 is still paused."), "{text}");
        assert_snapshot(snapshot, &screen);
    }
    assert_eq!(fake.calls("scope.add"), []);
    assert_eq!(
        fake.calls("intercept.queue.resume").len(),
        1,
        "nothing sent"
    );
    assert_eq!(
        intercept::handle(sim.model()).queue().len(),
        1,
        "still paused"
    );
    // Once the editor has a key again, the dialog's yes is gone.
    sim.key(key(KeyCode::Right));
    sim.send(Msg::Action(intercept::SEND_CONFIRMED));
    assert_eq!(fake.calls("intercept.queue.resume").len(), 1);

    // Another try, with yes this time: the host is added, then the edit goes.
    fake.resume_reply(Err(CommandError::refused(
        "out-of-scope",
        "evil.test is out of scope",
    )
    .with_fix("teapot scope add evil.test")
    .with_advice(Advice::new(AdviceLevel::Info, REQUESTS_SENT, "0"))));
    sim.key(Key::ctrl('s'));
    assert_eq!(top(&sim), Some("scope"));
    sim.key(key(KeyCode::Enter));
    let adds = fake.calls("scope.add");
    assert_eq!(adds.len(), 1);
    assert_eq!(adds[0].args["target"], "evil.test");
    let resumes = fake.calls("intercept.queue.resume");
    assert_eq!(
        resumes.len(),
        4,
        "the refused check, then a check and the send"
    );
    assert_eq!(resumes[3].args["request"], resumes[2].args["request"]);
    assert_eq!(resumes[3].args.get("dry_run"), None);
}

/// bn-e3up: the yes of a scope dialog forwards only into the opening of the
/// editor that asked. The editor is opened again (a new opening of the same
/// hold) above the open dialog and closed; the answer then forwards nothing
/// and says so.
#[test]
fn a_scope_dialogs_yes_forwards_nothing_into_another_opening_of_the_editor() {
    let fake = Fake::new();
    let (mut sim, _feed) = fake_app(&fake);
    fake.resume_reply(Err(CommandError::refused(
        "out-of-scope",
        "evil.test is out of scope, so the request was not forwarded.",
    )
    .with_fix("teapot scope add evil.test")
    .with_advice(Advice::new(AdviceLevel::Info, REQUESTS_SENT, "0"))));
    sim.key(Key::char('i'));
    sim.key(key(KeyCode::Enter));
    edit_target(&mut sim, "http://evil.test/v1/orders");
    sim.key(Key::ctrl('s'));
    assert_eq!(top(&sim), Some("scope"));
    let resumes = fake.calls("intercept.queue.resume").len();

    // Another opening of the same hold, above the dialog; then closed.
    sim.send(Msg::Action("intercept.edit"));
    assert_eq!(top(&sim), Some("intercept-edit"));
    sim.key(key(KeyCode::Esc));
    assert_eq!(top(&sim), Some("scope"), "the first dialog again");

    sim.key(key(KeyCode::Enter));
    assert_eq!(fake.calls("scope.add").len(), 1, "the host is added");
    assert_eq!(
        fake.calls("intercept.queue.resume").len(),
        resumes,
        "nothing was forwarded into the other opening"
    );
}

/// bn-e3up: a refusal that does not say nothing was sent (no count, or a
/// nonzero one) only adds the host: the edit is never forwarded after it.
#[test]
fn a_refusal_without_a_zero_count_only_adds_the_host_in_the_intercept_editor() {
    for sent in [None, Some("1")] {
        let fake = Fake::new();
        let (mut sim, _feed) = fake_app(&fake);
        let mut error = CommandError::refused("out-of-scope", "evil.test is out of scope")
            .with_fix("teapot scope add evil.test");
        if let Some(n) = sent {
            error = error.with_advice(Advice::new(AdviceLevel::Info, REQUESTS_SENT, n));
        }
        fake.resume_reply(Err(error));
        sim.key(Key::char('i'));
        sim.key(key(KeyCode::Enter));
        edit_target(&mut sim, "http://evil.test/v1/orders");
        sim.key(Key::ctrl('s'));
        assert_eq!(top(&sim), Some("scope"), "{sent:?}");
        let text = sim.screen(SMALL.0, SMALL.1).text();
        assert!(text.contains("It is not sent again"), "{sent:?}: {text}");
        let resumes = fake.calls("intercept.queue.resume").len();
        sim.key(key(KeyCode::Enter));
        assert_eq!(fake.calls("scope.add").len(), 1, "{sent:?}");
        assert_eq!(
            fake.calls("intercept.queue.resume").len(),
            resumes,
            "{sent:?}: nothing forwarded"
        );
    }
}

#[test]
fn a_long_scope_fix_wraps_in_the_intercept_editor() {
    let fake = Fake::new();
    let (mut sim, _feed) = fake_app(&fake);
    fake.resume_reply(Err(long_scope_refusal()));
    sim.key(Key::char('i'));
    sim.key(key(KeyCode::Enter));
    edit_host(&mut sim, LONG_SCOPE_HOST);
    sim.key(Key::ctrl('s'));
    assert_eq!(top(&sim), Some("intercept-edit"));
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
    assert_snapshot("intercept_editor_long_fix_80x24", &screen);
}

#[test]
fn other_refusals_are_shown_inline_with_their_fix_and_the_flow_stays_paused() {
    let fake = Fake::new();
    let (mut sim, _feed) = fake_app(&fake);
    fake.resume_reply(Err(CommandError::refused(
        "ceiling-reached",
        "the pass's requests ceiling is spent (100 of 100)",
    )
    .with_fix("teapot pass status")));
    sim.key(Key::char('i'));
    sim.key(key(KeyCode::Enter));
    edit_host(&mut sim, "api.example.test");
    sim.key(Key::ctrl('s'));
    assert_eq!(top(&sim), Some("intercept-edit"), "no dialog");
    let text = sim.screen(LARGE.0, LARGE.1).text();
    assert!(
        text.contains("Not forwarded (ceiling-reached, exit 4)"),
        "{text}"
    );
    assert!(text.contains("Fix: teapot pass status"), "{text}");
    assert!(text.contains("#1 is still paused"), "{text}");
    assert_eq!(fake.calls("intercept.queue.resume").len(), 1);
}

#[test]
fn a_body_that_is_not_utf8_is_not_edited_and_control_characters_are_escaped() {
    let fake = Fake::new();
    fake.pause(
        7,
        "POST /up HTTP/1.1\r\nX-Evil: \u{1b}]0;owned\u{7}\r\nHost: shop.example.test\r\n",
        Some("{}"),
    );
    let (mut sim, _feed) = fake_app(&fake);
    fake.queue.lock().expect("lock")[0]["target"] = json!("/v1/\u{1b}[2Jorders");
    sim.key(Key::char('i'));
    let text = sim.screen(LARGE.0, LARGE.1).text();
    assert!(text.contains("POST /v1/\\x1b[2Jorders"), "{text}");
    assert!(!text.contains('\u{1b}'));
    // Paused flow 7 is the first row.
    sim.key(key(KeyCode::Enter));
    let text = sim.screen(LARGE.0, LARGE.1).text();
    assert!(text.contains("X-Evil: \\x1b]0;owned\\x07"), "{text}");
    assert!(!text.contains('\u{1b}'));
    sim.key(key(KeyCode::Esc));

    fake.show(7, |d| {
        d["request_body"] = Value::Null;
        d["request_body_base64"] = json!("/w==");
    });
    sim.key(key(KeyCode::Enter));
    let text = sim.screen(LARGE.0, LARGE.1).text();
    assert!(
        text.contains("Cannot edit: the paused request's body is not UTF-8 text"),
        "{text}"
    );
    assert!(
        text.contains("f forwards it unchanged or d drops it"),
        "{text}"
    );
    sim.key(Key::ctrl('s'));
    assert_eq!(fake.calls("intercept.queue.resume"), []);
}

#[test]
fn a_paused_response_is_edited_as_response_text() {
    let fake = Fake::new();
    let (mut sim, _feed) = fake_app(&fake);
    let mut row = paused_row(5, "response");
    fake.queue.lock().expect("lock").push(row.clone());
    row["request_head"] = json!(HEAD);
    row["request_body"] = json!(ORDER);
    row["request_body_base64"] = Value::Null;
    row["response_head"] = json!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n");
    row["response_body"] = json!(r#"{"ok":true}"#);
    row["response_body_base64"] = Value::Null;
    fake.shows.lock().expect("lock").insert(5, row);
    sim.send(Msg::Action(intercept::POLL));
    sim.key(Key::char('i'));
    sim.key(key(KeyCode::Down));
    sim.key(key(KeyCode::Enter));
    assert_eq!(
        text_of(&sim).as_deref(),
        Some("HTTP/1.1 200 OK\nContent-Type: application/json\n\n{\"ok\":true}")
    );
    let text = sim.screen(LARGE.0, LARGE.1).text();
    assert!(text.contains("Paused response #5"), "{text}");
    // Change the body: `true` becomes `false`.
    for _ in 0..3 {
        sim.key(key(KeyCode::Down));
    }
    sim.key(key(KeyCode::End));
    sim.key(key(KeyCode::Left));
    for _ in 0..4 {
        sim.key(key(KeyCode::Backspace));
    }
    sim.type_text("false");
    let text = sim.screen(LARGE.0, LARGE.1).text();
    assert!(text.contains("Ctrl+s forward edited  "), "{text}");
    assert!(!text.contains("unit"), "{text}");
    sim.key(Key::ctrl('s'));
    let resumes = fake.calls("intercept.queue.resume");
    assert_eq!(
        resumes[1].args,
        json!({"id": 5, "response": "HTTP/1.1 200 OK\nContent-Type: application/json\n\n{\"ok\":false}"})
    );
}

#[test]
fn the_stop_key_works_while_the_editor_is_open() {
    let fake = Fake::new();
    let (mut sim, _feed) = fake_app(&fake);
    sim.key(Key::char('i'));
    sim.key(key(KeyCode::Enter));
    sim.key(Key::ctrl('x'));
    assert_eq!(fake.calls("stop").len(), 1);
    assert_eq!(top(&sim), Some("intercept-edit"), "the editor stays open");
}

#[test]
fn f_forwards_d_drops_and_shift_f_forwards_all_after_asking() {
    let fake = Fake::new();
    let (mut sim, _feed) = fake_app(&fake);
    for id in 2..=4 {
        fake.pause(id, HEAD, Some(ORDER));
    }
    sim.key(Key::char('i'));
    sim.key(Key::char('f'));
    assert_eq!(
        fake.calls("intercept.queue.resume")[0].args,
        json!({"id": 1})
    );
    sim.key(Key::char('d'));
    assert_eq!(fake.calls("intercept.queue.drop")[0].args, json!({"id": 2}));
    let text = sim.screen(LARGE.0, LARGE.1).text();
    assert!(text.contains("Dropped #2"), "{text}");
    assert!(text.contains("Paused (2)"), "{text}");
    sim.key(Key::char('F'));
    let text = sim.screen(LARGE.0, LARGE.1).text();
    assert!(
        text.contains("Forward all 2 paused flows unchanged?"),
        "{text}"
    );
    assert_eq!(
        fake.calls("intercept.queue.resume").len(),
        1,
        "it asks first"
    );
    sim.key(Key::char('y'));
    let ids: Vec<Value> = fake
        .calls("intercept.queue.resume")
        .into_iter()
        .map(|c| c.args)
        .collect();
    assert_eq!(ids, [json!({"id": 1}), json!({"id": 3}), json!({"id": 4})]);
    let text = sim.screen(LARGE.0, LARGE.1).text();
    assert!(text.contains("Paused (0)"), "{text}");
    assert!(text.contains("Nothing is paused"), "{text}");
}

#[test]
fn i_turns_intercepting_off_and_on_and_with_no_rule_offers_one_from_the_selection() {
    let fake = Fake::new();
    let (mut sim, _feed) = fake_app(&fake);
    sim.key(Key::char('i'));
    sim.key(Key::char('i'));
    assert_eq!(fake.calls("intercept.off").len(), 1);
    let text = sim.screen(LARGE.0, LARGE.1).text();
    assert!(text.contains("Intercept off"), "{text}");
    assert!(text.contains("intercept off"), "the header too: {text}");

    // No rule left: turning it on offers one from the selected flow.
    fake.rules.lock().expect("lock").clear();
    sim.key(Key::char('i'));
    assert_eq!(fake.calls("intercept.on").len(), 1);
    let text = sim.screen(LARGE.0, LARGE.1).text();
    assert!(
        text.contains("Pause requests that match `host:shop.example.test path:/v1/orders`?"),
        "{text}"
    );
    let screen = sim.screen(SMALL.0, SMALL.1);
    assert!(screen.contains("y or Enter: Add rule   n or Esc: Cancel"));
    assert_eq!(fake.calls("intercept.rules.add"), []);
    assert_snapshot("intercept_add_rule_80x24", &screen);
    sim.key(key(KeyCode::Enter));
    let added = fake.calls("intercept.rules.add");
    assert_eq!(
        added[0].args,
        json!({"filter": "host:shop.example.test path:/v1/orders"})
    );
    let text = sim.screen(LARGE.0, LARGE.1).text();
    assert!(
        text.contains("1 intercept-1  host:shop.example.test path:/v1/orders"),
        "{text}"
    );

    // Tab to the rules; d asks, then removes.
    sim.key(key(KeyCode::Tab));
    sim.key(Key::char('d'));
    let text = sim.screen(LARGE.0, LARGE.1).text();
    assert!(text.contains("Remove rule 1"), "{text}");
    sim.key(Key::char('y'));
    assert_eq!(
        fake.calls("intercept.rules.remove")[0].args,
        json!({"rule": "1"})
    );
    assert_eq!(
        fake.calls("intercept.queue.drop"),
        [],
        "d in the rules drops nothing"
    );
}

/// bn-uhe4: the queue overlay and the intercept editor own the keys: the
/// footer under them shows stop and Esc only, and the flow keys come back
/// when they close.
#[test]
fn the_intercept_overlays_hide_the_global_keys_until_closed() {
    let fake = Fake::new();
    let (mut sim, _feed) = fake_app(&fake);
    let footer = |sim: &mut Simulator<App>| sim.screen(SMALL.0, SMALL.1).row(SMALL.1 - 1);
    assert!(footer(&mut sim).contains("q quit"));
    sim.key(Key::char('i'));
    assert_eq!(footer(&mut sim).trim_end(), " Ctrl+x stop  Esc close");
    sim.key(key(KeyCode::Enter));
    assert_eq!(top(&sim), Some("intercept-edit"));
    assert_eq!(footer(&mut sim).trim_end(), " Ctrl+x stop  Esc close");
    sim.key(key(KeyCode::Esc));
    assert_eq!(top(&sim), Some("intercept"));
    assert_eq!(footer(&mut sim).trim_end(), " Ctrl+x stop  Esc close");
    sim.key(key(KeyCode::Esc));
    assert_eq!(top(&sim), None);
    assert!(
        footer(&mut sim).contains("q quit"),
        "the view's keys are back"
    );
}

/// bn-18jx: `A` opens the rule field in the overlay. The parser's problem
/// shows in place and Enter then adds nothing; Escape adds nothing; a valid
/// filter is added once and the outcome shows in the queue.
#[test]
fn a_types_a_rule_in_the_overlay_and_enter_adds_exactly_one() {
    let fake = Fake::new();
    let (mut sim, _feed) = fake_app(&fake);
    sim.key(Key::char('i'));
    sim.key(Key::char('A'));
    assert_eq!(top(&sim), Some("intercept"), "no command line, no dialog");
    let screen = sim.screen(SMALL.0, SMALL.1);
    assert!(screen.contains("New rule:"), "{}", screen.text());
    assert!(
        screen.contains("Tab fills in: host:shop.example.test path:/v1/orders"),
        "{}",
        screen.text()
    );
    assert!(screen.contains("Enter add rule"), "{}", screen.text());
    assert!(screen.contains("Esc cancel"), "{}", screen.text());
    assert!(
        !screen.contains("f forward"),
        "the queue's keys are not active"
    );

    // Enter on an empty field adds nothing.
    sim.key(key(KeyCode::Enter));
    assert_eq!(top(&sim), Some("intercept"));
    assert_eq!(fake.calls("intercept.rules.add"), []);

    // A parser problem shows under its token; Enter adds nothing; keys of the
    // queue are typed into the field.
    sim.type_text("unknown_filter:1 fid");
    let screen = sim.screen(SMALL.0, SMALL.1);
    assert!(
        screen.contains("New rule: unknown_filter:1 fid"),
        "{}",
        screen.text()
    );
    assert!(screen.contains("^^^"), "{}", screen.text());
    assert!(
        screen.contains("Not added: unknown field"),
        "{}",
        screen.text()
    );
    assert_snapshot("intercept_rule_field_error_80x24", &screen);
    sim.key(key(KeyCode::Enter));
    assert_eq!(fake.calls("intercept.rules.add"), []);
    assert_eq!(
        fake.calls("intercept.queue.resume"),
        [],
        "f was typed, not run"
    );
    assert_eq!(
        fake.calls("intercept.queue.drop"),
        [],
        "d was typed, not run"
    );

    // Escape closes the field, adds nothing and says so; the overlay stays.
    sim.key(key(KeyCode::Esc));
    assert_eq!(top(&sim), Some("intercept"));
    let text = sim.screen(LARGE.0, LARGE.1).text();
    assert!(text.contains("No rule added"), "{text}");
    assert!(!text.contains("New rule:"), "{text}");
    assert_eq!(fake.calls("intercept.rules.add"), []);
    assert_eq!(fake.rules.lock().expect("lock").len(), 1);

    // A valid filter: Enter adds exactly one rule, and the queue shows it.
    sim.key(Key::char('A'));
    sim.type_text("status:5xx");
    let screen = sim.screen(SMALL.0, SMALL.1);
    assert!(
        screen.contains("Valid: Enter adds this rule."),
        "{}",
        screen.text()
    );
    assert_snapshot("intercept_rule_field_valid_80x24", &screen);
    let lists = fake.calls("intercept.rules.list").len();
    sim.key(key(KeyCode::Enter));
    let added = fake.calls("intercept.rules.add");
    assert_eq!(added.len(), 1);
    assert_eq!(added[0].args, json!({"filter": "status:5xx"}));
    assert!(
        fake.calls("intercept.rules.list").len() > lists,
        "the rules are read again"
    );
    assert_eq!(top(&sim), Some("intercept"), "no result popup");
    let text = sim.screen(LARGE.0, LARGE.1).text();
    assert!(
        text.contains("Added rule 2 (intercept-2); flows that match status:5xx pause"),
        "{text}"
    );
    assert!(
        text.contains("2 intercept-2  status:5xx  request"),
        "{text}"
    );
    assert!(!text.contains("New rule:"), "the field closed: {text}");
    assert_eq!(fake.rules.lock().expect("lock").len(), 2);
}

/// bn-18jx: Tab puts in the selected flow's rule; a refusal stays in the
/// field with the text kept, and nothing is added.
#[test]
fn the_rule_field_offers_the_selection_and_keeps_a_refusal_in_place() {
    let fake = Fake::new();
    let (mut sim, _feed) = fake_app(&fake);
    sim.key(Key::char('i'));
    sim.key(Key::char('A'));
    sim.key(key(KeyCode::Tab));
    assert!(
        sim.screen(LARGE.0, LARGE.1)
            .contains("New rule: host:shop.example.test path:/v1/orders")
    );
    *fake.refuse_rule.lock().expect("lock") = Some(CommandError::usage(
        "config-locked",
        "the config is locked by another writer",
    ));
    sim.key(key(KeyCode::Enter));
    assert_eq!(fake.calls("intercept.rules.add").len(), 1);
    assert_eq!(fake.rules.lock().expect("lock").len(), 1, "nothing added");
    let text = sim.screen(LARGE.0, LARGE.1).text();
    assert!(text.contains("New rule: host:shop.example.test"), "{text}");
    assert!(
        text.contains("Not added (config-locked); the config is locked by another writer"),
        "{text}"
    );
    // Enter again sends it again, once; now it is added.
    sim.key(key(KeyCode::Enter));
    let added = fake.calls("intercept.rules.add");
    assert_eq!(added.len(), 2);
    assert_eq!(
        added[1].args,
        json!({"filter": "host:shop.example.test path:/v1/orders"})
    );
    assert_eq!(fake.rules.lock().expect("lock").len(), 2);
}

#[test]
fn a_rule_from_the_filter_in_force_and_the_help_pages() {
    let fake = Fake::new();
    let (mut sim, _feed) = fake_app(&fake);
    sim.key(Key::char('f'));
    sim.type_text("status:500");
    sim.key(key(KeyCode::Enter));
    sim.key(Key::char('i'));
    sim.key(Key::char('a'));
    let text = sim.screen(LARGE.0, LARGE.1).text();
    assert!(
        text.contains("Pause requests that match `status:500`?"),
        "{text}"
    );
    sim.key(key(KeyCode::Tab));
    let screen = sim.screen(SMALL.0, SMALL.1);
    assert!(screen.contains("y: Add rule   n, Esc or Enter: Cancel"));
    sim.key(key(KeyCode::Enter));
    assert_eq!(top(&sim), Some("intercept"));
    assert_eq!(fake.calls("intercept.rules.add"), []);

    sim.key(Key::char('a'));
    sim.key(key(KeyCode::Esc));
    assert_eq!(fake.calls("intercept.rules.add"), []);

    sim.key(Key::char('?'));
    assert_eq!(top(&sim), Some("help"));
    let screen = sim.screen(SMALL.0, SMALL.1);
    assert!(
        screen.contains("teapot intercept queue list"),
        "{}",
        screen.text()
    );
    assert_snapshot("help_intercept_80x24", &screen);
    sim.key(key(KeyCode::Esc));
    sim.key(key(KeyCode::Enter));
    sim.key(key(KeyCode::F(1)));
    assert_eq!(top(&sim), Some("help"));
    let screen = sim.screen(SMALL.0, SMALL.1);
    assert!(screen.contains("Ctrl+s"), "{}", screen.text());
    assert!(
        screen.contains("teapot intercept queue resume <id> --request -"),
        "{}",
        screen.text()
    );
    assert_snapshot("help_intercept_editor_80x24", &screen);
}

/// bn-3ahk: Tour, Help, Editor, Intercept and Palette draw one border on one
/// terminal at 80x24: square Unicode lines, never the palette's rounded
/// corners or an ASCII fallback the frame budget picked.
#[test]
fn tour_help_editor_intercept_and_palette_share_one_border_at_80x24() {
    let fake = Fake::new();
    fake.pause(1, HEAD, Some(ORDER));
    let dir = tempfile::tempdir().expect("tempdir");
    let (bridge, feed) = Bridge::new(100);
    let app = App::new(LogBuffer::default())
        .with_bridge(bridge)
        .with_client(fake.handle())
        .with_tour(dir.path().join("tour.json"));
    let mut sim = Simulator::new(app);
    feed.commit(vec![row(1)]);
    sim.event(&Event::Dirty);
    sim.event(&Event::Tick);
    let check = |sim: &mut Simulator<App>, name: &str| {
        assert_eq!(top(sim), Some(name));
        let text = sim.screen(SMALL.0, SMALL.1).text();
        for corner in ['┌', '┐', '└', '┘'] {
            assert!(text.contains(corner), "{name} lacks {corner}:\n{text}");
        }
        for other in ["╭", "╮", "╰", "╯", "+-", "-+"] {
            assert!(!text.contains(other), "{name} draws {other}:\n{text}");
        }
    };
    // bn-3ax5: the tour is docked; `T` opens every step as a dialog.
    sim.key(Key::char('T'));
    check(&mut sim, "tour");
    sim.key(key(KeyCode::Esc));
    sim.key(Key::char('?'));
    check(&mut sim, "help");
    sim.key(key(KeyCode::Esc));
    sim.key(Key::char('e'));
    check(&mut sim, "editor");
    sim.key(key(KeyCode::Esc));
    sim.key(Key::char('i'));
    check(&mut sim, "intercept");
    sim.key(key(KeyCode::Esc));
    sim.key(Key::ctrl('p'));
    check(&mut sim, "palette");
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

    fn cli(&self, command: &str, args: &Value) -> Value {
        let mut cli = self.connect(ClientKind::Cli);
        cli.call(
            command,
            args,
            Confirmation::None,
            &mut CollectItems::default(),
        )
        .unwrap_or_else(|e| panic!("{command}: {}", e.message()))
        .value
    }

    /// POSTs an order to `origin` through the proxy on a thread; the reply
    /// arrives on the receiver once the flow is let go.
    fn post(&self, origin: SocketAddr, body: &str) -> mpsc::Receiver<String> {
        let listener = self.started.listener;
        let request = format!(
            "POST http://{origin}/v1/orders HTTP/1.1\r\nhost: {origin}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
            body.len()
        );
        let (tx, rx) = mpsc::channel();
        thread::spawn(move || {
            let mut stream = TcpStream::connect(listener).expect("connect");
            stream.set_read_timeout(Some(HANG)).expect("hang guard");
            stream.write_all(request.as_bytes()).expect("write");
            let mut reply = Vec::new();
            let _ = stream.read_to_end(&mut reply);
            let _ = tx.send(String::from_utf8_lossy(&reply).into_owned());
        });
        rx
    }

    /// Waits until the engine's queue holds a paused flow; its row.
    fn paused(&self) -> Value {
        let began = Instant::now();
        loop {
            let queue = self.cli("intercept.queue.list", &json!({}));
            if let Some(first) = queue.as_array().and_then(|q| q.first()) {
                return first.clone();
            }
            assert!(began.elapsed() < HANG, "nothing paused");
            thread::sleep(Duration::from_millis(20));
        }
    }

    /// Waits until flow `id` is stored complete; its row.
    fn finished(&self, id: u64) -> FlowRow {
        let began = Instant::now();
        loop {
            if let Some(row) = self
                .rows()
                .into_iter()
                .find(|r| r.id == id && r.state == "complete")
            {
                return row;
            }
            assert!(began.elapsed() < HANG, "flow {id} did not finish");
            thread::sleep(Duration::from_millis(20));
        }
    }

    fn rows(&self) -> Vec<FlowRow> {
        serde_json::from_value(self.cli("flows.list", &json!({}))).expect("rows")
    }

    fn endpoint(&self) -> Endpoint {
        Endpoint {
            socket: self.started.control_socket.clone(),
            project: ProjectKey::parse(&self.started.project_id.to_string()).expect("key"),
            instance: self.started.instance.clone(),
            via: None,
        }
    }

    /// The TUI on this engine; it has read the queue.
    fn tui(&self) -> (Simulator<App>, Feed) {
        let (bridge, feed) = Bridge::new(100);
        let client = SharedClient::new(SocketClient::new(self.connect(ClientKind::Tui)));
        let mut sim = Simulator::new(
            App::new(LogBuffer::default())
                .with_bridge(bridge)
                .with_client(client),
        );
        sim.send(Msg::Action(intercept::POLL));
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

/// Scope 127.0.0.1 and a rule that pauses every POST request.
const CONFIG: &str = "\n[[scope]]\nhost = \"127.0.0.1\"\n\n[[intercept.rules]]\nname = \"posts\"\nfilter = \"method:POST\"\n";

fn connections(testbed: &Testbed) -> usize {
    testbed.recorder().connections().len()
}

#[test]
fn an_intercepted_request_edited_in_the_tui_reaches_the_testbed_as_edited() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let testbed = Testbed::start().expect("testbed");
    let origin = testbed.http_addr();
    let engine = Running::start(tmp.path(), CONFIG);
    let reply = engine.post(origin, ORDER);
    let paused = engine.paused();
    let before = connections(&testbed);
    let (mut sim, _feed) = engine.tui();
    let text = sim.screen(LARGE.0, LARGE.1).text();
    assert!(text.contains("intercept on, 1 held"), "{text}");
    sim.key(Key::char('i'));
    sim.key(key(KeyCode::Enter));
    let held = text_of(&sim).expect("the editor is loaded");
    assert!(held.ends_with(ORDER), "{held}");
    edit_qty(&mut sim);
    assert!(
        sim.screen(LARGE.0, LARGE.1)
            .contains("Ctrl+s forward edited  ")
    );
    sim.key(Key::ctrl('s'));
    let text = sim.screen(LARGE.0, LARGE.1).text();
    assert!(
        text.contains(&format!("#{} edited", paused["id"])),
        "{text}"
    );
    // The peer got the edit: the testbed's orders API answers qty -1 with
    // its 500 and stack trace, and the client gets that.
    let reply = reply.recv_timeout(HANG).expect("the client's reply");
    assert!(reply.starts_with("HTTP/1.1 500"), "{reply}");
    assert!(
        reply.contains("quantity -1 below zero for items[0]"),
        "{reply}"
    );
    assert_eq!(connections(&testbed), before + 1);
    let flow = paused["flow"].as_u64().expect("captured");
    engine.finished(flow);
    let shown = engine.cli(
        "flows.show",
        &json!({"flow": flow.to_string(), "max_body": 4096}),
    );
    assert_eq!(shown["provenance"], "originated", "{shown:#}");
    assert!(
        shown["request_sent_body"]
            .as_str()
            .is_some_and(|b| b.contains(r#""qty":-1"#)),
        "the flow keeps the edit as the request sent: {shown:#}"
    );
    assert_eq!(engine.cli("intercept.queue.list", &json!({})), json!([]));
    drop(sim);
    drop(engine);
    testbed.shutdown();
}

#[test]
fn a_flow_forwarded_unchanged_stays_relayed_and_the_flow_says_so() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let testbed = Testbed::start().expect("testbed");
    let origin = testbed.http_addr();
    let engine = Running::start(tmp.path(), CONFIG);
    let reply = engine.post(origin, ORDER);
    let paused = engine.paused();
    let (mut sim, feed) = engine.tui();
    sim.key(Key::char('i'));
    sim.key(Key::char('f'));
    let reply = reply.recv_timeout(HANG).expect("the client's reply");
    assert!(reply.starts_with("HTTP/1.1 200"), "{reply}");
    let flow = paused["flow"].as_u64().expect("captured");
    let row = engine.finished(flow);
    let shown = engine.cli(
        "flows.show",
        &json!({"flow": flow.to_string(), "max_body": 4096}),
    );
    assert_eq!(shown["provenance"], "relayed", "{shown:#}");
    // In the TUI: the flow's Timing tab shows its provenance.
    sim.key(key(KeyCode::Esc));
    feed.commit(vec![row]);
    sim.event(&Event::Dirty);
    assert_eq!(sim.model().selected_flow(), Some(flow));
    sim.key(key(KeyCode::Tab));
    sim.key(key(KeyCode::Tab));
    let text = sim.screen(LARGE.0, LARGE.1).text();
    assert!(
        text.lines()
            .any(|l| l.contains("provenance") && l.contains("relayed")),
        "{text}"
    );
    drop(sim);
    drop(engine);
    testbed.shutdown();
}

#[test]
fn an_edit_to_an_out_of_scope_host_is_refused_and_the_flow_stays_paused_for_another_try() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let testbed = Testbed::start().expect("testbed");
    let origin = testbed.http_addr();
    let engine = Running::start(tmp.path(), CONFIG);
    let reply = engine.post(origin, ORDER);
    let paused = engine.paused();
    let before = connections(&testbed);
    let (mut sim, _feed) = engine.tui();
    sim.key(Key::char('i'));
    sim.key(key(KeyCode::Enter));
    // The target is absolute-form: name the other host in it and in Host.
    let other = teapot_testbed::endpoints::orders::OTHER_HOST;
    edit_host(&mut sim, other);
    sim.key(key(KeyCode::Up));
    sim.key(key(KeyCode::Home));
    sim.key(Key::ctrl('k'));
    sim.type_text(&format!(
        "POST http://{other}:{}/v1/orders HTTP/1.1",
        origin.port()
    ));
    assert!(
        sim.screen(LARGE.0, LARGE.1)
            .contains("Ctrl+s forward edited (1 unit)")
    );
    sim.key(Key::ctrl('s'));
    assert_eq!(
        top(&sim),
        Some("scope"),
        "{}",
        sim.screen(LARGE.0, LARGE.1).text()
    );
    let text = sim.screen(LARGE.0, LARGE.1).text();
    assert!(
        text.contains(&format!("Add {other} to scope and send?")),
        "{text}"
    );
    assert!(
        text.contains("Not forwarded (out-of-scope, exit 4)"),
        "{text}"
    );
    sim.key(key(KeyCode::Esc));
    assert_eq!(top(&sim), Some("intercept-edit"));
    // Still paused, nothing sent, nothing added.
    let queue = engine.cli("intercept.queue.list", &json!({}));
    assert_eq!(queue[0]["id"], paused["id"], "{queue:#}");
    assert_eq!(
        connections(&testbed),
        before,
        "no connection reached a peer"
    );
    assert!(reply.try_recv().is_err(), "the client is still waiting");
    let config = std::fs::read_to_string(tmp.path().join("p/.teapot/config.toml")).expect("config");
    assert!(!config.contains(other), "nothing added: {config}");

    // Another try: put the request back and forward it.
    sim.key(Key::ctrl('r'));
    assert!(
        sim.screen(LARGE.0, LARGE.1)
            .contains("Ctrl+s forward unchanged")
    );
    sim.key(Key::ctrl('s'));
    let reply = reply.recv_timeout(HANG).expect("the client's reply");
    assert!(reply.starts_with("HTTP/1.1 200"), "{reply}");
    assert_eq!(connections(&testbed), before + 1);
    assert_eq!(top(&sim), Some("intercept"));
    drop(sim);
    drop(engine);
    testbed.shutdown();
}

// ---- notices on the flow stream (bn-s1oc) ---------------------------------------

/// Sends Dirty until `f` holds (the bridge's own subscription sends it in
/// the real program; the simulator is driven by hand). No tick is sent, so
/// the queue's fallback read cannot be what makes `f` hold.
///
/// One more Dirty follows once `f` holds: `f` may read the bridge's store,
/// which the follower can fill after the last Dirty was handled, and the
/// table shows the store only from the next one (bn-191: seen under load).
fn until_dirty(
    sim: &mut Simulator<App>,
    what: &str,
    mut f: impl FnMut(&mut Simulator<App>) -> bool,
) {
    let began = Instant::now();
    loop {
        sim.event(&Event::Dirty);
        if f(sim) {
            sim.event(&Event::Dirty);
            return;
        }
        assert!(
            began.elapsed() < HANG,
            "{what}: {}",
            sim.screen(LARGE.0, LARGE.1).text()
        );
        thread::sleep(Duration::from_millis(10));
    }
}

/// The header line.
fn header(sim: &mut Simulator<App>) -> String {
    sim.screen(LARGE.0, LARGE.1)
        .text()
        .lines()
        .next()
        .unwrap_or_default()
        .to_owned()
}

/// The rows of flow `id` in the view: (state, count).
fn view_rows(sim: &Simulator<App>, id: u64) -> Vec<String> {
    sim.model()
        .bridge()
        .rows()
        .iter()
        .filter(|r| r.id == id)
        .map(|r| r.state.clone())
        .collect()
}

#[test]
fn a_pause_resume_and_drop_reach_the_table_and_the_header_without_the_poll() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let testbed = Testbed::start().expect("testbed");
    let origin = testbed.http_addr();
    let engine = Running::start(tmp.path(), CONFIG);
    let (bridge, feed) = Bridge::new(100);
    let attached = Attachment::start(engine.endpoint(), feed).expect("attach");
    let app = App::new(LogBuffer::default())
        .with_bridge(bridge)
        .with_client(SharedClient::new(attached.command_client()));
    // The fallback read is an hour away; the first tick (attach) reads the
    // queue once, empty. No tick follows.
    intercept::set_poll_every(&app, Duration::from_secs(3600));
    let mut sim = Simulator::new(app);
    sim.event(&Event::Tick);
    assert!(
        header(&mut sim).contains("intercept on "),
        "{}",
        header(&mut sim)
    );

    // A request pauses: its row, marked, and the header's count.
    let reply = engine.post(origin, ORDER);
    let paused = engine.paused();
    let flow = paused["flow"].as_u64().expect("captured");
    until_dirty(&mut sim, "the paused row and the count", |sim| {
        view_rows(sim, flow) == ["intercepted"]
            && sim
                .screen(LARGE.0, LARGE.1)
                .contains("intercept on, 1 held")
    });
    let screen = sim.screen(LARGE.0, LARGE.1);
    assert!(
        screen
            .text()
            .lines()
            .any(|l| l.contains('‖') && l.contains("/v1/orders")),
        "{}",
        screen.text()
    );
    // Enter on it opens the intercept editor on that flow.
    assert_eq!(sim.model().selected_flow(), Some(flow));
    sim.key(key(KeyCode::Enter));
    assert_eq!(top(&sim), Some("intercept-edit"));
    assert!(text_of(&sim).expect("loaded").ends_with(ORDER));
    sim.key(key(KeyCode::Esc));
    assert_eq!(top(&sim), None);

    // Another client forwards it: the row turns, then finishes, one row.
    engine.cli("intercept.queue.resume", &json!({"id": paused["id"]}));
    until_dirty(&mut sim, "the forwarded row and the count", |sim| {
        view_rows(sim, flow)
            .first()
            .is_some_and(|s| s != "intercepted")
            && header(sim).contains("intercept on ")
    });
    assert!(
        reply
            .recv_timeout(HANG)
            .expect("reply")
            .starts_with("HTTP/1.1 200")
    );
    until_dirty(&mut sim, "the finished row", |sim| {
        view_rows(sim, flow) == ["complete"]
    });

    // Another pauses and is dropped.
    let reply = engine.post(origin, ORDER);
    let paused = engine.paused();
    let second = paused["flow"].as_u64().expect("captured");
    until_dirty(&mut sim, "the second paused row", |sim| {
        view_rows(sim, second) == ["intercepted"]
            && sim
                .screen(LARGE.0, LARGE.1)
                .contains("intercept on, 1 held")
    });
    engine.cli("intercept.queue.drop", &json!({"id": paused["id"]}));
    until_dirty(&mut sim, "the dropped row and the count", |sim| {
        view_rows(sim, second)
            .first()
            .is_some_and(|s| s != "intercepted")
            && header(sim).contains("intercept on ")
    });
    assert!(
        reply
            .recv_timeout(HANG)
            .expect("reply")
            .starts_with("HTTP/1.1 502")
    );
    until_dirty(&mut sim, "the dropped flow's final row", |sim| {
        view_rows(sim, second) == ["error"]
    });
    assert_eq!(view_rows(&sim, flow), ["complete"], "one row per flow");
    drop(sim);
    drop(attached);
    drop(engine);
    testbed.shutdown();
}
