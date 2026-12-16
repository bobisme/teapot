//! Message view snapshots: JSON, HTML, XML, form; gzip decoded; escaping;
//! both forms of an edited flow; fetching as the selection moves.
//!
//! Most cases answer `flows.show` from a fake client with the reply shape the
//! engine gives. Two run against a real engine in this process, through its
//! proxy to an origin on loopback and its control socket: a gzip response
//! (decoded by the engine, shown with its coding) and a request a
//! `set-header` rule edited (both forms recorded and shown).
//!
//! Owner: bn-2un.

use std::fmt::Write as _;
use std::io::{Read as _, Write as _};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::Path;
use std::sync::mpsc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use teapot_api::commands::flows::FlowRow;
use teapot_api::registry::{ClientKind, CollectItems, Confirmation, Envelope};
use teapot_api::socket::client::{ClientConfig, Connection};
use teapot_api::socket::protocol::Hello;
use teapot_core::dirs::Env;
use teapot_engine::engine::{self, EngineError, EngineOptions, Started, Stopped};
use teapot_store::project::ProjectDir;
use teapot_tui::app::App;
use teapot_tui::app::client::{SharedClient, SocketClient};
use teapot_tui::bridge::{Bridge, Feed};
use teapot_tui::render_backend::{Attrs, Event, Key, KeyCode, LogBuffer, Simulator};
use teapot_tui::views::flows::message::{Form, Tab};

use super::support::{FakeClient, LARGE, SMALL, assert_snapshot, done};
use teapot_test_support::sock::bounded_within;

/// Hang guard for every wait: never a performance bound.
const HANG: Duration = Duration::from_secs(60);

fn row(id: u64, path: &str) -> FlowRow {
    serde_json::from_value(json!({
        "id": id, "state": "complete", "started_at": "2026-11-20T10:00:00Z",
        "websocket": false, "method": "GET", "scheme": "https", "host": "api.example.com",
        "port": 443, "path": path, "status": 200, "size": "1.2kb",
        "length": 1234, "type": "json", "time": "83ms", "time_ms": 83,
    }))
    .expect("a flow row")
}

fn info(kind: &str, content_type: &str, len: usize) -> Value {
    json!({
        "kind": kind, "content_type": content_type, "captured": len, "observed": len,
        "shown": len, "capture": "complete", "decoding": "as-stored", "whole": true,
        "binary": false, "omitted": null, "rest": null,
    })
}

/// A `flows show` reply for flow `id` with this response body.
fn detail(id: u64, kind: &str, content_type: &str, body: &str) -> Value {
    json!({
        "id": id, "state": "complete", "origin": "proxy", "provenance": "relayed",
        "method": "GET", "url": "https://api.example.com/v1/orders/7", "status": 200,
        "reason": "OK", "refused": null, "started_at": "2026-11-20T10:00:00Z",
        "time_ms": 83, "error": null, "tags": ["checkout"], "websocket_messages": null,
        "request_head": "GET /v1/orders/7 HTTP/1.1\nHost: api.example.com\nAccept: */*\nX-Trace-ID: abc",
        "request_body_info": {
            "kind": "empty", "content_type": null, "captured": 0, "observed": 0, "shown": 0,
            "capture": "none", "decoding": "as-stored", "whole": false, "binary": false,
            "omitted": "no body captured (a GET request has no body)", "rest": null,
        },
        "response_head": format!("HTTP/1.1 200 OK\nContent-Type: {content_type}\nContent-Length: {}\nServer: origin", body.len()),
        "response_body": body,
        "response_body_info": info(kind, content_type, body.len()),
        "response_representation": "physical_upstream",
    })
}

fn reply(value: Value) -> Envelope {
    Envelope { value, ..done() }
}

/// The app with a bridge and the fake client; `rows` arrive and the pane
/// fetches the selected (newest) one.
fn app_with_rows(client: &FakeClient, rows: Vec<FlowRow>) -> (Simulator<App>, Feed) {
    let (bridge, feed) = Bridge::new(100);
    let app = App::new(LogBuffer::default())
        .with_bridge(bridge)
        .with_client(client.handle());
    let mut sim = Simulator::new(app);
    feed.commit(rows);
    sim.event(&Event::Dirty);
    (sim, feed)
}

fn show_calls(client: &FakeClient) -> Vec<String> {
    client
        .calls()
        .into_iter()
        .filter(|c| c.command == "flows.show")
        .map(|c| c.args["flow"].as_str().unwrap_or("?").to_owned())
        .collect()
}

/// One response shown on the Response tab.
fn response_screen(kind: &str, content_type: &str, body: &str) -> Simulator<App> {
    let client = FakeClient::new();
    client.reply(Ok(reply(detail(7, kind, content_type, body))));
    let (mut sim, _feed) = app_with_rows(&client, vec![row(7, "/v1/orders/7")]);
    assert_eq!(show_calls(&client), ["7"]);
    sim.key(Key::new(KeyCode::Tab));
    assert_eq!(sim.model().message().tab(), Tab::Response);
    sim
}

#[test]
fn a_json_response_is_laid_out_and_highlighted() {
    let mut sim = response_screen(
        "json",
        "application/json",
        r#"{"order":7,"items":[{"sku":"tea","qty":2},{"sku":"cake","qty":1}],"paid":true,"note":null}"#,
    );
    let screen = sim.screen(LARGE.0, LARGE.1);
    assert!(screen.contains("\"sku\": \"tea\""), "{}", screen.text());
    assert_snapshot("message_json", &screen);
    // The key is coloured as a key, the string as a string.
    let (x, y) = screen.find("\"order\"").expect("the key");
    let (sx, sy) = screen.find("\"tea\"").expect("the string");
    assert_ne!(screen.style_at(x, y), screen.style_at(sx, sy));
    // Folding: `Z` folds everything below the top, `Z` again unfolds.
    sim.key(Key::char('Z'));
    let folded = sim.screen(LARGE.0, LARGE.1);
    assert!(!folded.contains("\"sku\": \"tea\""), "{}", folded.text());
    sim.key(Key::char('Z'));
    assert!(sim.screen(LARGE.0, LARGE.1).contains("\"sku\": \"tea\""));
    // And at the small size it still draws.
    assert!(sim.screen(SMALL.0, SMALL.1).contains("Response"));
}

#[test]
fn an_html_response_is_laid_out_one_tag_per_line() {
    let mut sim = response_screen(
        "html",
        "text/html; charset=utf-8",
        "<!doctype html><html><head><title>Orders</title></head><body><h1 class=\"big\">Order 7</h1><p>Tea &amp; cake</p></body></html>",
    );
    let screen = sim.screen(LARGE.0, LARGE.1);
    assert!(screen.contains("<h1 class=\"big\">"), "{}", screen.text());
    assert_snapshot("message_html", &screen);
}

#[test]
fn an_xml_response_is_tokenized() {
    let mut sim = response_screen(
        "xml",
        "application/xml",
        "<?xml version=\"1.0\"?><order id=\"7\"><!-- paid --><item sku=\"tea\">2</item><item sku=\"cake\">1</item></order>",
    );
    let screen = sim.screen(LARGE.0, LARGE.1);
    assert!(screen.contains("<item sku=\"tea\">"), "{}", screen.text());
    assert_snapshot("message_xml", &screen);
    let (x, y) = screen.find("item sku").expect("a tag");
    let (ax, ay) = screen.find("sku=").expect("an attribute");
    assert_ne!(
        screen.style_at(x, y),
        screen.style_at(ax, ay),
        "tag and attribute differ"
    );
}

#[test]
fn a_form_response_is_shown_as_fields() {
    let mut sim = response_screen(
        "form",
        "application/x-www-form-urlencoded",
        "order=7&item=tea&note=two+cups%2C+hot&empty=",
    );
    let screen = sim.screen(LARGE.0, LARGE.1);
    assert!(screen.contains("note = two cups, hot"), "{}", screen.text());
    assert_snapshot("message_form", &screen);
}

#[test]
fn a_body_with_an_escape_sequence_is_shown_escaped() {
    // A title change, a screen clear, a colour and a bidi override.
    let body = "ok \u{1b}]0;pwned\u{7}\u{1b}[2J\u{1b}[31mred\u{202e}txt";
    let mut sim = response_screen("text", "text/plain", body);
    let screen = sim.screen(LARGE.0, LARGE.1);
    let text = screen.text();
    assert!(
        text.contains("ok \\x1b]0;pwned\\x07\\x1b[2J\\x1b[31mred\\u{202e}txt"),
        "{text}"
    );
    assert!(!text.contains('\u{1b}') && !text.contains('\u{202e}'));
    // Escapes are drawn in their own style, so they never read as the text.
    let (x, y) = screen.find("\\x1b]0").expect("the escape");
    let style = screen.style_at(x, y).expect("a cell");
    assert!(style.attrs.contains(Attrs::REVERSE), "{style:?}");
}

#[test]
fn a_gzip_body_from_the_fake_names_its_coding() {
    let client = FakeClient::new();
    let mut d = detail(7, "json", "application/json", r#"{"a":1}"#);
    d["response_body_info"]["decoding"] = json!("decoded:gzip");
    d["response_head"] =
        json!("HTTP/1.1 200 OK\nContent-Encoding: gzip\nContent-Type: application/json");
    client.reply(Ok(reply(d)));
    let (mut sim, _feed) = app_with_rows(&client, vec![row(7, "/")]);
    sim.key(Key::new(KeyCode::Tab));
    let screen = sim.screen(LARGE.0, LARGE.1);
    assert!(screen.contains("decoded from gzip"), "{}", screen.text());
    assert!(screen.contains("\"a\": 1"), "{}", screen.text());
}

#[test]
fn truncated_and_interrupted_bodies_say_so() {
    for (capture, word) in [("truncated", "TRUNCATED"), ("interrupted", "INTERRUPTED")] {
        let client = FakeClient::new();
        let mut d = detail(7, "text", "text/plain", "partial");
        d["response_body_info"]["capture"] = json!(capture);
        d["response_body_info"]["whole"] = json!(false);
        d["response_body_info"]["observed"] = json!(1000);
        client.reply(Ok(reply(d)));
        let (mut sim, _feed) = app_with_rows(&client, vec![row(7, "/")]);
        sim.key(Key::new(KeyCode::Tab));
        let screen = sim.screen(LARGE.0, LARGE.1);
        assert!(screen.contains(word), "{}", screen.text());
        assert!(screen.contains("not the whole body"), "{}", screen.text());
    }
}

#[test]
fn an_edited_flow_from_the_fake_shows_both_forms() {
    let client = FakeClient::new();
    let mut d = detail(7, "json", "application/json", "{}");
    d["provenance"] = json!("originated");
    d["request_sent_representation"] = json!("physical_upstream");
    d["request_sent_head"] = json!(
        "GET /v1/orders/7 HTTP/1.1\nHost: api.example.com\nAccept: */*\nX-Trace-ID: abc\nX-Debug: 1"
    );
    client.reply(Ok(reply(d)));
    let (mut sim, _feed) = app_with_rows(&client, vec![row(7, "/")]);
    let screen = sim.screen(LARGE.0, LARGE.1);
    assert!(
        screen.contains("edited · [as the client sent it]"),
        "{}",
        screen.text()
    );
    assert!(!screen.contains("X-Debug"), "{}", screen.text());
    assert_snapshot("message_edited_client", &screen);
    sim.key(Key::char('u'));
    assert_eq!(sim.model().message().form(), Form::Sent);
    let screen = sim.screen(LARGE.0, LARGE.1);
    assert!(screen.contains("[physical upstream]"), "{}", screen.text());
    assert!(screen.contains("X-Debug: 1"), "{}", screen.text());
    assert!(screen.contains("body: as received"), "{}", screen.text());
}

#[test]
fn the_pane_follows_the_selection_and_fetches_once_per_flow() {
    let client = FakeClient::new();
    client.reply(Ok(reply(detail(
        2,
        "json",
        "application/json",
        "{\"n\":2}",
    ))));
    let (mut sim, feed) = app_with_rows(&client, vec![row(1, "/one"), row(2, "/two")]);
    assert_eq!(
        show_calls(&client),
        ["2"],
        "the newest is selected and fetched"
    );
    assert!(sim.screen(LARGE.0, LARGE.1).contains("/v1/orders/7"));
    // A Dirty that does not move the selection fetches nothing.
    sim.event(&Event::Dirty);
    assert_eq!(show_calls(&client), ["2"]);
    // Moving up fetches the flow it lands on.
    client.reply(Ok(reply(detail(
        1,
        "json",
        "application/json",
        "{\"n\":1}",
    ))));
    sim.key(Key::char('k'));
    assert_eq!(show_calls(&client), ["2", "1"]);
    assert_eq!(sim.model().message().shown().map(|(id, _)| id), Some(1));
    // A row that changes state is fetched again.
    let mut open = row(3, "/three");
    open.state = "open".to_owned();
    sim.key(Key::new(KeyCode::End));
    feed.commit(vec![open]);
    sim.event(&Event::Dirty);
    let calls = show_calls(&client);
    assert_eq!(calls.last().map(String::as_str), Some("3"), "{calls:?}");
    feed.commit(vec![row(3, "/three")]);
    sim.event(&Event::Dirty);
    let again = show_calls(&client);
    assert_eq!(again.len(), calls.len() + 1, "{again:?}");
}

#[test]
fn a_failed_fetch_is_said_and_not_retried_in_a_loop() {
    let client = FakeClient::new();
    client.reply(Err(teapot_api::registry::CommandError::system(
        "store-unreadable",
        "the store is locked",
    )));
    let (mut sim, _feed) = app_with_rows(&client, vec![row(5, "/")]);
    let screen = sim.screen(LARGE.0, LARGE.1);
    assert!(
        screen.contains("Not loaded: the store is locked"),
        "{}",
        screen.text()
    );
    sim.event(&Event::Dirty);
    assert_eq!(show_calls(&client), ["5"]);
}

#[test]
fn tabs_switch_by_key_and_click_and_timing_shows_the_facts() {
    let client = FakeClient::new();
    client.reply(Ok(reply(detail(7, "json", "application/json", "{}"))));
    let (mut sim, _feed) = app_with_rows(&client, vec![row(7, "/")]);
    let screen = sim.screen(LARGE.0, LARGE.1);
    let (x, y) = screen.find(" Timing ").expect("the tab");
    sim.click(x + 1, y);
    assert_eq!(sim.model().message().tab(), Tab::Timing);
    let screen = sim.screen(LARGE.0, LARGE.1);
    assert!(screen.contains("duration   83 ms"), "{}", screen.text());
    assert!(screen.contains("provenance relayed"), "{}", screen.text());
    sim.key(Key::new(KeyCode::Tab));
    assert!(sim.screen(LARGE.0, LARGE.1).contains("tags       checkout"));
    sim.key(Key::new(KeyCode::BackTab));
    assert_eq!(sim.model().message().tab(), Tab::Timing);
}

#[test]
fn a_long_body_scrolls_with_keys_and_the_wheel() {
    let body = (0..200).fold(String::new(), |mut s, i| {
        let _ = writeln!(s, "line {i}");
        s
    });
    let mut sim = response_screen("text", "text/plain", &body);
    let screen = sim.screen(LARGE.0, LARGE.1);
    assert!(screen.contains("line 0") && !screen.contains("line 150"));
    sim.key(Key::char('J'));
    assert_eq!(sim.model().message().scroll(), 1);
    let screen = sim.screen(LARGE.0, LARGE.1);
    let (x, y) = screen.find("line 20").expect("on screen");
    sim.event(&Event::Mouse(teapot_tui::render_backend::Mouse::new(
        teapot_tui::render_backend::MouseKind::ScrollDown,
        x,
        y,
    )));
    assert_eq!(sim.model().message().scroll(), 4);
    for _ in 0..50 {
        sim.key(Key::ctrl('d'));
        let _ = sim.screen(LARGE.0, LARGE.1);
    }
    let screen = sim.screen(LARGE.0, LARGE.1);
    assert!(
        screen.contains("line 199"),
        "scrolled to the end: {}",
        screen.text()
    );
}

// ---- against a real engine --------------------------------------------------

/// `{"order":7,"items":["tea","cake"],"paid":true}`, gzip-compressed.
const GZIP_JSON: [u8; 66] = [
    0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0xff, 0xab, 0x56, 0xca, 0x2f, 0x4a, 0x49,
    0x2d, 0x52, 0xb2, 0x32, 0xd7, 0x51, 0xca, 0x2c, 0x49, 0xcd, 0x2d, 0x56, 0xb2, 0x8a, 0x56, 0x2a,
    0x49, 0x4d, 0x54, 0xd2, 0x51, 0x4a, 0x4e, 0xcc, 0x4e, 0x55, 0x8a, 0xd5, 0x51, 0x2a, 0x48, 0xcc,
    0x4c, 0x51, 0xb2, 0x2a, 0x29, 0x2a, 0x4d, 0xad, 0x05, 0x00, 0xb7, 0xfd, 0xdf, 0x4c, 0x2e, 0x00,
    0x00, 0x00,
];

/// An origin on loopback that answers `count` requests with the gzip JSON.
fn origin(count: usize) -> (SocketAddr, JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    let thread = thread::spawn(move || {
        for stream in listener.incoming().take(count) {
            let Ok(stream) = stream else { continue };
            let mut stream = bounded_within(stream, HANG);
            let mut head = Vec::new();
            let mut byte = [0_u8; 1];
            while !head.ends_with(b"\r\n\r\n") && stream.read(&mut byte).is_ok_and(|n| n == 1) {
                head.push(byte[0]);
            }
            let mut reply = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                GZIP_JSON.len()
            )
            .into_bytes();
            reply.extend_from_slice(&GZIP_JSON);
            let _ = stream.write_all(&reply);
        }
    });
    (addr, thread)
}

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

    fn get(&self, origin: SocketAddr, path: &str) {
        let mut stream = bounded_within(
            TcpStream::connect(self.started.listener).expect("connect"),
            HANG,
        );
        write!(
            stream,
            "GET http://{origin}{path} HTTP/1.1\r\nhost: {origin}\r\naccept-encoding: gzip\r\nconnection: close\r\n\r\n"
        )
        .expect("write");
        let mut reply = Vec::new();
        stream.read_to_end(&mut reply).expect("read");
    }

    /// Waits until the store has a finished flow; its row.
    fn stored(&self) -> FlowRow {
        let began = Instant::now();
        let mut cli = self.connect(ClientKind::Cli);
        loop {
            let listed = cli
                .call(
                    "flows.list",
                    &json!({}),
                    Confirmation::None,
                    &mut CollectItems::default(),
                )
                .expect("flows list");
            let rows: Vec<FlowRow> = serde_json::from_value(listed.value).expect("rows");
            if let Some(row) = rows.into_iter().find(|r| r.state == "complete") {
                return row;
            }
            assert!(began.elapsed() < HANG, "no finished flow");
            thread::sleep(Duration::from_millis(20));
        }
    }

    /// The TUI on this engine, with the store holding `row`.
    fn tui(&self, row: FlowRow) -> Simulator<App> {
        let (bridge, feed) = Bridge::new(100);
        let client = SharedClient::new(SocketClient::new(self.connect(ClientKind::Tui)));
        let mut sim = Simulator::new(
            App::new(LogBuffer::default())
                .with_bridge(bridge)
                .with_client(client),
        );
        feed.commit(vec![row]);
        sim.event(&Event::Dirty);
        sim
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

#[test]
fn a_gzip_body_through_the_engine_is_shown_decoded_with_the_coding_noted() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let (origin, served) = origin(1);
    let engine = Running::start(tmp.path(), "");
    engine.get(origin, "/order");
    let row = engine.stored();
    let mut sim = engine.tui(row);
    sim.key(Key::new(KeyCode::Tab));
    let screen = sim.screen(LARGE.0, LARGE.1);
    let text = screen.text();
    assert!(text.contains("Content-Encoding: gzip"), "{text}");
    assert!(text.contains("decoded from gzip"), "{text}");
    assert!(
        text.contains("\"items\": ["),
        "the decoded JSON, laid out: {text}"
    );
    assert!(text.contains("\"cake\""), "{text}");
    drop(engine);
    served.join().expect("origin");
}

#[test]
fn a_request_a_rule_edited_shows_what_the_client_sent_and_what_went_upstream() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let (origin, served) = origin(1);
    let config = "\n[[scope]]\nhost = \"127.0.0.1\"\n\n[[rules]]\nname = \"debug\"\nkind = \"set-header\"\nheader = \"X-Debug\"\nvalue = \"1\"\n";
    let engine = Running::start(tmp.path(), config);
    engine.get(origin, "/edited");
    let row = engine.stored();
    let mut sim = engine.tui(row);
    let screen = sim.screen(LARGE.0, LARGE.1);
    let text = screen.text();
    assert!(text.contains("edited · [as the client sent it]"), "{text}");
    assert!(
        !text.contains("X-Debug"),
        "the client did not send it: {text}"
    );
    sim.key(Key::char('u'));
    let text = sim.screen(LARGE.0, LARGE.1).text();
    assert!(text.contains("[physical upstream]"), "{text}");
    assert!(text.contains("X-Debug: 1"), "{text}");
    drop(engine);
    served.join().expect("origin");
}

#[test]
fn a_rebuilt_request_is_labelled_logical_with_no_physical_claim() {
    let client = FakeClient::new();
    let mut d = detail(7, "json", "application/json", "{}");
    d["provenance"] = json!("originated");
    d["request_sent_representation"] = json!("logical_checked");
    d["request_sent_head"] =
        json!("GET /v1/orders/7 HTTP/1.1\nHost: api.example.com\nX-Kept: logical");
    client.reply(Ok(reply(d)));
    let (mut sim, _feed) = app_with_rows(&client, vec![row(7, "/")]);
    sim.key(Key::char('u'));
    let text = sim.screen(LARGE.0, LARGE.1).text();
    assert!(
        text.contains("[logical checked · physical form unavailable]"),
        "{text}"
    );
    assert!(!text.contains("as sent upstream"), "{text}");
    assert!(text.contains("X-Kept: logical"), "{text}");
}

#[test]
fn a_missing_sent_representation_is_labelled_unknown_not_physical() {
    let client = FakeClient::new();
    let mut d = detail(7, "json", "application/json", "{}");
    d["provenance"] = json!("originated");
    d["request_sent_head"] = json!("GET / HTTP/1.1\nHost: api.example.com\nX-Old: 1");
    client.reply(Ok(reply(d)));
    let (mut sim, _feed) = app_with_rows(&client, vec![row(7, "/")]);
    sim.key(Key::char('u'));
    let text = sim.screen(LARGE.0, LARGE.1).text();
    assert!(
        text.contains("[captured sent form · physical form unknown]"),
        "{text}"
    );
    assert!(!text.contains("[physical upstream]"), "{text}");
}

#[test]
fn a_rebuilt_response_is_labelled_logical_with_no_origin_wire_claim() {
    let client = FakeClient::new();
    let mut d = detail(7, "json", "application/json", "{}");
    d["response_representation"] = json!("parsed_rebuilt");
    client.reply(Ok(reply(d)));
    let (mut sim, _feed) = app_with_rows(&client, vec![row(7, "/")]);
    sim.key(Key::new(KeyCode::Tab));
    let text = sim.screen(LARGE.0, LARGE.1).text();
    assert!(
        text.contains("parsed/rebuilt response · physical origin form unavailable"),
        "{text}"
    );
    assert!(!text.contains("as the server sent it"), "{text}");
}

#[test]
fn a_missing_response_representation_is_unknown_not_physical() {
    let client = FakeClient::new();
    let mut d = detail(7, "json", "application/json", "{}");
    d.as_object_mut()
        .expect("detail object")
        .remove("response_representation");
    client.reply(Ok(reply(d)));
    let (mut sim, _feed) = app_with_rows(&client, vec![row(7, "/")]);
    sim.key(Key::new(KeyCode::Tab));
    let text = sim.screen(LARGE.0, LARGE.1).text();
    assert!(
        text.contains("response representation unknown · not physical origin evidence"),
        "{text}"
    );
    assert!(!text.contains("physical upstream"), "{text}");
}

/// bn-1yzh: a JWT `flows show` refused (a key twice) gets one line under
/// the head with the reason, on its side only; no claim of it is shown.
#[test]
fn a_refused_jwt_is_shown_with_its_reason() {
    let client = FakeClient::new();
    let mut d = detail(7, "json", "application/json", "{}");
    d["refused_jwts"] = json!([{
        "at": "request header authorization",
        "reason": "duplicate-key",
        "message": "the token's payload has a duplicate key in an object",
    }]);
    client.reply(Ok(reply(d)));
    let (mut sim, _feed) = app_with_rows(&client, vec![row(7, "/v1/orders/7")]);
    let text = sim.screen(LARGE.0, LARGE.1).text();
    // The line wraps in the detail pane: read it joined.
    let joined: String = text
        .lines()
        .filter_map(|l| l.split_once('│').map(|(_, right)| right.trim_end()))
        .collect();
    assert!(
        joined.contains(
            "jwt · request header authorization · not decoded: the token's payload has a duplicate key in an object (duplicate-key)"
        ),
        "{text}"
    );
    assert!(!text.contains("NOT verified"), "{text}");
    sim.key(Key::new(KeyCode::Tab));
    assert!(!sim.screen(LARGE.0, LARGE.1).contains("not decoded"));
}

/// `{"alg":"HS256","typ":"JWT"}.{"sub":"42","exp":1700000000}.<"signature">`
const TOKEN: &str =
    "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiI0MiIsImV4cCI6MTcwMDAwMDAwMH0.c2lnbmF0dXJl";

/// bn-drg4: a JWT in an Authorization header or a cookie is decoded under
/// the head, marked unverified, with its expiry; the signature is a size.
#[test]
fn a_jwt_in_a_header_or_cookie_is_decoded_and_marked_unverified() {
    let client = FakeClient::new();
    let mut d = detail(7, "json", "application/json", "{}");
    d["request_head"] = json!(format!(
        "GET /v1/orders/7 HTTP/1.1\nHost: api.example.com\nAuthorization: Bearer {TOKEN}\nCookie: session={TOKEN}"
    ));
    let one = |at: &str| {
        json!({
            "at": at,
            "header": {"alg": "HS256", "typ": "JWT"},
            "claims": {"sub": "42", "exp": 1_700_000_000},
            "summary": {
                "alg": "HS256", "typ": "JWT", "exp": 1_700_000_000,
                "expires_at": "2023-11-14T22:13:20Z", "issued_at": null,
                "not_before": null, "signature_bytes": 9, "verified": false,
            },
            "expired_when_sent": true,
            "note": "decoded only; the signature was not checked, so no claim is trusted",
        })
    };
    d["jwts"] = json!([
        one("request header authorization"),
        one("request cookie session")
    ]);
    client.reply(Ok(reply(d)));
    let (mut sim, _feed) = app_with_rows(&client, vec![row(7, "/v1/orders/7")]);
    assert_eq!(sim.model().message().tab(), Tab::Request);
    let screen = sim.screen(LARGE.0, LARGE.1);
    assert_snapshot("message_jwt", &screen);
    let text = screen.text();
    assert!(
        text.contains("jwt · request header authorization · decoded, NOT verified"),
        "{text}"
    );
    assert!(text.contains("jwt · request cookie session"), "{text}");
    assert!(text.contains(r#"{"alg":"HS256","typ":"JWT"}"#), "{text}");
    assert!(
        text.contains("2023-11-14T22:13:20Z · expired when sent"),
        "{text}"
    );
    assert!(text.contains("9 bytes, not checked"), "{text}");
    // The signature segment shows only where the head holds it (twice, as
    // wrapped rows of the two raw headers), never in the decoded lines.
    assert_eq!(text.matches("c2lnbmF0dXJl").count(), 2, "{text}");
    // The Response tab carries none of it.
    sim.key(Key::new(KeyCode::Tab));
    assert!(!sim.screen(LARGE.0, LARGE.1).contains("NOT verified"));
}
