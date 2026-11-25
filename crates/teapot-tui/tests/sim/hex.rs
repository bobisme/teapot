//! Hex view snapshot, copy via OSC 52 or a toast.
//!
//! Also the whole-body view of a 20 MB body (bounded work per key, bounded
//! memory) and the flow's note on the Notes tab. A fake command client serves
//! one flow from bytes in memory, the way the engine answers `flows show`
//! (`--offset`, `--max-body`, `--base64` windows) and `flows export --as
//! curl`.
//!
//! Owner: bn-1ti.

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use teapot_api::commands::flows::FlowRow;
use teapot_api::registry::{CommandError, Envelope, ItemSink};
use teapot_core::codec_text::b64;
use teapot_tui::app::App;
use teapot_tui::app::client::{Call, CommandClient, SharedClient};
use teapot_tui::bridge::{Bridge, Feed};
use teapot_tui::render_backend::clipboard::{Clipboard, MAX_COPY, Recorded};
use teapot_tui::render_backend::{Event, Key, KeyCode, LogBuffer, Screen, Simulator};
use teapot_tui::views::flows::large_body::{
    MAX_WINDOWS, Mode, SCAN_WINDOW, SEGMENT, STRIDE, WINDOW,
};
use teapot_tui::views::flows::message::Tab;

use super::support::{LARGE, SMALL, assert_snapshot, done};

const URL: &str = "https://api.example.com/v1/orders/7";

const CURL: &str =
    "curl -X GET -H 'Authorization: Bearer s3cret' 'https://api.example.com/v1/orders/7'";

/// The flow the fake serves: flow 7, a GET with this response body.
#[derive(Debug, Clone)]
struct Flow {
    body: Arc<Vec<u8>>,
    kind: &'static str,
    binary: bool,
    note: Option<&'static str>,
    response_representation: Option<&'static str>,
    request_sent: bool,
    request_sent_representation: Option<&'static str>,
}

/// Serves [`Flow`] as the engine would, and records the calls.
#[derive(Debug, Clone)]
struct FlowClient {
    flow: Flow,
    calls: Arc<Mutex<Vec<Call>>>,
}

impl FlowClient {
    fn new(flow: Flow) -> Self {
        Self {
            flow,
            calls: Arc::default(),
        }
    }

    fn calls(&self) -> Vec<Call> {
        self.calls.lock().expect("lock").clone()
    }

    fn handle(&self) -> SharedClient {
        SharedClient::new(self.clone())
    }

    fn show(&self, args: &Value) -> Value {
        let body = &self.flow.body;
        let len = body.len() as u64;
        let offset = args["offset"].as_u64().unwrap_or(0).min(len);
        let max = args["max_body"].as_u64().expect("max_body");
        let end = (offset + max).min(len);
        let window =
            &body[usize::try_from(offset).expect("fits")..usize::try_from(end).expect("fits")];
        let base64 = args["base64"].as_bool().unwrap_or(false);
        let included = base64 || !self.flow.binary;
        let cut = end < len;
        let mut detail = json!({
            "id": 7, "state": "complete", "origin": "proxy", "provenance": "relayed",
            "method": "GET", "url": URL, "status": 200, "reason": "OK", "refused": null,
            "started_at": "2026-11-20T10:00:00Z", "time_ms": 83, "error": null,
            "tags": ["checkout"], "websocket_messages": null,
            "request_head": "GET /v1/orders/7 HTTP/1.1\nHost: api.example.com\nAccept: */*\nX-Trace-ID: abc",
            "request_body_info": {
                "kind": "none", "content_type": null, "captured": 0, "observed": null,
                "shown": 0, "capture": "none", "decoding": "as-stored", "whole": false,
                "binary": false, "omitted": "no body captured (a GET request has no body)",
                "rest": null,
            },
            "response_head": format!("HTTP/1.1 200 OK\nContent-Type: application/octet-stream\nContent-Length: {len}\nServer: origin"),
            "response_body_info": {
                "kind": self.flow.kind, "content_type": "application/octet-stream",
                "captured": len, "observed": len,
                "shown": if included { end - offset } else { 0 },
                "capture": "complete", "decoding": "as-stored",
                "whole": included && !cut && offset == 0, "binary": self.flow.binary,
                "omitted": if included { Value::Null } else { json!("binary (image) body: left out of text; --binary includes it as base64") },
                "rest": if cut || !included { json!("teapot flows show 7 --part response --max-body 1048576") } else { Value::Null },
            },
        });
        if let Some(note) = self.flow.note {
            detail["note"] = json!(note);
        }
        if let Some(representation) = self.flow.response_representation {
            detail["response_representation"] = json!(representation);
        }
        if self.flow.request_sent {
            detail["request_sent_head"] = detail["request_head"].clone();
            detail["request_sent_body_info"] = detail["response_body_info"].clone();
            if let Some(representation) = self.flow.request_sent_representation {
                detail["request_sent_representation"] = json!(representation);
            }
            if base64 {
                detail["request_sent_body_base64"] =
                    json!(b64::encode(window, false, usize::MAX).expect("encodes"));
            } else if included {
                detail["request_sent_body"] = json!(String::from_utf8_lossy(window));
            }
        }
        if base64 {
            detail["response_body_base64"] =
                json!(b64::encode(window, false, usize::MAX).expect("encodes"));
        } else if included {
            detail["response_body"] = json!(String::from_utf8_lossy(window));
        }
        detail
    }
}

impl CommandClient for FlowClient {
    fn invoke(
        &mut self,
        call: &Call,
        _items: &mut (dyn ItemSink + Send),
    ) -> Result<Envelope, CommandError> {
        self.calls.lock().expect("lock").push(call.clone());
        let value = match call.command.as_str() {
            "flows.show" => self.show(&call.args),
            "flows.export" => json!({
                "format": "curl", "flows": [7], "redacted": false,
                "bytes": CURL.len(), "content": CURL,
            }),
            _ => json!({}),
        };
        Ok(Envelope { value, ..done() })
    }
}

fn row() -> FlowRow {
    serde_json::from_value(json!({
        "id": 7, "state": "complete", "started_at": "2026-11-20T10:00:00Z",
        "websocket": false, "method": "GET", "scheme": "https", "host": "api.example.com",
        "port": 443, "path": "/v1/orders/7", "status": 200, "size": "1.2kb",
        "length": 1234, "type": "json", "time": "83ms", "time_ms": 83,
    }))
    .expect("a flow row")
}

/// The app showing flow 7 from `client`, on the Response tab.
fn app_on(client: &FlowClient) -> (Simulator<App>, Feed) {
    let (bridge, feed) = Bridge::new(100);
    let app = App::new(LogBuffer::default())
        .with_bridge(bridge)
        .with_client(client.handle());
    let mut sim = Simulator::new(app);
    feed.commit(vec![row()]);
    sim.event(&Event::Dirty);
    sim.key(Key::new(KeyCode::Tab));
    assert_eq!(sim.model().message().tab(), Tab::Response);
    (sim, feed)
}

fn flow(body: Vec<u8>, kind: &'static str, binary: bool) -> Flow {
    Flow {
        body: Arc::new(body),
        kind,
        binary,
        note: None,
        response_representation: None,
        request_sent: false,
        request_sent_representation: None,
    }
}

fn toasts(sim: &Simulator<App>) -> Vec<String> {
    sim.model()
        .shell()
        .toasts()
        .items()
        .iter()
        .map(|t| t.text.clone())
        .collect()
}

/// The OSC 52 sequence for `text`.
fn osc52(text: &str) -> Vec<u8> {
    let encoded = b64::encode(text.as_bytes(), false, usize::MAX).expect("encodes");
    format!("\x1b]52;c;{encoded}\x07").into_bytes()
}

fn chord(sim: &mut Simulator<App>, keys: &str) {
    for c in keys.chars() {
        sim.key(Key::char(c));
    }
}

fn assert_inert(screen: &Screen) {
    let text = screen.text();
    assert!(
        !text.chars().any(|c| c.is_control() && c != '\n'),
        "a control character reached the screen:\n{text}"
    );
}

// --- Hex view --------------------------------------------------------------

/// A PNG's first bytes, then text with an escape sequence, then zeros.
fn binary_body() -> Vec<u8> {
    let mut body = b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR".to_vec();
    body.extend_from_slice(b"tea \x1b]0;pwned\x07\x1b[2J cake");
    body.extend_from_slice(&[0_u8; 40]);
    body.extend_from_slice(b"end");
    body
}

#[test]
fn the_hex_view_shows_offset_hex_and_ascii() {
    let body = binary_body();
    let len = body.len();
    let client = FlowClient::new(flow(body, "image", true));
    let (mut sim, _feed) = app_on(&client);
    sim.key(Key::char('x'));
    assert_eq!(
        sim.model().body_view().open().map(|(_, mode)| mode),
        Some(Mode::Hex)
    );
    let screen = sim.screen(LARGE.0, LARGE.1);
    assert!(
        // The pane at 160 columns is 63 wide: 8 bytes a row.
        screen.contains("00000000  89 50 4e 47 0d 0a 1a 0a  .PNG....")
            && screen.contains("00000008  00 00 00 0d 49 48 44 52  ....IHDR"),
        "{}",
        screen.text()
    );
    let header = format!("hex · {len} bytes · image");
    assert!(screen.contains(&header), "{}", screen.text());
    assert!(
        screen.contains("response representation unknown · not physical origin evidence"),
        "{}",
        screen.text()
    );
    assert_inert(&screen);
    assert_snapshot("hex_view", &screen);
    // The windows were read through the registry, as bytes.
    let windowed = client
        .calls()
        .into_iter()
        .filter(|c| c.args["base64"] == true)
        .count();
    assert_eq!(windowed, 1, "one window holds the whole body");
    // The small screen still draws it, fewer bytes per row.
    let small = sim.screen(SMALL.0, SMALL.1);
    assert!(small.contains("00000000"), "{}", small.text());
    assert_inert(&small);
    // `x` again closes it; the message pane is back.
    sim.key(Key::char('x'));
    assert!(sim.model().body_view().open().is_none());
    assert!(!sim.screen(LARGE.0, LARGE.1).contains("00000000  89 50"));
}

#[test]
fn hex_and_whole_body_switch_and_follow_the_tab() {
    let client = FlowClient::new(flow(b"line one\nline two\n".to_vec(), "text", false));
    let (mut sim, _feed) = app_on(&client);
    sim.key(Key::char('w'));
    let text = sim.screen(LARGE.0, LARGE.1);
    assert!(
        text.contains("whole body · 18 bytes · 2 rows"),
        "{}",
        text.text()
    );
    assert!(
        text.contains("response representation unknown · not physical origin evidence"),
        "{}",
        text.text()
    );
    sim.key(Key::char('x'));
    let hex = sim.screen(LARGE.0, LARGE.1);
    assert!(hex.contains("6c 69 6e 65 20 6f 6e 65"), "{}", hex.text());
    assert!(
        hex.contains("response representation unknown · not physical origin evidence"),
        "{}",
        hex.text()
    );
    // On another tab the message pane shows; back on Response the view does.
    sim.key(Key::new(KeyCode::Tab));
    assert!(!sim.screen(LARGE.0, LARGE.1).contains("6c 69 6e 65"));
    sim.key(Key::new(KeyCode::BackTab));
    assert!(sim.screen(LARGE.0, LARGE.1).contains("6c 69 6e 65"));
}

#[test]
fn whole_and_hex_headers_keep_typed_request_and_response_provenance() {
    for (representation, expected) in [
        ("physical_upstream", "physical upstream response form"),
        (
            "parsed_rebuilt",
            "parsed/rebuilt response · physical origin form unavailable",
        ),
    ] {
        let mut served = flow(b"response".to_vec(), "text", false);
        served.response_representation = Some(representation);
        let client = FlowClient::new(served);
        let (mut sim, _feed) = app_on(&client);
        sim.key(Key::char('w'));
        assert!(sim.screen(LARGE.0, LARGE.1).contains(expected));
        sim.key(Key::char('x'));
        assert!(sim.screen(LARGE.0, LARGE.1).contains(expected));
    }

    for (representation, expected) in [
        (Some("physical_upstream"), "physical upstream request form"),
        (
            Some("logical_checked"),
            "logical checked request · physical upstream form unavailable",
        ),
        (
            None,
            "request representation unknown · not physical upstream evidence",
        ),
    ] {
        let mut served = flow(b"request".to_vec(), "text", false);
        served.response_representation = Some("physical_upstream");
        served.request_sent = true;
        served.request_sent_representation = representation;
        let client = FlowClient::new(served);
        let (mut sim, _feed) = app_on(&client);
        sim.key(Key::new(KeyCode::BackTab));
        sim.key(Key::char('u'));
        sim.key(Key::char('w'));
        assert!(sim.screen(LARGE.0, LARGE.1).contains(expected));
        sim.key(Key::char('x'));
        assert!(sim.screen(LARGE.0, LARGE.1).contains(expected));
    }
}

// --- A 20 MB body ----------------------------------------------------------

/// 20 MiB of numbered lines of 1 to 300 bytes, with a long line in the
/// middle; `(body, lines)`.
fn twenty_megabytes() -> (Vec<u8>, u64) {
    let target = 20 * 1024 * 1024;
    let mut body = Vec::with_capacity(target + 400);
    let mut n = 0_u64;
    while body.len() < target {
        let pad = usize::try_from(n * 7919 % 280).expect("fits");
        body.extend_from_slice(format!("line {n:07} ").as_bytes());
        body.extend(std::iter::repeat_n(b'a' + (n % 26) as u8, pad));
        body.push(b'\n');
        n += 1;
    }
    (body, n)
}

#[test]
fn a_20_mb_body_scrolls_with_bounded_work_and_memory() {
    let (body, lines) = twenty_megabytes();
    let total = body.len() as u64;
    let client = FlowClient::new(flow(body, "text", false));
    let (mut sim, _feed) = app_on(&client);
    // The pane itself fetched 256 KiB and says CUT.
    let pane = sim.screen(LARGE.0, LARGE.1);
    assert!(pane.contains("CUT at 262,144 bytes"), "{}", pane.text());
    let before = client.calls().len();
    sim.key(Key::char('w'));
    let index = sim.model().body_view().index().cloned().expect("indexed");
    assert_eq!(index.total, total);
    assert_eq!(index.rows, lines, "every line is a row (all are short)");
    // The index read the body once, a window at a time.
    let scan: Vec<Call> = client.calls()[before..].to_vec();
    assert_eq!(
        scan.len() as u64,
        total / SCAN_WINDOW + 1,
        "one pass of {SCAN_WINDOW}-byte windows"
    );
    assert!(scan.iter().all(|c| c.args["max_body"] == SCAN_WINDOW));

    let screen = sim.screen(LARGE.0, LARGE.1);
    assert!(screen.contains("line 0000000 "), "{}", screen.text());
    // Per key: the frame walks a bounded number of bytes, whatever the
    // size, and the windows held stay bounded.
    let screen_rows = u64::from(LARGE.1);
    let bound = (2 * STRIDE + 4 * screen_rows) * (SEGMENT + 4);
    let check = |sim: &mut Simulator<App>, what: &str| {
        let screen = sim.screen(LARGE.0, LARGE.1);
        let stats = sim.model().body_view().last_draw();
        assert!(
            stats.walked <= bound,
            "{what}: walked {} > {bound}",
            stats.walked
        );
        assert!(!stats.missing, "{what}: bytes missing\n{}", screen.text());
        assert!(
            sim.model().body_view().cached_bytes() <= MAX_WINDOWS as u64 * WINDOW,
            "{what}: {} bytes held",
            sim.model().body_view().cached_bytes()
        );
        assert_inert(&screen);
        screen
    };
    for i in 0..40 {
        sim.key(Key::char('J'));
        check(&mut sim, &format!("J {i}"));
    }
    assert_eq!(sim.model().body_view().position(), Some(40));
    // The end of the body: its last line, numbered as the generator wrote it.
    sim.key(Key::char('>'));
    let end = check(&mut sim, "end");
    let last = format!("line {:07} ", lines - 1);
    assert!(end.contains(&last), "{}", end.text());
    let at_end = client.calls().len();
    for i in 0..60 {
        sim.key(Key::ctrl('u'));
        check(&mut sim, &format!("Ctrl+u {i}"));
    }
    // Scrolling back ~1,300 rows (well under a window) fetched only the
    // windows it crossed into, never the body again.
    let fetched = client.calls()[at_end..].to_vec();
    assert!(fetched.len() <= 3, "{} fetches", fetched.len());
    assert!(fetched.iter().all(|c| c.args["max_body"] == WINDOW));
    // A middle row is the right line.
    let top = sim.model().body_view().position().expect("open");
    let mid = check(&mut sim, "middle");
    assert!(mid.contains(&format!("line {top:07} ")), "{}", mid.text());
    // Hex of the same body, at its end.
    sim.key(Key::char('x'));
    sim.key(Key::char('>'));
    let hex = check(&mut sim, "hex end");
    assert!(
        hex.contains(&format!("{:08x}", (total - 1) / 8 * 8)),
        "{}",
        hex.text()
    );
}

/// Key-to-paint on a 20 MB body, in wall time: run by hand
/// (`cargo test -p teapot-tui --test sim -- --ignored --nocapture
/// key_to_paint`). No assertion on time (CI machines vary); the bounded
/// work above is the test.
#[test]
#[ignore = "a benchmark: prints wall-clock numbers"]
fn key_to_paint_on_a_20_mb_body() {
    let (body, _) = twenty_megabytes();
    let client = FlowClient::new(flow(body, "text", false));
    let (mut sim, _feed) = app_on(&client);
    sim.key(Key::char('w'));
    sim.screen(LARGE.0, LARGE.1);
    let mut times = Vec::new();
    for i in 0..600 {
        let key = if i % 200 < 150 {
            Key::char('J')
        } else {
            Key::ctrl('d')
        };
        let start = Instant::now();
        sim.key(key);
        sim.screen(LARGE.0, LARGE.1);
        times.push(start.elapsed());
    }
    times.sort();
    let at = |q: usize| times[(times.len() - 1) * q / 100];
    println!(
        "key-to-paint over {} keys: median {:?}, p99 {:?}, max {:?}",
        times.len(),
        at(50),
        at(99),
        times.last().copied().unwrap_or(Duration::ZERO)
    );
}

// --- Copy ------------------------------------------------------------------

fn copying(osc52: bool, body: &[u8]) -> (Simulator<App>, FlowClient, Recorded, Feed) {
    let client = FlowClient::new(flow(body.to_vec(), "text", false));
    let (mut sim, feed) = app_on(&client);
    let (clipboard, recorded) = Clipboard::recording(osc52);
    sim.model_mut().set_clipboard(clipboard);
    (sim, client, recorded, feed)
}

#[test]
fn copy_emits_osc_52_on_a_capable_terminal() {
    let (mut sim, client, recorded, _feed) = copying(true, b"ok \x1b[2J");
    chord(&mut sim, "yu");
    assert_eq!(recorded.bytes(), osc52(URL));
    assert!(
        toasts(&sim).iter().any(|t| t.starts_with("Copied the URL")),
        "{:?}",
        toasts(&sim)
    );
    // The body: the escape byte travels inside the base64 only.
    chord(&mut sim, "yb");
    let mut want = osc52(URL);
    want.extend(osc52("ok \x1b[2J"));
    assert_eq!(recorded.bytes(), want);
    // The flow as curl: a complete export, and the toast says so.
    chord(&mut sim, "yc");
    assert!(client.calls().iter().any(|c| c.command == "flows.export"
        && c.args["as"] == "curl"
        && c.args["flows"] == json!(["7"])));
    want.extend(osc52(CURL));
    assert_eq!(recorded.bytes(), want);
    assert!(
        toasts(&sim)
            .iter()
            .any(|t| t.starts_with("Copied flow 7 as curl") && t.contains("credentials")),
        "{:?}",
        toasts(&sim)
    );
    // A header value, picked from the list.
    chord(&mut sim, "yh");
    assert_eq!(sim.model().overlays().top(), Some("copy.header"));
    let picker = sim.screen(LARGE.0, LARGE.1);
    assert!(
        picker.contains("Content-Type: application/octet-stream"),
        "{}",
        picker.text()
    );
    sim.key(Key::char('j'));
    sim.key(Key::new(KeyCode::Enter));
    assert!(sim.model().overlays().is_empty());
    want.extend(osc52("7"));
    assert_eq!(recorded.bytes(), want, "the Content-Length value");
}

#[test]
fn copy_on_a_terminal_without_osc_52_is_a_toast() {
    let (mut sim, client, recorded, _feed) = copying(false, b"ok");
    chord(&mut sim, "yu");
    chord(&mut sim, "yc");
    assert_eq!(recorded.bytes(), b"", "nothing reached the terminal");
    let said = toasts(&sim);
    assert!(
        said.iter()
            .any(|t| t.starts_with("Not copied: this terminal does not take OSC 52")),
        "{said:?}"
    );
    assert!(
        said.iter()
            .any(|t| t.contains("teapot flows export 7 --as curl")),
        "{said:?}"
    );
    assert!(
        !client.calls().iter().any(|c| c.command == "flows.export"),
        "no export is fetched for a copy that cannot happen"
    );
    let screen = sim.screen(LARGE.0, LARGE.1);
    assert!(screen.contains("Not copied"), "{}", screen.text());
}

#[test]
fn a_body_over_the_cap_is_not_copied_and_says_how_to_get_it() {
    let (mut sim, _client, recorded, _feed) = copying(true, &vec![b'x'; MAX_COPY + 1]);
    chord(&mut sim, "yb");
    assert_eq!(recorded.bytes(), b"");
    let said = toasts(&sim);
    assert!(
        said.iter()
            .any(|t| t.contains("over the 49152-byte copy limit")
                && t.contains("teapot flows export 7 --as raw --part response")),
        "{said:?}"
    );
}

// --- Notes -----------------------------------------------------------------

#[test]
fn the_notes_tab_shows_the_flows_note() {
    let mut f = flow(b"ok".to_vec(), "text", false);
    f.note = Some("check the Origin header\n\u{1b}[31mthen the CSRF token");
    let client = FlowClient::new(f);
    let (mut sim, _feed) = app_on(&client);
    sim.key(Key::new(KeyCode::Tab));
    sim.key(Key::new(KeyCode::Tab));
    assert_eq!(sim.model().message().tab(), Tab::Notes);
    let screen = sim.screen(LARGE.0, LARGE.1);
    assert!(
        screen.contains("note       check the Origin header"),
        "{}",
        screen.text()
    );
    assert!(
        screen.contains("\\x1b[31mthen the CSRF token"),
        "{}",
        screen.text()
    );
    assert_inert(&screen);
}
