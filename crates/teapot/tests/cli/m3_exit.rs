//! CLI tests of bn-35lx (M3, notes/m3-layout.md, notes/m3-exit.md).
//!
//! The M3 exit criteria of plan 11 on the built binary and a real engine:
//!
//! - the plan 8.1 script, unmodified (read out of `notes/plan.md` at test
//!   time, so the test fails if the plan's text and the product part), as
//!   the project script it says it is: trusted by a person at a terminal,
//!   its request hook on in-scope POSTs only, its response tag on JSON with
//!   `debug`, its command from the CLI and in `commands list`;
//! - a hook that calls `t.cmd` or `t.http.send` (check-state-only APIs)
//!   gets the documented error, under 50 concurrent flows: every flow
//!   completes, the flows are tagged, health counts the failures and
//!   disables the script that does not catch it, and the later script's
//!   hooks still run.
//!
//! Every directory the binary sees is the test's own (bn-3kop); every
//! listener is on loopback. Waits have hang guards only (rule 11).

use std::fs;
use std::io::{Read as _, Write as _};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::Path;
use std::sync::{Arc, Mutex};

use serde_json::json;

use crate::exit_codes::{code, stderr, stdout};
use crate::scripts_trust::{GUARD, PHRASE, World};
use teapot_test_support::sock::bounded_within;

/// The Lua block of plan section 8.1, exactly as the plan prints it.
fn plan_8_1_script() -> String {
    let plan = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../notes/plan.md");
    let text = fs::read_to_string(&plan).expect("notes/plan.md");
    let section = text
        .split_once("### 8.1 Shape of a script")
        .expect("plan 8.1")
        .1;
    let block = section.split_once("```lua\n").expect("a lua block").1;
    let script = block.split_once("```").expect("the block ends").0;
    assert!(
        script.starts_with("-- .teapot/scripts/add-debug-header.lua\n"),
        "{script}"
    );
    script.to_owned()
}

/// What the origin saw: one request head (lowercased) and body per request.
type Seen = Arc<Mutex<Vec<(String, Vec<u8>)>>>;

/// A loopback origin. Every request is read whole and kept; the answer is
/// JSON with `"debug": true` for a path that contains `debug`, `false`
/// otherwise.
fn origin(ip: &str) -> (SocketAddr, Seen) {
    let listener = TcpListener::bind((ip, 0)).expect("bind loopback");
    let addr = listener.local_addr().expect("addr");
    let seen: Seen = Arc::default();
    let kept = Arc::clone(&seen);
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(s) = stream else { continue };
            let kept = Arc::clone(&kept);
            std::thread::spawn(move || {
                let mut s = bounded_within(s, GUARD);
                let mut buf = Vec::new();
                let mut chunk = [0_u8; 4096];
                let (head, body) = loop {
                    if let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        let head = String::from_utf8_lossy(&buf[..end]).to_ascii_lowercase();
                        let length = head
                            .lines()
                            .find_map(|l| l.strip_prefix("content-length:"))
                            .and_then(|v| v.trim().parse::<usize>().ok())
                            .unwrap_or(0);
                        if buf.len() >= end + 4 + length {
                            break (head, buf[end + 4..end + 4 + length].to_vec());
                        }
                    }
                    match s.read(&mut chunk) {
                        Ok(0) | Err(_) => return,
                        Ok(n) => buf.extend_from_slice(&chunk[..n]),
                    }
                };
                let debug = head.lines().next().is_some_and(|l| l.contains("debug"));
                let answer = format!("{{\"debug\": {debug}, \"ok\": true}}");
                // bn-1upi: kept before the answer, so a client that has its
                // answer finds its request counted. Kept after it, a thread
                // descheduled between the write and the push left the count
                // short when the test read it at once (a loaded machine).
                kept.lock().expect("lock").push((head, body));
                let _ = write!(
                    s,
                    "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{answer}",
                    answer.len()
                );
            });
        }
    });
    (addr, seen)
}

/// One request through the proxy at `proxy`: the response's status.
fn through(proxy: &str, method: &str, origin: SocketAddr, path: &str, body: &str) -> u16 {
    let mut s = bounded_within(TcpStream::connect(proxy).expect("proxy"), GUARD);
    write!(
        s,
        "{method} http://{origin}{path} HTTP/1.1\r\nHost: {origin}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
    .expect("write");
    let mut reply = Vec::new();
    let _ = s.read_to_end(&mut reply);
    let text = String::from_utf8_lossy(&reply);
    text.get(9..12)
        .and_then(|c| c.parse().ok())
        .unwrap_or_else(|| panic!("not a response: {text:?}"))
}

/// `proxy start --detach` on a free loopback port: the listener.
fn start(w: &World) -> String {
    let started = w.json(
        &["proxy", "start", "--detach", "--listen", "127.0.0.1:0"],
        0,
    );
    started["proxy"]["engine"]["listener"]
        .as_str()
        .unwrap_or_else(|| panic!("no listener: {started}"))
        .to_owned()
}

/// The paths of the flows `filter` selects, sorted.
fn paths(w: &World, filter: &str) -> Vec<String> {
    let listed = w.json(&["flows", "list", filter], 0);
    let mut out: Vec<String> = listed["flows"]
        .as_array()
        .unwrap_or_else(|| panic!("{listed}"))
        .iter()
        .map(|f| {
            f["path"]
                .as_str()
                .unwrap_or_else(|| panic!("no path in {f}"))
                .to_owned()
        })
        .collect();
    out.sort();
    out
}

/// Plan 11, M3 exit: "the example script in 8.1 works; a Lua-defined
/// command appears in the CLI".
#[test]
#[allow(clippy::too_many_lines, reason = "one script, checked step by step")]
fn the_plan_8_1_script_unmodified_hooks_tags_and_answers_its_command() {
    let w = World::new();
    let script = plan_8_1_script();
    let file = w.scripts().join("add-debug-header.lua");
    fs::write(&file, &script).expect("write the fixture");
    assert_eq!(fs::read_to_string(&file).expect("read"), script);

    // `scripts check` (static) finds nothing wrong with it.
    let checked = w.json(&["scripts", "check", "add-debug-header"], 0);
    assert_eq!(checked["checked"]["findings"], json!([]), "{checked}");

    // A project script: a person trusts it at a terminal.
    let Some(out) = w.at_terminal(&["scripts", "trust", "add-debug-header"], "scripts trust")
    else {
        eprintln!("skipped: no `script` program for a pseudo-terminal");
        return;
    };
    assert_eq!(code(&out), 0, "{}{}", stdout(&out), stderr(&out));
    assert!(stdout(&out).contains(PHRASE), "{}", stdout(&out));

    let (app, at_app) = origin("127.0.0.1");
    let (other, at_other) = origin("127.0.0.2");
    w.json(&["scope", "add", "127.0.0.1"], 0);
    let proxy = start(&w);

    // In scope: two POSTs (one answered with debug), a GET (with debug).
    // Out of scope: a POST.
    assert_eq!(
        through(&proxy, "POST", app, "/v1/orders/1-debug", r#"{"qty":1}"#),
        200
    );
    assert_eq!(
        through(&proxy, "POST", app, "/v1/orders/2", r#"{"qty":2}"#),
        200
    );
    assert_eq!(through(&proxy, "GET", app, "/v1/orders/3-debug", ""), 200);
    assert_eq!(through(&proxy, "POST", other, "/v1/carts/4", "{}"), 200);

    // The request hook: `X-Debug: 1` on the in-scope POSTs only; the body
    // goes on unchanged.
    let at_app = at_app.lock().expect("lock").clone();
    let mut heads: Vec<(String, bool)> = at_app
        .iter()
        .map(|(head, _)| {
            let line = head.lines().next().unwrap_or_default().to_owned();
            (line, head.contains("\r\nx-debug: 1"))
        })
        .collect();
    heads.sort();
    assert_eq!(
        heads,
        [
            ("get /v1/orders/3-debug http/1.1".to_owned(), false),
            ("post /v1/orders/1-debug http/1.1".to_owned(), true),
            ("post /v1/orders/2 http/1.1".to_owned(), true),
        ],
        "{at_app:?}"
    );
    assert!(
        at_app.iter().any(|(_, body)| body == br#"{"qty":1}"#),
        "{at_app:?}"
    );
    let at_other = at_other.lock().expect("lock").clone();
    assert_eq!(at_other.len(), 1, "{at_other:?}");
    assert!(!at_other[0].0.contains("x-debug"), "{at_other:?}");

    // The response hook: the tag on the JSON answers with `debug`, in or
    // out of scope (its filter is `type:json` only).
    assert_eq!(
        paths(&w, "tag:debug-enabled"),
        ["/v1/orders/1-debug", "/v1/orders/3-debug"]
    );
    assert_eq!(
        paths(&w, "tag:script-error:add-debug-header"),
        [] as [&str; 0]
    );

    // The command, from the CLI. Declared with `help` only, so it has the
    // defaults (bn-6keo lead decision): mutates, level 2, so a client with
    // no terminal is asked for --yes and nothing runs without it.
    let refused = w.json(&["orders.dump"], 1);
    assert_eq!(
        refused["error"]["reason"], "confirmation-required",
        "{refused}"
    );
    assert_eq!(
        refused["error"]["fix"],
        w.printed("teapot orders dump --yes"),
        "{refused}"
    );
    let dumped = w.json(&["orders.dump", "--yes"], 0);
    let mut listed: Vec<String> = dumped["result"]
        .as_array()
        .unwrap_or_else(|| panic!("{dumped}"))
        .iter()
        .map(|p| p.as_str().expect("a path").to_owned())
        .collect();
    listed.sort();
    assert_eq!(
        listed,
        ["/v1/orders/1-debug", "/v1/orders/2", "/v1/orders/3-debug"],
        "{dumped}"
    );
    assert_eq!(
        w.json(&["orders", "dump", "--yes"], 0)["result"],
        dumped["result"]
    );

    // ... in `commands list` and the root help while the engine runs.
    let commands = w.json(&["commands", "list"], 0);
    let row = commands["commands"]
        .as_array()
        .and_then(|a| a.iter().find(|c| c["name"] == "orders.dump"))
        .unwrap_or_else(|| panic!("not listed: {commands}"));
    assert_eq!(row["summary"], "List order IDs seen", "{row}");
    assert_eq!((&row["level"], &row["mutates"]), (&json!(2), &json!(true)));
    assert_eq!(row["script"], "add-debug-header", "{row}");
    let help = stdout(&w.run(&["--help"]));
    assert!(
        help.lines()
            .any(|l| l.trim_start().starts_with("orders") && l.contains("dump")),
        "{help}"
    );

    // Health: both hooks ran with no failure.
    let scripts = w.json(&["scripts", "list"], 0);
    let row = scripts["scripts"]
        .as_array()
        .and_then(|a| a.iter().find(|s| s["name"] == "add-debug-header"))
        .unwrap_or_else(|| panic!("{scripts}"));
    assert_eq!(row["state"], "running", "{row}");
    assert_eq!(row["errors"], 0, "{row}");
    assert_eq!(
        row["hooks"][0]["text"], "request in:scope method:post (line 4)",
        "{row}"
    );
    assert_eq!(row["hooks"][0]["event"], "request", "{row}");
    assert_eq!(row["hooks"][0]["line"], 4, "{row}");
    assert_eq!(
        row["hooks"][1]["text"], "response type:json (line 8)",
        "{row}"
    );
    assert_eq!(row["commands"], json!(["orders.dump"]), "{row}");
    w.json(&["proxy", "stop"], 0);
}

/// The first script raises: its hook calls `t.cmd` with no `pcall`.
const RAISES: &str = r#"local t = require("teapot")
t.on("request", function(flow)
  t.cmd("scope.list")
end)
"#;

/// The second catches both documented errors and tags the flow.
const CATCHES: &str = r#"local t = require("teapot")
t.on("request", function(flow)
  local ok, e = pcall(t.cmd, "scope.list")
  if not ok and tostring(e):find("t.cmd is not available in hooks", 1, true) then
    flow:tag("cmd-refused")
  end
  ok, e = pcall(t.http.send, { method = "GET", url = "http://127.0.0.1:9/" })
  if not ok and tostring(e):find("t.http.send is not available in hooks", 1, true) then
    flow:tag("send-refused")
  end
end)
"#;

/// Plan 11, M3 exit: "a hook that calls a command gets the documented
/// error and other flows keep moving", with 50 flows at once.
#[test]
fn a_hook_calling_a_command_or_a_send_gets_the_error_and_50_concurrent_flows_complete() {
    let w = World::new();
    fs::write(w.user_scripts().join("a-raises.lua"), RAISES).expect("write");
    fs::write(w.user_scripts().join("b-catches.lua"), CATCHES).expect("write");
    // A generous deadline: this test is about the error, not the clock; a
    // loaded test machine must not turn a call into a timeout.
    let config = w.project.join(".teapot/config.toml");
    let mut text = fs::read_to_string(&config).unwrap_or_default();
    text.push_str("\n[lua]\nhook-deadline-ms = 10000\n");
    fs::write(&config, text).expect("config");

    let (app, at_app) = origin("127.0.0.1");
    let proxy = start(&w);
    let clients: Vec<_> = (0..50)
        .map(|i| {
            let proxy = proxy.clone();
            std::thread::spawn(move || through(&proxy, "GET", app, &format!("/n/{i}"), ""))
        })
        .collect();
    for client in clients {
        assert_eq!(
            client.join().expect("client"),
            200,
            "a flow did not complete"
        );
    }
    // bn-1upi: the origin counts a request before it answers (see `origin`),
    // so every client that has its 200 is counted here. The store reads
    // below need no wait: `flows list` first waits for every record the
    // writers have accepted (`commands::flows::Settle`), and a flow's request
    // hook tags and its response head as received (the status) are handed to
    // the writer before the pipeline writes the response to the client (the
    // relay performs the driver's actions in order). Only the flow's end
    // follows the write, and nothing below reads the state.
    assert_eq!(at_app.lock().expect("lock").len(), 50);

    let all = w.json(&["flows", "list", "--limit", "100"], 0);
    let flows = all["flows"].as_array().expect("flows");
    assert_eq!(flows.len(), 50, "{all}");
    for f in flows {
        assert_eq!(f["status"], 200, "{f}");
    }
    // The documented error reached the catching hook on every flow: the
    // raising script before it does not stop it (bn-9lfc).
    assert_eq!(paths(&w, "tag:cmd-refused").len(), 50);
    assert_eq!(paths(&w, "tag:send-refused").len(), 50);
    let failed = paths(&w, "tag:script-error:a-raises").len();
    let scripts = w.json(&["scripts", "list"], 0);
    let row = |name: &str| {
        scripts["scripts"]
            .as_array()
            .and_then(|a| a.iter().find(|s| s["name"] == name))
            .cloned()
            .unwrap_or_else(|| panic!("{name}: {scripts}"))
    };
    // The raising script failed 20 times in a row and was disabled
    // (bn-30oe). The stage stops sending it calls from then on, and the
    // hook thread skips it in the calls already queued (bn-2eis; before it,
    // notes/m3-exit.md finding F2: 36 of 50 in the first run): exactly 20
    // errors, each failed call tagged its flow, and a skipped call is not a
    // call.
    let raises = row("a-raises");
    assert_eq!(raises["state"], "disabled", "{raises}");
    let errors = raises["errors"].as_u64().expect("errors");
    assert_eq!(errors, 20, "{raises}");
    assert_eq!(errors, failed as u64, "one tag per failed call: {raises}");
    assert_eq!(raises["calls"], errors, "{raises}");
    assert_eq!(raises["consecutive_failures"], errors, "{raises}");
    assert!(
        raises["note"]
            .as_str()
            .is_some_and(|m| m.starts_with("disabled: 20 failures in a row")),
        "{raises}"
    );
    assert!(
        raises["last_failure"]
            .as_str()
            .is_some_and(|m| m.contains("t.cmd is not available in hooks")),
        "{raises}"
    );
    assert_eq!(
        raises["fix"],
        w.printed("teapot scripts reload"),
        "{raises}"
    );
    let catches = row("b-catches");
    assert_eq!(catches["state"], "running", "{catches}");
    assert_eq!(
        (&catches["calls"], &catches["errors"]),
        (&json!(50), &json!(0))
    );

    // proxy status counts the same.
    let status = w.json(&["proxy", "status"], 0);
    let health = &status["proxy"]["health"]["scripts"];
    assert_eq!(health["disabled"], 1, "{status}");
    assert_eq!(health["disable_after"], 20, "{status}");
    w.json(&["proxy", "stop"], 0);
}
