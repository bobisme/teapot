//! Lab tests of bn-125r (M3, notes/m3-layout.md).
//!
//! `t.cmd`: `flows.replay` from a script command, audit rows, the hook-state
//! error with 50 concurrent flows (the M3 exit case), locked policy,
//! out-of-scope replay; and the rules of a client with no terminal: levels 2
//! and 3, the commands a script may not call, standard input, a streaming
//! command's bounded list, script commands calling script commands to the
//! depth limit without stopping the check thread.
//!
//! Each test runs a real engine (`engine::run`) on its own threads with a
//! user script loaded from a private XDG config directory (user scripts
//! need no trust), traffic through the proxy to the testbed on loopback, and
//! calls commands over the real control socket as the CLI does. So the
//! chain is the real one: socket, registry and middleware, the script
//! command's job on the check thread, `t.cmd` yielding, the runner on
//! asupersync, the registry again as `script:<name>`. This is a real-runtime
//! test like `lua_flows.rs`, not a lab-runtime one: the only waits are hang
//! guards (rule 11).

use std::io::{Read as _, Write as _};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::thread::JoinHandle;
use std::time::Duration;

use serde_json::{Value, json};
use teapot_api::registry::{ClientKind, CollectItems, CommandError, Confirmation, Envelope};
use teapot_api::socket::client::{ClientConfig, Connection};
use teapot_api::socket::protocol::Hello;
use teapot_core::dirs::Env;
use teapot_engine::engine::{self, EngineError, EngineOptions, Started, Stopped};
use teapot_store::audit::{self, Event};
use teapot_store::open::open_read;
use teapot_store::project::ProjectDir;
use teapot_test_support::sock::bounded_within;
use teapot_testbed::server::Testbed;

/// A hang guard for every wait in this file, not a performance bound.
const GUARD: Duration = Duration::from_secs(60);

/// The script every test loads (`replayer`), its commands named `cmdlab.*`.
const SCRIPT: &str = r#"local t = require("teapot")

-- The acceptance case: replay a flow through t.cmd, return the new id.
t.command("cmdlab.replay", {
  help = "Replays a flow",
  args = { { name = "flow", type = "string", required = true } },
}, function(args)
  local out = t.cmd("flows.replay", { flow = args.flow })
  return { id = out.id, parent = out.parent, status = out.status }
end)

-- Any command, any arguments; a refusal comes back as its table.
t.command("cmdlab.call", {
  help = "Calls a command and reports",
  mutates = false,
  level = 1,
  args = {
    { name = "name", type = "string", required = true },
    { name = "with", type = "string" },
  },
}, function(args)
  local call_args = args.with and t.util.json.decode(args.with) or nil
  local ok, r = pcall(t.cmd, args.name, call_args)
  if ok then return { ok = true, result = r } end
  return { ok = false, code = r.code, reason = r.reason, message = r.message, fix = r.fix }
end)

-- Calls itself through t.cmd until the depth limit refuses.
t.command("cmdlab.deep", {
  help = "Recurses through t.cmd",
  mutates = false,
  level = 1,
  args = { { name = "n", type = "integer", required = true } },
}, function(args)
  local ok, r = pcall(t.cmd, "cmdlab.deep", { n = args.n + 1 })
  if ok then return r end
  return { deepest = args.n, reason = r.reason }
end)

-- Hooks: the first catches t.cmd's error and tags the flow; the second
-- calls it unprotected, so the hook fails on every flow.
t.on("request", function(flow)
  local ok, e = pcall(t.cmd, "scope.list")
  if not ok and tostring(e):find("t.cmd is not available in hooks", 1, true) then
    flow:tag("cmd-caught")
  end
end)
t.on("request", function(flow)
  t.cmd("scope.list")
end)
"#;

struct Running {
    root: PathBuf,
    project: PathBuf,
    started: Started,
    thread: JoinHandle<Result<Stopped, EngineError>>,
}

impl Running {
    fn start(root: &Path, lock_policy: bool) -> Self {
        let project = root.join("p");
        std::fs::create_dir_all(project.join(".teapot")).expect("project dir");
        std::fs::create_dir_all(root.join("run")).expect("run dir");
        let scripts = root.join("config/teapot/scripts");
        std::fs::create_dir_all(&scripts).expect("scripts dir");
        std::fs::write(scripts.join("replayer.lua"), SCRIPT).expect("script");
        std::fs::write(
            project.join(".teapot/config.toml"),
            "[proxy]\nport = 0\nworkers = 2\n",
        )
        .expect("config");
        let env = Env::new()
            .with("XDG_RUNTIME_DIR", root.join("run"))
            .with("XDG_DATA_HOME", root.join("data"))
            .with("XDG_STATE_HOME", root.join("state"))
            .with("XDG_CONFIG_HOME", root.join("config"));
        let mut options = EngineOptions::new(ProjectDir::new(&project), env);
        options.handle_signals = false;
        options.log = None;
        options.policy.lock_policy = lock_policy;
        let (tx, rx) = mpsc::channel();
        let thread = std::thread::spawn(move || {
            engine::run(options, |started| {
                tx.send(started.clone()).expect("send started");
            })
        });
        let started = rx.recv_timeout(GUARD).expect("the engine started");
        Self {
            root: root.to_owned(),
            project,
            started,
            thread,
        }
    }

    /// One GET through the proxy; the status code.
    fn get(listener: SocketAddr, origin: SocketAddr, path: &str) -> u16 {
        let mut stream = bounded_within(TcpStream::connect(listener).expect("connect"), GUARD);
        write!(
            stream,
            "GET http://{origin}{path} HTTP/1.1\r\nhost: {origin}\r\nconnection: close\r\n\r\n"
        )
        .expect("write");
        let mut reply = Vec::new();
        stream.read_to_end(&mut reply).expect("read");
        let head = String::from_utf8_lossy(&reply);
        head.get(9..12)
            .and_then(|s| s.parse().ok())
            .unwrap_or_else(|| panic!("not a response: {head}"))
    }

    /// One command over the control socket, as the CLI sends it.
    fn call(&self, command: &str, args: &Value) -> Result<Envelope, CommandError> {
        let mut conn = Connection::connect(
            &self.started.control_socket,
            &Hello::new(ClientKind::Cli, None),
            &ClientConfig::default(),
        )
        .expect("control socket");
        conn.call(
            command,
            args,
            Confirmation::Yes,
            &mut CollectItems::default(),
        )
    }

    fn ok(&self, command: &str, args: &Value) -> Value {
        self.call(command, args)
            .unwrap_or_else(|e| panic!("{command}: {e:?}"))
            .value
    }

    /// `cmdlab.call` of `name` with `args`: the script's report.
    fn script_call(&self, name: &str, args: &Value) -> Value {
        self.ok(
            "cmdlab.call",
            &json!({"name": name, "with": args.to_string()}),
        )
    }

    /// Waits (a hang guard of about 60 s) until `n` flows are stored.
    fn wait_for(&self, n: usize) {
        for _ in 0..600 {
            let listed = self.ok("flows.list", &json!({}));
            if listed.as_array().map_or(0, Vec::len) >= n {
                return;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        panic!("{n} flows were never stored");
    }

    fn audit(&self) -> Vec<Event> {
        let conn = open_read(&ProjectDir::new(&self.project)).expect("reader");
        audit::recent(&conn, 1_000).expect("events")
    }

    /// The audit rows once one matches `want`: rows go through the store
    /// writer, so a row can land just after the command answered (a hang
    /// guard of about 60 s).
    fn audit_until(&self, want: impl Fn(&Event) -> bool) -> Vec<Event> {
        for _ in 0..600 {
            let events = self.audit();
            if events.iter().any(&want) {
                return events;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        panic!("no such audit row: {:?}", self.audit());
    }

    fn stop(self) {
        self.started.shutdown.request();
        self.thread
            .join()
            .expect("engine thread")
            .expect("engine stopped cleanly");
        let _ = self.root;
    }
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "one engine run, the criteria in the order a script meets them"
)]
fn a_script_command_replays_a_flow_and_both_commands_are_audited() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let testbed = Testbed::start().expect("testbed");
    let origin = testbed.http_addr();
    let engine = Running::start(tmp.path(), false);
    assert_eq!(Running::get(engine.started.listener, origin, "/hello"), 200);
    engine.wait_for(1);
    engine.ok("scope.add", &json!({"target": "127.0.0.1"}));

    // The acceptance case: the new flow's id, its parent the replayed one.
    let replayed = engine.ok("cmdlab.replay", &json!({"flow": "1"}));
    assert_eq!(replayed["parent"], 1, "{replayed}");
    assert_eq!(replayed["status"], 200, "{replayed}");
    let new_id = replayed["id"].as_u64().expect("a new flow id");
    assert!(new_id > 1, "{replayed}");
    let shown = engine.ok("flows.show", &json!({"flow": new_id.to_string()}));
    assert!(shown.to_string().contains("/hello"), "{shown}");

    // The audit log shows both: the script command from the CLI client, and
    // the replay it made as `script:replayer`.
    engine.audit_until(|e| e.command == "flows.replay");
    let events = engine.audit_until(|e| e.command == "cmdlab.replay");
    let outer = events
        .iter()
        .find(|e| e.command == "cmdlab.replay")
        .unwrap_or_else(|| panic!("no audit row for the script command: {events:?}"));
    assert_eq!((outer.client.as_str(), outer.exit_code), ("cli", 0));
    let inner = events
        .iter()
        .find(|e| e.command == "flows.replay")
        .unwrap_or_else(|| panic!("no audit row for the replay: {events:?}"));
    assert_eq!(inner.client, "lua");
    assert_eq!(inner.client_id.as_deref(), Some("script:replayer"));
    assert_eq!(inner.exit_code, 0);
    // bn-13yf round 10: the flow argument has no class: its size.
    assert!(
        inner.args.contains("\"flow\":\"[REDACTED 1 bytes]\""),
        "{}",
        inner.args
    );

    // Level 2 needs yes = true; then it runs. Level 3 never runs, even with
    // yes, and the fix is the terminal command.
    let needs_yes = engine.script_call("flows.delete", &json!({"target": "999"}));
    assert_eq!(needs_yes["ok"], false, "{needs_yes}");
    assert_eq!(
        (needs_yes["code"].as_i64(), needs_yes["reason"].as_str()),
        (Some(1), Some("confirmation-required")),
        "{needs_yes}"
    );
    assert!(
        needs_yes["fix"]
            .as_str()
            .is_some_and(|f| f.contains("yes = true")),
        "{needs_yes}"
    );
    let with_yes = engine.script_call(
        "flows.delete",
        &json!({"target": new_id.to_string(), "yes": true}),
    );
    assert_eq!(with_yes["ok"], true, "{with_yes}");
    let human = engine.script_call("ca.export", &json!({"with_key": true, "yes": true}));
    assert_eq!(
        (human["code"].as_i64(), human["reason"].as_str()),
        (Some(4), Some("human-confirmation-required")),
        "{human}"
    );
    assert_eq!(human["fix"], "teapot ca export", "{human}");

    // Refused from scripts whatever the confirmation, audited as refused.
    for (name, args) in [
        ("scripts.trust", json!({"yes": true})),
        ("scope.add", json!({"target": "example.com"})),
        ("rules.approve", json!({"rule": "1", "yes": true})),
        ("lua.eval", json!({"code": "return 1", "yes": true})),
        // bn-3rgp: approving browser.path, level 2 for an agent, never a script.
        (
            "browser.approve",
            // skip-guard: test data: a path given to the code under test, never looked up here
            json!({"path": "/usr/bin/chromium", "digest": "0".repeat(64), "yes": true}),
        ),
        // bn-2id7: the secret setup URL is for a person to scan.
        ("proxy.qr", json!({})),
    ] {
        let r = engine.script_call(name, &args);
        assert_eq!(
            (r["ok"].as_bool(), r["code"].as_i64(), r["reason"].as_str()),
            (Some(false), Some(4), Some("not-from-script")),
            "{name}: {r}"
        );
        let words = name.replace('.', " ");
        assert_eq!(r["fix"], format!("teapot {words}"), "{name}: {r}");
    }
    // Each attempt leaves an audit row: what a person reviewing the
    // engagement wants to see.
    for name in [
        "scripts.trust",
        "scope.add",
        "rules.approve",
        "lua.eval",
        "browser.approve",
    ] {
        let events = engine.audit_until(|e| e.command == name && e.client == "lua");
        let row = events
            .iter()
            .find(|e| e.command == name && e.client == "lua")
            .expect("found");
        assert_eq!(
            (
                row.client_id.as_deref(),
                row.exit_code,
                row.reason.as_deref()
            ),
            (Some("script:replayer"), 4, Some("not-from-script")),
            "{row:?}"
        );
    }
    let scope = engine.ok("scope.list", &json!({}));
    assert!(!scope.to_string().contains("example.com"), "{scope}");
    // Standard input is the CLI's; a script gives the text. The refusal is
    // the registry's middleware, so it is audited.
    let stdin = engine.script_call("flows.replay", &json!({"flow": "1", "body": "-"}));
    assert_eq!(
        (stdin["code"].as_i64(), stdin["reason"].as_str()),
        (Some(1), Some("needs-stdin")),
        "{stdin}"
    );
    engine.audit_until(|e| {
        e.command == "flows.replay"
            && e.client == "lua"
            && e.reason.as_deref() == Some("needs-stdin")
    });

    // A streaming command returns a bounded list.
    let tail = engine.script_call("flows.tail", &json!({"since": "0", "max": 1}));
    assert_eq!(tail["ok"], true, "{tail}");
    let items = tail["result"]["items"].as_array().expect("items");
    assert_eq!(items.len(), 1, "{tail}");
    assert_eq!(tail["result"]["cut"], false, "{tail}");

    // A script command calling itself: nine nested jobs on the one check
    // thread (no deadlock), the tenth refused.
    let deep = engine.ok("cmdlab.deep", &json!({"n": 0}));
    assert_eq!(
        deep,
        json!({"deepest": 8, "reason": "call-too-deep"}),
        "{deep}"
    );

    // Out of scope: the replay is refused with the scope fix in the table.
    let removed = engine.script_call("scope.remove", &json!({"target": "127.0.0.1"}));
    assert_eq!(removed["ok"], true, "{removed}");
    let out = engine.script_call("flows.replay", &json!({"flow": "1"}));
    assert_eq!(
        (out["code"].as_i64(), out["reason"].as_str()),
        (Some(4), Some("out-of-scope")),
        "{out}"
    );
    assert_eq!(out["fix"], "teapot scope add 127.0.0.1", "{out}");
    engine.stop();
}

#[test]
fn a_hook_that_calls_a_command_gets_the_error_and_50_concurrent_flows_complete() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let testbed = Testbed::start().expect("testbed");
    let origin = testbed.http_addr();
    let engine = Running::start(tmp.path(), false);
    let listener = engine.started.listener;
    let clients: Vec<_> = (0..50)
        .map(|i| {
            std::thread::spawn(move || Running::get(listener, origin, &format!("/hello?n={i}")))
        })
        .collect();
    for client in clients {
        assert_eq!(client.join().expect("client"), 200);
    }
    engine.wait_for(50);
    // The documented error reached the hook, which caught it with pcall.
    let tagged = engine.ok("flows.list", &json!({"filter": ["tag:cmd-caught"]}));
    assert!(
        tagged.as_array().is_some_and(|a| !a.is_empty()),
        "no flow was tagged: {tagged}"
    );
    engine.stop();
}

#[test]
fn a_locked_policy_refuses_pass_detach_from_a_script_as_from_any_client() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let engine = Running::start(tmp.path(), true);
    let from_cli = engine
        .call("pass.detach", &json!({}))
        .expect_err("locked for the CLI");
    let r = engine.script_call("pass.detach", &json!({"yes": true}));
    assert_eq!(
        (r["ok"].as_bool(), r["code"].as_i64(), r["reason"].as_str()),
        (Some(false), Some(4), Some(from_cli.reason())),
        "{r}"
    );
    assert_eq!(r["reason"], "policy-locked", "{r}");
    assert_eq!(r["fix"].as_str(), from_cli.fix(), "{r}");
    engine.stop();
}
