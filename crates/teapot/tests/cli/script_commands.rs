//! CLI tests of bn-6keo (M3, notes/m3-layout.md).
//!
//! A Lua command from the CLI against a real engine: the plan 8.1
//! `orders.dump` with `--json` and as text, its `--help`, the root help and
//! the socket's `commands list`, a Lua error with script and line, level 2
//! off a terminal, captured bytes escaped, the script's own store, unknown
//! with the nearest name after a `scripts reload` that removes it, and the error with its fix when no
//! engine runs.
//!
//! The engine loads the user's scripts from a private XDG config directory
//! (user scripts need no trust), on a project holding three flows. Every
//! directory the binary sees is the test's own (bn-3kop).

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use serde_json::{Value, json};

use crate::exit_codes::{code, stderr, stdout};
use crate::flows::{project, spec};

/// The plan 8.1 command, and a few more.
const ORDERS: &str = r#"local t = require("teapot")

t.command("orders.dump", { help = "List order IDs seen", mutates = false, level = 1 }, function(args)
  return t.flows.list("path:/v1/orders/*"):map(function(f) return f.request.path end)
end)

t.command("orders.show", {
  help = "Show one order's flow",
  args = {
    { name = "id", type = "flow", required = true, positional = true, help = "The flow ID" },
    { name = "verbose", type = "boolean", help = "Add the status" },
  },
}, function(args)
  local f = t.flows.get(args.id)
  local row = { id = f.id, path = f.request.path }
  if args.verbose then row.status = f.response.status end
  return row
end)

t.command("orders.boom", { help = "Always fails", level = 1, mutates = false }, function()
  local orders = nil
  return orders.count
end)

t.command("orders.raw", { help = "Echoes captured bytes", level = 1, mutates = false }, function()
  return "\27[2J\27]0;pwned\7"
end)

-- The script's own store: written at load and by another command.
t.store.set("seen", 41)

t.command("orders.seen", { help = "Reads the store", level = 1, mutates = false }, function()
  return t.store.get("seen")
end)

t.command("orders.bump", { help = "Writes the store", level = 1 }, function()
  t.store.set("seen", t.store.get("seen") + 1)
  return t.store.get("seen")
end)
"#;

/// A project with flows, private XDG directories and a user script.
struct Lab {
    tmp: tempfile::TempDir,
    project: PathBuf,
}

impl Lab {
    fn new() -> Self {
        let (tmp, project) = project(vec![
            spec("/v1/orders/1"),
            spec("/v1/users/2"),
            spec("/v1/orders/3"),
        ]);
        for dir in [
            "home",
            "run",
            "data",
            "state",
            "cache",
            "config/teapot/scripts",
        ] {
            std::fs::create_dir_all(tmp.path().join(dir)).expect("dir");
        }
        std::fs::set_permissions(
            tmp.path().join("run"),
            std::fs::Permissions::from_mode(0o700),
        )
        .expect("chmod");
        let lab = Self { tmp, project };
        lab.script(ORDERS);
        lab
    }

    fn script(&self, text: &str) {
        std::fs::write(self.scripts().join("orders.lua"), text).expect("script");
    }

    fn scripts(&self) -> PathBuf {
        self.tmp.path().join("config/teapot/scripts")
    }

    fn root(&self) -> &Path {
        self.tmp.path()
    }

    /// `teapot <args> --project <project>`, off a terminal.
    fn run(&self, args: &[&str]) -> Output {
        self.command(args).output().expect("teapot runs")
    }

    /// The command [`Lab::run`] runs, not yet started.
    fn command(&self, args: &[&str]) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_teapot"));
        command
            .args(args)
            .arg("--project")
            .arg(&self.project)
            .env("HOME", self.root().join("home"))
            .env("XDG_RUNTIME_DIR", self.root().join("run"))
            .env("XDG_DATA_HOME", self.root().join("data"))
            .env("XDG_STATE_HOME", self.root().join("state"))
            .env("XDG_CACHE_HOME", self.root().join("cache"))
            .env("XDG_CONFIG_HOME", self.root().join("config"))
            .env_remove("TEAPOT_PASS")
            .env_remove("TEAPOT_FORMAT")
            .env_remove("FORMAT")
            .env_remove("TEAPOT_PLAYPEN")
            .env_remove("TEAPOT_ENFORCED")
            .env_remove("TEAPOT_DETACHED")
            .env_remove("NO_COLOR")
            .env("TERM", "xterm")
            .current_dir(self.root())
            .stdin(Stdio::null());
        command
    }

    fn json(&self, args: &[&str], exit: i32) -> Value {
        let mut all = args.to_vec();
        all.push("--json");
        let out = self.run(&all);
        assert_eq!(
            code(&out),
            exit,
            "{args:?}: {}{}",
            stdout(&out),
            stderr(&out)
        );
        let text = if exit == 0 {
            stdout(&out)
        } else {
            stderr(&out)
        };
        serde_json::from_str(text.trim()).unwrap_or_else(|e| panic!("{args:?}: {e}: {text}"))
    }

    fn start(&self) {
        let out = self.run(&["proxy", "start", "--detach", "--listen", "127.0.0.1:0"]);
        assert_eq!(code(&out), 0, "{}{}", stdout(&out), stderr(&out));
    }

    fn stop(&self) {
        let out = self.run(&["proxy", "stop", "--timeout", "10"]);
        assert_eq!(code(&out), 0, "{}{}", stdout(&out), stderr(&out));
    }
}

impl Drop for Lab {
    fn drop(&mut self) {
        // An engine this test started must not outlive it.
        let _ = self.run(&["proxy", "stop", "--timeout", "10"]);
    }
}

#[test]
fn with_no_engine_a_script_command_exits_2_with_the_fix() {
    let lab = Lab::new();
    let error = lab.json(&["orders.dump"], 2);
    assert_eq!(error["error"]["reason"], "engine-not-running", "{error}");
    assert_eq!(error["error"]["fix"], "teapot proxy start", "{error}");
    insta::assert_snapshot!("no-engine-text", stderr(&lab.run(&["orders.dump"])));
    // The listing works offline and says why it is empty.
    let listed = lab.json(&["commands", "list"], 0);
    assert_eq!(listed["commands"], json!([]), "{listed}");
    assert_eq!(
        listed["advice"][0]["type"], "engine-not-running",
        "{listed}"
    );
    // A typo of a built-in still gets the built-in's suggestion (exit 1).
    let out = lab.run(&["flwos", "list"]);
    assert_eq!(code(&out), 1, "{}", stderr(&out));
}

#[test]
fn the_8_1_command_runs_from_the_cli_and_is_listed_while_the_engine_runs() {
    let lab = Lab::new();
    lab.start();

    // --json: the returned value under `result`, both spellings of the name.
    let dumped = lab.json(&["orders.dump"], 0);
    assert_eq!(
        dumped,
        json!({"result": ["/v1/orders/3", "/v1/orders/1"], "advice": []})
    );
    assert_eq!(lab.json(&["orders", "dump"], 0), dumped);
    insta::assert_snapshot!("dump-json", stdout(&lab.run(&["orders.dump", "--json"])));
    // Text: a list one item per line; a flat row as a record; JSON otherwise.
    insta::assert_snapshot!("dump-text", stdout(&lab.run(&["orders.dump"])));
    insta::assert_snapshot!(
        "show-text",
        stdout(&lab.run(&["orders.show", "1", "--verbose", "--yes"]))
    );

    // Help: declared at registration, so no Lua runs for it.
    let help = lab.run(&["orders.dump", "--help"]);
    assert_eq!(code(&help), 0, "{}", stderr(&help));
    insta::assert_snapshot!("dump-help", stdout(&help));
    insta::assert_snapshot!("show-help", stdout(&lab.run(&["orders", "show", "--help"])));
    let root = stdout(&lab.run(&["--help"]));
    assert!(
        root.lines()
            .any(|l| l.trim_start().starts_with("orders") && l.contains("dump")),
        "{root}"
    );

    // The socket's command list.
    let listed = lab.json(&["commands", "list"], 0);
    insta::assert_snapshot!(
        "commands-list-json",
        crate::test_support::normalize_temp_path(
            &serde_json::to_string_pretty(&listed).expect("json"),
            lab.root(),
            "<root>",
        )
    );
    let names: Vec<&str> = listed["commands"]
        .as_array()
        .expect("a list")
        .iter()
        .filter_map(|c| c["name"].as_str())
        .collect();
    assert_eq!(
        names,
        [
            "orders.dump",
            "orders.show",
            "orders.boom",
            "orders.raw",
            "orders.seen",
            "orders.bump"
        ]
    );

    // bn-1gbx: a command reads its script's own store, as the load and
    // another command left it.
    assert_eq!(lab.json(&["orders.seen"], 0)["result"], 41);
    assert_eq!(lab.json(&["orders.bump"], 0)["result"], 42);
    assert_eq!(lab.json(&["orders.seen"], 0)["result"], 42);

    // Usage errors from the declaration.
    let error = lab.json(&["orders.show", "abc", "--yes"], 1);
    assert_eq!(error["error"]["reason"], "invalid-arguments", "{error}");
    // Level 2 by default: --yes off a terminal.
    let error = lab.json(&["orders.show", "1"], 1);
    assert_eq!(error["error"]["reason"], "confirmation-required", "{error}");
    // bn-20av: the working directory does not lead to the project.
    assert_eq!(
        error["error"]["fix"],
        format!(
            // bn-slr6: the whole call, so the fix runs as printed.
            "teapot orders show 1 --yes --project {}",
            crate::test_support::canonical_path(&lab.project).display()
        ),
        "{error}"
    );

    // A Lua error: exit 1 with script, line and message.
    let error = lab.json(&["orders.boom"], 1);
    assert_eq!(error["error"]["reason"], "script-error", "{error}");
    let message = error["error"]["message"].as_str().expect("message");
    assert!(
        message.starts_with("orders.boom failed: orders:22: attempt to index a nil value"),
        "{message}"
    );
    insta::assert_snapshot!("boom-text", stderr(&lab.run(&["orders.boom"])));

    // Captured bytes are escaped in text, kept in JSON.
    let raw = stdout(&lab.run(&["orders.raw"]));
    assert_eq!(raw, "\\x1b[2J\\x1b]0;pwned\\x07\n");
    assert_eq!(
        lab.json(&["orders.raw"], 0)["result"],
        "\u{1b}[2J\u{1b}]0;pwned\u{7}"
    );
    lab.stop();
}

#[test]
fn a_command_the_script_no_longer_defines_is_unknown_with_the_nearest_name() {
    let lab = Lab::new();
    lab.start();
    assert_eq!(code(&lab.run(&["orders.dump"])), 0);
    // The script is edited and `scripts reload` (bn-3j1u) swaps the set in
    // the running engine.
    lab.script(
        r#"require("teapot").command("orders.dumps", { level = 1 }, function() return 1 end)"#,
    );
    let reload = lab.run(&["scripts", "reload"]);
    assert_eq!(code(&reload), 0, "{}{}", stdout(&reload), stderr(&reload));
    let error = lab.json(&["orders.dump"], 1);
    assert_eq!(error["error"]["reason"], "unknown-command", "{error}");
    assert_eq!(
        error["error"]["fix"], "teapot orders dumps --help",
        "{error}"
    );
    assert_eq!(lab.json(&["orders.dumps"], 0)["result"], 1);
    lab.stop();
}

/// bn-pba0: a script command that loops over `t.flows.list` forever is a
/// job on the stop path: `teapot stop` (the handler the TUI stop key runs
/// too) lists it as cancelled work of kind `job`, and the command ends at
/// once with exit 4, reason `operator`, its error kind `stopped`. The
/// engine and later commands keep working.
#[test]
fn teapot_stop_ends_a_script_command_that_loops_forever() {
    let lab = Lab::new();
    std::fs::write(
        lab.scripts().join("spin.lua"),
        r#"local t = require("teapot")
t.command("spin.forever", { help = "Loops over t.flows.list", level = 1, mutates = false }, function()
  while true do t.flows.list("path:/v1/orders/*") end
end)
"#,
    )
    .expect("script");
    lab.start();
    let child = lab
        .command(&["spin.forever", "--json"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spin runs");
    // Hang guard only (rule 11): stop until the stop finds the job.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    let stopped = loop {
        let stopped = lab.json(&["stop"], 0);
        let jobs: Vec<Value> = stopped["stop"]["cancelled"]
            .as_array()
            .expect("cancelled")
            .iter()
            .filter(|c| c["kind"] == "job")
            .cloned()
            .collect();
        if !jobs.is_empty() {
            break jobs;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "the job never showed on the stop path"
        );
        std::thread::sleep(std::time::Duration::from_millis(50));
    };
    assert_eq!(stopped.len(), 1, "{stopped:?}");
    assert!(
        stopped[0]["label"]
            .as_str()
            .is_some_and(|l| l.starts_with("lua job ")),
        "{stopped:?}"
    );
    let out = child.wait_with_output().expect("spin ends");
    assert_eq!(code(&out), 4, "{}{}", stdout(&out), stderr(&out));
    let error: Value = serde_json::from_str(stderr(&out).trim()).expect("json error");
    assert_eq!(error["error"]["reason"], "operator", "{error}");
    let message = error["error"]["message"].as_str().expect("message");
    assert!(message.contains("stopped (operator)"), "{message}");
    // One-shot: the engine still runs script commands.
    assert_eq!(
        lab.json(&["orders.dump"], 0)["result"],
        json!(["/v1/orders/3", "/v1/orders/1"])
    );
    lab.stop();
}
