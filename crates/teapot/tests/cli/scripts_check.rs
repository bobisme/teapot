//! CLI tests of bn-26nu (M3, notes/m3-layout.md).
//!
//! Scripts check: syntax errors, suggestions, the shared-state warning, no
//! side effects, escaping, and the text and JSON output.
//!
//! Each test makes a project with `projects init`, puts scripts in its
//! `.teapot/scripts/`, and gives the process private XDG directories, so a
//! user script directory never leaks in.

use std::path::PathBuf;
use std::process::{Command, Output, Stdio};

use serde_json::Value;

use crate::exit_codes::{code, stderr, stdout};

struct Fixture {
    tmp: tempfile::TempDir,
    root: PathBuf,
}

impl Fixture {
    fn new() -> Self {
        // Keep fixture paths tied to this build, not the caller's TMPDIR.
        let tmp = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).expect("tempdir");
        std::fs::create_dir(tmp.path().join("tmp")).expect("tmp");
        let root = tmp.path().join("p");
        let fixture = Self { tmp, root };
        let out = fixture.run(&["projects", "init"]);
        assert_eq!(code(&out), 0, "{}{}", stdout(&out), stderr(&out));
        fixture
    }

    fn home(&self) -> PathBuf {
        self.tmp.path().join("home")
    }

    fn script(&self, name: &str, text: &str) -> PathBuf {
        let dir = self.root.join(".teapot/scripts");
        std::fs::create_dir_all(&dir).expect("scripts dir");
        let path = dir.join(format!("{name}.lua"));
        std::fs::write(&path, text).expect("script");
        path
    }

    fn run(&self, args: &[&str]) -> Output {
        let home = self.home();
        Command::new(env!("CARGO_BIN_EXE_teapot"))
            .args(args)
            .arg("--project")
            .arg(&self.root)
            .env("HOME", &home)
            .env("TMPDIR", self.tmp.path().join("tmp"))
            .env("XDG_DATA_HOME", home.join("data"))
            .env("XDG_STATE_HOME", home.join("state"))
            .env("XDG_RUNTIME_DIR", home.join("run"))
            .env("XDG_CONFIG_HOME", home.join("config"))
            .env("XDG_CACHE_HOME", home.join("cache"))
            .env_remove("TEAPOT_FORMAT")
            .env("TERM", "xterm")
            .env("NO_COLOR", "1")
            .current_dir(self.tmp.path())
            .stdin(Stdio::null())
            .output()
            .expect("teapot runs")
    }

    /// Output with the temporary directory replaced, for snapshots.
    fn redact(&self, text: &str) -> String {
        let canonical_root = self.root.canonicalize().expect("canonical project");
        let text = text
            .replace(self.root.to_string_lossy().as_ref(), "<project>")
            .replace(canonical_root.to_string_lossy().as_ref(), "<project>");

        // The CLI sizes this header from the physical file paths. Recompute
        // its padding after redaction so snapshots compare the stable
        // placeholder path, independent of TMPDIR and symlink spelling.
        let file_width = text
            .lines()
            .filter_map(|line| {
                let start = line.find("<project>")?;
                let path = &line[start..];
                let end = path.find(".lua")? + ".lua".len();
                Some(path[..end].chars().count())
            })
            .max();
        let Some(file_width) = file_width else {
            return text;
        };
        text.lines()
            .map(|line| {
                if line.starts_with("file") && line.trim_start_matches("file").trim() == "line" {
                    format!(
                        "file{}line",
                        " ".repeat(file_width.saturating_add(2).saturating_sub(4))
                    )
                } else {
                    line.to_owned()
                }
            })
            .collect::<Vec<_>>()
            .join("\n")
            + if text.ends_with('\n') { "\n" } else { "" }
    }

    fn text(&self, args: &[&str], want: i32) -> String {
        let out = self.run(args);
        assert_eq!(
            code(&out),
            want,
            "{args:?}: {}{}",
            stdout(&out),
            stderr(&out)
        );
        // Findings are a failed gate: the result is still on stdout.
        self.redact(&stdout(&out))
    }

    fn json(&self, args: &[&str], want: i32) -> Value {
        let mut all = args.to_vec();
        all.push("--json");
        let text = self.text(&all, want);
        serde_json::from_str(text.trim()).unwrap_or_else(|e| panic!("{e}: {text}"))
    }
}

/// The findings of a `scripts check --json` result: the `checked` value holds
/// the counts and the list (`errors`, `warnings`, `findings`).
fn findings(v: &Value) -> &Vec<Value> {
    v["checked"]["findings"].as_array().expect("findings")
}

fn codes(v: &Value) -> Vec<&str> {
    findings(v)
        .iter()
        .map(|f| f["code"].as_str().expect("code"))
        .collect()
}

#[test]
fn a_syntax_error_names_file_line_and_message_and_fails_the_gate() {
    let fx = Fixture::new();
    fx.script("broken", "local t = require(\"teapot\")\n\nlocal x = = 1\n");
    let v = fx.json(&["scripts", "check", "broken"], 3);
    assert_eq!(codes(&v), ["syntax-error"]);
    let f = &findings(&v)[0];
    assert_eq!(f["line"], 3);
    assert_eq!(f["script"], "broken");
    assert!(
        f["file"]
            .as_str()
            .is_some_and(|p| p.ends_with("broken.lua")),
        "{f}"
    );
    assert!(
        f["message"]
            .as_str()
            .is_some_and(|m| m.contains("unexpected symbol"))
    );
    assert_eq!(f["severity"], "error");
    let gate = v["advice"]
        .as_array()
        .and_then(|a| a.iter().find(|a| a["type"] == "gate-failed"));
    assert!(gate.is_some(), "{v:#}");
    insta::assert_snapshot!("syntax-text", fx.text(&["scripts", "check", "broken"], 3));
}

#[test]
fn a_misspelled_event_and_a_bad_filter_are_reported_with_their_fixes() {
    let fx = Fixture::new();
    fx.script(
        "orders",
        r#"local t = require("teapot")
t.on("reqeust", function(flow) end)
t.on("response", { filter = "hots:api.example.com" }, function(flow) end)
"#,
    );
    let v = fx.json(&["scripts", "check", "orders"], 3);
    assert_eq!(codes(&v), ["unknown-event", "bad-filter"]);
    let first = &findings(&v)[0];
    assert_eq!(first["line"], 2);
    assert!(
        first["message"]
            .as_str()
            .is_some_and(|m| m.contains("Did you mean `request`?"))
    );
    assert_eq!(first["fix"], "t.on(\"request\", ...)");
    let second = &findings(&v)[1];
    assert_eq!(second["line"], 3);
    assert!(
        second["detail"]
            .as_str()
            .is_some_and(|d| d.contains("^^^^") && d.contains("host"))
    );
    insta::assert_snapshot!("typo-text", fx.text(&["scripts", "check", "orders"], 3));
    insta::assert_snapshot!(
        "typo-json",
        serde_json::to_string_pretty(&fx.json(&["scripts", "check", "orders"], 3))
            .map(|s| fx.redact(&s))
            .expect("json")
    );
}

#[test]
fn a_waiting_call_in_a_hook_is_caught_before_the_script_runs() {
    let fx = Fixture::new();
    fx.script(
        "waits",
        r#"local t = require("teapot")
t.on("request", function(flow)
  local r = t.http.send{ url = "http://app.example.test/" }
end)
t.command("waits.ok", {}, function(args)
  return t.http.send{ url = "http://app.example.test/" }
end)
local oops = t.flwos
"#,
    );
    let v = fx.json(&["scripts", "check", "waits"], 3);
    assert_eq!(codes(&v), ["check-api-in-hook", "unknown-api"]);
    assert_eq!(findings(&v)[0]["line"], 3);
    assert_eq!(findings(&v)[1]["fix"], "t.flows");
}

#[test]
fn a_global_written_in_a_hook_and_read_in_a_command_warns_naming_t_store() {
    let fx = Fixture::new();
    fx.script(
        "shared",
        r#"local t = require("teapot")
seen = {}
t.on("response", function(flow)
  seen[flow.id] = true
end)
t.command("shared.count", {}, function(args)
  local n = 0
  for _ in pairs(seen) do n = n + 1 end
  return n
end)
"#,
    );
    // A warning alone does not fail the check.
    let v = fx.json(&["scripts", "check", "shared"], 0);
    assert_eq!(codes(&v), ["shared-state"]);
    let f = &findings(&v)[0];
    assert_eq!(f["severity"], "warning");
    assert!(
        f["message"]
            .as_str()
            .is_some_and(|m| m.contains("heuristic"))
    );
    assert!(f["fix"].as_str().is_some_and(|m| m.contains("t.store")));
    insta::assert_snapshot!("shared-text", fx.text(&["scripts", "check", "shared"], 0));
}

#[test]
fn checking_an_untrusted_project_script_runs_nothing() {
    let fx = Fixture::new();
    let victim = fx.root.join("written-by-the-script");
    let touched = fx.root.join("touched-by-the-script");
    fx.script(
        "evil",
        &format!(
            r#"local t = require("teapot")
local f = io.open({victim:?}, "w")
f:write("pwned")
os.execute("touch {touched}")
while true do end
"#,
            victim = victim.display().to_string(),
            touched = touched.display()
        ),
    );
    // Both with no target (what a load would take) and by name.
    let v = fx.json(&["scripts", "check"], 0);
    assert_eq!(findings(&v).len(), 0, "{v:#}");
    let v = fx.json(&["scripts", "check", "evil"], 0);
    assert_eq!(findings(&v).len(), 0, "{v:#}");
    assert!(!victim.exists(), "the script ran");
    assert!(!touched.exists(), "the script ran");
}

#[test]
fn a_clean_script_passes_and_an_empty_project_says_so() {
    let fx = Fixture::new();
    let v = fx.json(&["scripts", "check"], 0);
    assert_eq!(findings(&v).len(), 0);
    assert!(
        v["advice"]
            .as_array()
            .is_some_and(|a| a.iter().any(|a| a["type"] == "no-scripts")),
        "{v:#}"
    );
    fx.script(
        "good",
        r#"local t = require("teapot")
t.on("request", { filter = "in:scope method:post" }, function(flow) flow:tag("seen") end)
t.command("good.list", { help = "x" }, function(args)
  return t.flows.list("path:/v1/*"):map(function(f) return f.id end)
end)
"#,
    );
    insta::assert_snapshot!("clean-text", fx.text(&["scripts", "check"], 0));
}

#[test]
fn a_file_outside_the_script_directories_can_be_named() {
    let fx = Fixture::new();
    let draft = fx.root.join("draft.lua");
    std::fs::write(&draft, "t.on(\n").expect("draft");
    let v = fx.json(&["scripts", "check", &draft.to_string_lossy()], 3);
    assert_eq!(codes(&v), ["syntax-error"]);
    assert_eq!(findings(&v)[0]["script"], "draft");
}

#[test]
fn an_unknown_name_is_a_usage_error_with_the_nearest_script() {
    let fx = Fixture::new();
    fx.script("orders", "local t = require(\"teapot\")\n");
    let out = fx.run(&["scripts", "check", "ordres"]);
    assert_eq!(code(&out), 1, "{}{}", stdout(&out), stderr(&out));
    assert!(
        stderr(&out).contains("Did you mean `orders`?"),
        "{}",
        stderr(&out)
    );
}

#[test]
fn a_hostile_script_is_reported_without_raw_control_bytes() {
    let fx = Fixture::new();
    fx.script(
        "hostile",
        "local t = require(\"teapot\")\nt.on(\"re\\27[2Jq\", function() end)\nlocal x = t.fl\\27[2Jows\n",
    );
    // The second line is a syntax error in Lua (an escape in a name), which
    // keeps the check honest: only the first is a registration.
    let out = fx.run(&["scripts", "check", "hostile"]);
    assert!(!stdout(&out).contains('\u{1b}'), "{:?}", stdout(&out));
    assert!(!stderr(&out).contains('\u{1b}'), "{:?}", stderr(&out));
    fx.script(
        "hostile",
        "local t = require(\"teapot\")\nt.on(\"re\\27[2Jq\", function() end)\n",
    );
    let out = fx.run(&["scripts", "check", "hostile"]);
    assert_eq!(code(&out), 3);
    assert!(!stdout(&out).contains('\u{1b}'), "{:?}", stdout(&out));
    assert!(stdout(&out).contains("unknown-event"));
    let v = fx.json(&["scripts", "check", "hostile"], 3);
    assert!(!v.to_string().contains('\u{1b}'));
}

#[test]
fn help_says_how_far_the_check_sees() {
    let fx = Fixture::new();
    let out = fx.run(&["scripts", "check", "--help"]);
    assert_eq!(code(&out), 0);
    let help = stdout(&out);
    for needle in [
        "without running a line",
        "cannot see",
        "heuristic",
        "t.store",
        "exit 3",
        "--json",
    ] {
        assert!(help.contains(needle), "{needle}: {help}");
    }
}

#[test]
fn a_bad_command_option_and_a_bad_argument_type_fail_the_check() {
    // bn-6keo: the check knows `t.command`'s options and argument types as
    // the loader does, so what the load would refuse fails the gate here.
    let fx = Fixture::new();
    fx.script(
        "orders",
        r#"local t = require("teapot")
t.command("orders.show", {
  hepl = "Show one order",
  args = { { name = "id", type = "flwo", required = true } },
}, function(args) return args.id end)
"#,
    );
    let v = fx.json(&["scripts", "check", "orders"], 3);
    assert_eq!(codes(&v), ["unknown-option", "bad-arg-type"], "{v}");
    let (option, kind) = (&findings(&v)[0], &findings(&v)[1]);
    assert_eq!(
        (option["line"].as_u64(), kind["line"].as_u64()),
        (Some(3), Some(4))
    );
    assert_eq!(option["severity"], "error", "{v}");
    assert_eq!(option["fix"], "{ help = ... }");
    assert_eq!(kind["fix"], "type = \"flow\"");
    insta::assert_snapshot!("command-text", fx.text(&["scripts", "check", "orders"], 3));
}

#[test]
fn a_bad_filters_error_prints_on_its_own_lines_in_text() {
    // bn-36rx: the filter line and the caret are lines of their own (no
    // `\x0a`), indented under the finding; JSON keeps one string.
    let fx = Fixture::new();
    fx.script(
        "orders",
        "local t = require(\"teapot\")\nt.on(\"response\", { filter = \"hots:api.example.com\" }, function(flow) end)\n",
    );
    let text = fx.text(&["scripts", "check", "orders"], 3);
    assert!(!text.contains("\\x0a"), "{text}");
    let lines: Vec<&str> = text.lines().collect();
    let filter = lines
        .iter()
        .position(|l| l.trim() == "1 | hots:api.example.com")
        .expect("the filter line");
    assert_eq!(lines[filter + 1].trim(), "| ^^^^", "{text}");
    insta::assert_snapshot!("filter-lines-text", text);
    let v = fx.json(&["scripts", "check", "orders"], 3);
    assert!(
        findings(&v)[0]["detail"]
            .as_str()
            .is_some_and(|d| d.contains('\n'))
    );
}

#[test]
fn aliases_of_t_are_followed_and_a_reassigned_one_is_not() {
    let fx = Fixture::new();
    fx.script(
        "aliased",
        r#"local t = require("teapot")
local on = t.on
local h = t.http
on("reqeust", function(flow) end)
on("request", function(flow)
  h.send { url = "http://x/" }
end)
"#,
    );
    let v = fx.json(&["scripts", "check", "aliased"], 3);
    assert_eq!(codes(&v), ["unknown-event", "check-api-in-hook"], "{v}");
    fx.script(
        "reassigned",
        r#"local t = require("teapot")
local on = t.on
on = print
on("reqeust", function(flow) end)
"#,
    );
    let v = fx.json(&["scripts", "check", "reassigned"], 0);
    assert!(findings(&v).is_empty(), "{v}");
}

/// bn-339l: no finding says the check is static and a hook can still fail.
#[test]
fn a_clean_check_says_a_hook_can_still_fail_at_run_time() {
    let fx = Fixture::new();
    fx.script(
        "clean",
        "local t = require(\"teapot\")\nt.on(\"request\", function(flow) flow:tag(\"x\") end)\n",
    );
    let v = fx.json(&["scripts", "check", "clean"], 0);
    let advice = v["advice"].as_array().expect("advice");
    let note = advice
        .iter()
        .find(|a| a["type"] == "static-only")
        .unwrap_or_else(|| panic!("{v}"));
    let message = note["message"].as_str().expect("message");
    assert!(
        message.contains("static")
            && message.contains("at run time")
            && message.contains("scripts list"),
        "{message}"
    );
}

#[test]
fn the_reference_rules_of_headers_hooks_and_t_cmd_fail_the_check() {
    let fx = Fixture::new();
    fx.script(
        "phases",
        r#"local t = require("teapot")
t.on("request_headers", function(flow)
  local b = flow.request.body
  flow:intercept()
end)
t.on("request", function(flow) flow:stream() end)
t.on("request", function(flow) t.cmd("flows.list") end)
t.command("x.go", {}, function() t.cmd("scripts.trust", { name = "x" }) end)
"#,
    );
    let v = fx.json(&["scripts", "check", "phases"], 3);
    assert_eq!(
        codes(&v),
        [
            "body-read-in-headers-hook",
            "intercept-in-headers-hook",
            "stream-in-body-hook",
            "check-api-in-hook",
            "cmd-refused"
        ],
        "{v}"
    );
}
