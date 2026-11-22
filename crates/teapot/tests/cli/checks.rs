//! CLI tests of `checks list|show`, and its `SURFACE`
//! (`crate::m5_surface`). Owner: bn-2324 (M5, notes/m5-layout.md).
//!
//! Offline and against a real engine on loopback, in a private HOME and
//! XDG directories (user scripts live under `XDG_CONFIG_HOME`). No project
//! script is ever trusted here: trust is a person's typed confirmation, and
//! these tests only show that an untrusted script registers nothing. A
//! project check replacing a bundled one is tested over the registry in
//! `teapot-engine/src/checks/tests.rs` (the binary bundles no check yet).
//! Every wait has a hang guard of at least 30 s; each test stops its engine.

use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use serde_json::Value;

use crate::exit_codes::{code, stderr, stdout};
use crate::m5_surface::{Case, Surface};

/// The surface of `checks list|show` (`m5_surface.rs`).
pub const SURFACE: Surface = Surface {
    bone: "bn-2324",
    commands: &["checks.list", "checks.show"],
    structural_only: &[(
        "checks.show",
        "a scratch project with no engine has no check to show until the bundled-check bones add one; checks.rs runs it against an engine with a user check",
    )],
    example_exits: &[
        // No check of that id in a scratch project: the binary bundles none
        // yet (the bundled-check bones add them).
        ("teapot checks show headers.csp", 1),
        ("teapot checks show headers.csp --json", 1),
    ],
    no_captured: &[
        (
            "checks.list",
            "check registrations declared by scripts, never bytes a peer sent",
        ),
        (
            "checks.show",
            "one check registration as declared by its script, never bytes a peer sent",
        ),
    ],
    real_output,
    printed_as_is: &[("teapot checks list", 0), ("teapot scripts list", 0)],
    printed_templates: &[("teapot checks show {}", "teapot/tests/cli/checks.rs")],
    ..Surface::EMPTY
};

fn real_output(case: &mut Case<'_>) {
    case(&["checks", "list"], &[0]);
    case(
        &["checks", "list", "--kind", "active", "--profile", "quick"],
        &[0],
    );
    case(&["checks", "show", "headers.csp"], &[1]);
}

struct World {
    tmp: tempfile::TempDir,
}

impl World {
    fn new() -> Self {
        let tmp = tempfile::tempdir().expect("tempdir");
        for dir in ["bin", "run", "p", "work", "config/teapot/scripts"] {
            fs::create_dir_all(tmp.path().join(dir)).expect("dir");
        }
        fs::set_permissions(tmp.path().join("run"), fs::Permissions::from_mode(0o700))
            .expect("chmod");
        Self { tmp }
    }

    fn root(&self) -> &Path {
        self.tmp.path()
    }

    fn project(&self) -> PathBuf {
        self.root().join("p")
    }

    fn user_dir(&self) -> PathBuf {
        self.root().join("config/teapot/scripts")
    }

    fn project_dir(&self) -> PathBuf {
        let dir = self.project().join(".teapot/scripts");
        fs::create_dir_all(&dir).expect("project scripts dir");
        dir
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_teapot"));
        cmd.arg("--project")
            .arg(self.project())
            .args(args)
            .env("HOME", self.root())
            .env("PATH", self.root().join("bin"))
            .env("XDG_RUNTIME_DIR", self.root().join("run"))
            .env("XDG_DATA_HOME", self.root().join("data"))
            .env("XDG_STATE_HOME", self.root().join("state"))
            .env("XDG_CONFIG_HOME", self.root().join("config"))
            .env_remove("XDG_CACHE_HOME")
            .env_remove("TEAPOT_PASS")
            .env_remove("TEAPOT_FORMAT")
            .env_remove("TEAPOT_PLAYPEN")
            .env_remove("TEAPOT_ENFORCED")
            .env_remove("TEAPOT_DETACHED")
            .env_remove("NO_COLOR")
            .env("TERM", "xterm")
            .current_dir(self.root().join("work"))
            .stdin(Stdio::null());
        cmd
    }

    fn run(&self, args: &[&str]) -> Output {
        self.command(args).output().expect("teapot runs")
    }

    /// Runs with `--json`: the exit code and the envelope.
    fn json(&self, args: &[&str]) -> (i32, Value) {
        let mut all = args.to_vec();
        all.push("--json");
        let out = self.run(&all);
        let text = if code(&out) == 0 {
            stdout(&out)
        } else {
            stderr(&out)
        };
        let last = text
            .lines()
            .rev()
            .find(|l| l.starts_with('{'))
            .unwrap_or("null");
        let value = serde_json::from_str(last).unwrap_or_else(|e| {
            panic!(
                "not JSON ({e}): stdout {} stderr {}",
                stdout(&out),
                stderr(&out)
            )
        });
        (code(&out), value)
    }

    fn start(&self) {
        let (exit, value) = self.json(&["proxy", "start", "--detach", "--listen", "127.0.0.1:0"]);
        assert_eq!(exit, 0, "{value:#}");
    }
}

impl Drop for World {
    fn drop(&mut self) {
        let _ = self.command(&["proxy", "stop", "--timeout", "10"]).output();
    }
}

fn write(path: &Path, text: &str) {
    fs::write(path, text).expect("write script");
}

const MINE: &str = r#"local t = require("teapot")
t.check.passive{ id = "headers.csp", title = "CSP missing", severity = "low", profile = "quick", run = function(flow) end }
t.check.active{ id = "xss.reflected", title = "Reflected XSS", severity = "high", points = { "query" }, run = function(ctx) end }
"#;

const EVIL: &str = r#"local t = require("teapot")
t.check.passive{ id = "evil.check", title = "Never registered", severity = "info", run = function(flow) end }
"#;

fn advice<'a>(v: &'a Value, kind: &str) -> Vec<&'a str> {
    v["advice"]
        .as_array()
        .expect("advice")
        .iter()
        .filter(|a| a["type"] == kind)
        .filter_map(|a| a["message"].as_str())
        .collect()
}

/// The ids of the listed checks that are not compiled into the binary: not
/// the bundled packs (bn-3j26 and the other passive packs, asserted on their
/// own: see [`bundled_ids`]) and not a built-in Rust check (bn-3twn's
/// `authz.idor`, always present), so these are the script checks of the
/// world.
fn ids(v: &Value) -> Vec<&str> {
    v["checks"]
        .as_array()
        .expect("rows")
        .iter()
        .filter(|r| r["source"] != "bundled" && r["source"] != "builtin")
        .filter_map(|r| r["id"].as_str())
        .collect()
}

/// The ids of the listed checks that come from the binary's bundled scripts.
fn bundled_ids(v: &Value) -> Vec<&str> {
    v["checks"]
        .as_array()
        .expect("rows")
        .iter()
        .filter(|r| r["source"] == "bundled")
        .filter_map(|r| r["id"].as_str())
        .collect()
}

/// The `Next:` line without the `--project` the CLI adds for this world.
fn next(v: &Value) -> Option<&str> {
    advice(v, "next")
        .first()
        .map(|l| l.split(" --project ").next().unwrap_or(l))
}

#[test]
fn offline_lists_the_binary_runs_no_script_and_names_the_untrusted() {
    let w = World::new();
    write(&w.user_dir().join("mine.lua"), MINE);
    write(&w.project_dir().join("evil.lua"), EVIL);
    let (exit, v) = w.json(&["checks", "list"]);
    assert_eq!(exit, 0, "{v:#}");
    // Only the binary's bundled checks are listed, and no script ran.
    assert_eq!(ids(&v), Vec::<&str>::new(), "{v:#}");
    assert!(
        bundled_ids(&v).contains(&"headers.csp-missing"),
        "the bundled pack is listed offline: {v:#}"
    );
    assert_eq!(advice(&v, "engine-not-running").len(), 1, "{v:#}");
    let not_run = advice(&v, "checks-not-run");
    assert!(
        not_run.iter().any(|m| m.contains("user script `mine`")),
        "{v:#}"
    );
    let untrusted = advice(&v, "checks-untrusted");
    assert!(
        untrusted.iter().any(|m| m.contains("project script `evil`")
            && m.contains("none of its checks is registered")),
        "{v:#}"
    );
    // The Next line shows the first listed check (a bundled one).
    let first = v["checks"][0]["id"].as_str().expect("a first row");
    assert_eq!(
        next(&v),
        Some(format!("teapot checks show {first}").as_str())
    );

    let (exit, v) = w.json(&["checks", "show", "headers.csp"]);
    assert_eq!(exit, 1, "{v:#}");
    assert_eq!(v["error"]["reason"], "check-not-found", "{v:#}");
    assert!(
        v["error"]["fix"]
            .as_str()
            .is_some_and(|f| f.starts_with("teapot checks list --project ")),
        "{v:#}"
    );
    let (exit, v) = w.json(&["checks", "list", "--kind", "lead"]);
    assert_eq!(
        (exit, &v["error"]["reason"]),
        (1, &Value::from("bad-kind")),
        "{v:#}"
    );
}

#[test]
fn with_an_engine_the_user_checks_are_listed_with_a_header_and_untrusted_ones_are_not() {
    let w = World::new();
    write(&w.user_dir().join("mine.lua"), MINE);
    write(&w.project_dir().join("evil.lua"), EVIL);
    w.start();

    let (exit, v) = w.json(&["checks", "list"]);
    assert_eq!(exit, 0, "{v:#}");
    assert_eq!(ids(&v), ["headers.csp", "xss.reflected"], "{v:#}");
    let csp = v["checks"]
        .as_array()
        .expect("rows")
        .iter()
        .find(|r| r["id"] == "headers.csp")
        .expect("the user's headers.csp");
    assert_eq!(
        (
            &csp["kind"],
            &csp["source"],
            &csp["state"],
            &csp["script"],
            &csp["line"]
        ),
        (
            &Value::from("passive"),
            &Value::from("user"),
            &Value::from("enabled"),
            &Value::from("mine"),
            &Value::from(2)
        ),
        "{v:#}"
    );
    let untrusted = advice(&v, "checks-untrusted");
    assert!(
        untrusted
            .iter()
            .any(|m| m.contains("project script `evil`")),
        "{v:#}"
    );
    assert!(!v.to_string().contains("evil.check"), "{v:#}");

    // The filters.
    let (_, v) = w.json(&["checks", "list", "--kind", "active"]);
    assert_eq!(ids(&v), ["xss.reflected"]);
    let (_, v) = w.json(&["checks", "list", "--profile", "quick"]);
    assert_eq!(ids(&v), ["headers.csp"]);

    // Text: a header row, then one row per check.
    let out = w.run(&["checks", "list", "--format", "text"]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    let text = stdout(&out);
    let header = text.lines().next().unwrap_or_default();
    assert!(
        header.starts_with("id ") && header.contains("kind") && header.contains("state"),
        "{text}"
    );
    assert!(
        text.contains("headers.csp") && text.contains("Next: teapot checks show "),
        "{text}"
    );

    // The printed Next line runs as printed. The first row is a check
    // compiled into the binary (the built-in authz.idor, bn-3twn, then the
    // bundled packs), which has no file.
    let (_, listed) = w.json(&["checks", "list"]);
    let line = next(&listed).expect("a next line").to_owned();
    let first = listed["checks"][0]["id"].as_str().expect("a first row");
    let compiled_in = |r: &Value| r["source"] == "builtin" || r["source"] == "bundled";
    assert!(compiled_in(&listed["checks"][0]), "{listed:#}");
    assert_eq!(line, format!("teapot checks show {first}"));
    let words: Vec<&str> = line.split(' ').skip(1).collect();
    let (exit, v) = w.json(&words);
    assert_eq!(exit, 0, "{v:#}");
    assert!(compiled_in(&v["check"]), "{v:#}");
    assert!(
        v["check"]["file"].is_null(),
        "a compiled-in check has no file: {v:#}"
    );
    // The user's check names its file.
    let (exit, v) = w.json(&["checks", "show", "headers.csp"]);
    assert_eq!(exit, 0, "{v:#}");
    let file = v["check"]["file"].as_str().expect("a file");
    assert!(file.ends_with("config/teapot/scripts/mine.lua"), "{v:#}");
    assert_eq!(v["check"]["profile"], "quick");
    assert_eq!(v["check"]["others"], serde_json::json!([]));
}

#[test]
fn a_duplicate_id_in_one_place_fails_the_later_script_naming_both_lines() {
    let w = World::new();
    write(&w.user_dir().join("a-first.lua"), MINE);
    write(
        &w.user_dir().join("b-second.lua"),
        "local t = require('teapot')\n\nt.check.passive{ id = 'headers.csp', title = 'again', severity = 'low', run = function(flow) end }\n",
    );
    w.start();
    let (exit, v) = w.json(&["scripts", "list"]);
    assert_eq!(exit, 0, "{v:#}");
    let second = v["scripts"]
        .as_array()
        .expect("rows")
        .iter()
        .find(|r| r["name"] == "b-second")
        .expect("b-second");
    assert_eq!(second["state"], "error", "{v:#}");
    assert_eq!(second["error_line"], 3, "{v:#}");
    let error = second["error"].as_str().expect("error");
    assert!(
        error.contains("registered by two user scripts: `a-first` line 2 and `b-second` line 3"),
        "{error}"
    );
    let (_, v) = w.json(&["checks", "list"]);
    assert_eq!(ids(&v), ["headers.csp", "xss.reflected"], "{v:#}");
    let first_user = v["checks"]
        .as_array()
        .expect("rows")
        .iter()
        .find(|r| r["id"] == "headers.csp")
        .expect("headers.csp");
    assert_eq!(first_user["script"], "a-first");
    assert!(
        advice(&v, "checks-script-failed")
            .iter()
            .any(|m| m.contains("b-second")),
        "{v:#}"
    );
}
