//! CLI tests of bn-2wv9 (M3, notes/m3-layout.md).
//!
//! Scripts new: each template passes `scripts check` and, once trusted,
//! works (the hook template is also run against a flow in
//! `teapot-lua`'s `templates` tests; here the engine loads both and the
//! command template answers), the snapshot of each template, a refusal to
//! overwrite, a bad name, an unknown kind, and the advice lines with
//! the exact next commands.
//!
//! Every directory the binary sees is the test's own (bn-3kop): the user's
//! script directory is `<tmp>/config/teapot/scripts`.

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use serde_json::Value;

use crate::exit_codes::{code, stderr, stdout};
use crate::flows::{project, spec};

struct Lab {
    tmp: tempfile::TempDir,
    project: PathBuf,
}

impl Lab {
    fn new() -> Self {
        let (tmp, project) = project(vec![spec("/v1/orders/1"), spec("/v1/users/2")]);
        for dir in ["home", "run", "data", "state", "cache", "config"] {
            std::fs::create_dir_all(tmp.path().join(dir)).expect("dir");
        }
        std::fs::set_permissions(
            tmp.path().join("run"),
            std::fs::Permissions::from_mode(0o700),
        )
        .expect("chmod");
        Self { tmp, project }
    }

    fn root(&self) -> &Path {
        self.tmp.path()
    }

    fn user_file(&self, name: &str) -> PathBuf {
        self.root()
            .join("config/teapot/scripts")
            .join(format!("{name}.lua"))
    }

    fn project_file(&self, name: &str) -> PathBuf {
        self.project
            .join(".teapot/scripts")
            .join(format!("{name}.lua"))
    }

    fn run(&self, args: &[&str]) -> Output {
        self.run_in(self.root(), args)
    }

    /// As [`Lab::run`], from the working directory `cwd`.
    fn run_in(&self, cwd: &Path, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_teapot"))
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
            .env("NO_COLOR", "1")
            .env("TERM", "xterm")
            .current_dir(cwd)
            .stdin(Stdio::null())
            .output()
            .expect("teapot runs")
    }

    /// bn-20av: `command` as a result prints it here: the working directory
    /// does not lead to the project, so it carries `--project`.
    fn printed(&self, command: &str) -> String {
        format!(
            "{command} --project {}",
            crate::test_support::canonical_path(&self.project).display()
        )
    }

    fn redact(&self, text: &str) -> String {
        let text = crate::test_support::normalize_temp_path(text, &self.project, "<project>");
        crate::test_support::normalize_temp_path(&text, self.root(), "<tmp>")
    }

    fn ok(&self, args: &[&str]) -> String {
        let out = self.run(args);
        assert_eq!(code(&out), 0, "{args:?}: {}{}", stdout(&out), stderr(&out));
        self.redact(&stdout(&out))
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
}

impl Drop for Lab {
    fn drop(&mut self) {
        // An engine this test started must not outlive it.
        let _ = self.run(&["proxy", "stop", "--timeout", "10"]);
    }
}

fn advice<'a>(v: &'a Value, kind: &str) -> Vec<&'a str> {
    v["advice"]
        .as_array()
        .expect("advice")
        .iter()
        .filter(|a| a["type"] == kind)
        .filter_map(|a| a["message"].as_str())
        .collect()
}

#[test]
fn each_template_is_written_snapshotted_and_passes_scripts_check() {
    let lab = Lab::new();
    for kind in ["hook", "command", "passive-check", "active-check", "lead"] {
        let name = format!("demo-{kind}");
        let text = lab.ok(&["scripts", "new", kind, &name]);
        insta::assert_snapshot!(format!("new-{kind}-text"), text);
        let file = lab.user_file(&name);
        let body = std::fs::read_to_string(&file).expect("written");
        insta::assert_snapshot!(format!("template-{kind}"), body);
        // The file is the user's own and private.
        let mode = std::fs::metadata(&file).expect("meta").permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        // No finding at all, and the exit is 0.
        let checked = lab.json(&["scripts", "check", &name], 0);
        assert_eq!(
            checked["checked"]["findings"],
            serde_json::json!([]),
            "{checked}"
        );
    }
}

#[test]
fn the_advice_carries_the_exact_next_commands_in_json() {
    let lab = Lab::new();
    let v = lab.json(&["scripts", "new", "hook", "orders"], 0);
    assert_eq!(v["script"]["name"], "orders");
    assert_eq!(v["script"]["kind"], "hook");
    assert_eq!(v["script"]["source"], "user");
    assert_eq!(v["script"]["needs_trust"], false);
    assert_eq!(
        v["script"]["file"].as_str().map(PathBuf::from),
        Some(lab.user_file("orders"))
    );
    assert_eq!(
        advice(&v, "next"),
        [
            lab.printed("teapot scripts check orders"),
            lab.printed("teapot scripts reload")
        ]
    );
    assert!(advice(&v, "needs-trust").is_empty(), "{v}");
}

#[test]
fn a_project_script_says_it_needs_trust_with_the_exact_command() {
    let lab = Lab::new();
    let v = lab.json(&["scripts", "new", "command", "orders", "--in-project"], 0);
    assert_eq!(v["script"]["source"], "project");
    assert_eq!(v["script"]["needs_trust"], true);
    assert!(lab.project_file("orders").exists());
    assert!(!lab.user_file("orders").exists());
    let trust = advice(&v, "needs-trust");
    assert_eq!(trust.len(), 1, "{v}");
    assert!(
        trust[0].contains(&format!("`{}`", lab.printed("teapot scripts trust orders"))),
        "{trust:?}"
    );
    let command = v["advice"]
        .as_array()
        .and_then(|a| a.iter().find(|a| a["type"] == "needs-trust"))
        .map(|a| a["command"].clone());
    assert_eq!(
        command,
        Some(Value::from(lab.printed("teapot scripts trust orders")))
    );
    insta::assert_snapshot!(
        "new-project-text",
        lab.ok(&["scripts", "new", "hook", "audit", "--in-project"])
    );
    // Checking needs no approval.
    let checked = lab.json(&["scripts", "check", "orders"], 0);
    assert_eq!(
        checked["checked"]["findings"],
        serde_json::json!([]),
        "{checked}"
    );
}

/// bn-339l: the written line says the file went to the default project.
/// bn-20av: the printed commands carry no `--project`: the same command typed
/// in the same directory reaches the default project anyway.
#[test]
fn the_default_project_is_named_in_the_written_line_not_in_the_commands() {
    let lab = Lab::new();
    // No `--project`; the working directory has no `.teapot` above it.
    let run = |args: &[&str]| {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_teapot"));
        cmd.args(args)
            .env("HOME", lab.root().join("home"))
            .env("XDG_RUNTIME_DIR", lab.root().join("run"))
            .env("XDG_DATA_HOME", lab.root().join("data"))
            .env("XDG_STATE_HOME", lab.root().join("state"))
            .env("XDG_CACHE_HOME", lab.root().join("cache"))
            .env("XDG_CONFIG_HOME", lab.root().join("config"))
            .env_remove("TEAPOT_PASS")
            .env_remove("TEAPOT_FORMAT")
            .env_remove("FORMAT")
            .env("NO_COLOR", "1")
            .env("TERM", "xterm")
            .current_dir(lab.root())
            .stdin(Stdio::null());
        cmd.output().expect("teapot runs")
    };
    let shown = run(&["projects", "show", "--json"]);
    let shown: Value = serde_json::from_str(stdout(&shown).trim()).expect("JSON");
    assert_eq!(shown["project"]["found"], "default", "{shown}");
    let dir = shown["project"]["path"].as_str().expect("path").to_owned();
    let init = run(&["projects", "init", &dir]);
    assert_eq!(code(&init), 0, "{}{}", stdout(&init), stderr(&init));

    let out = run(&["scripts", "new", "hook", "tagger", "--in-project"]);
    assert_eq!(code(&out), 0, "{}{}", stdout(&out), stderr(&out));
    let text = stdout(&out);
    assert!(
        text.contains(
            "(the default project: no .teapot directory at or above the working directory)"
        ),
        "{text}"
    );
    // bn-20av (lead decision): typed in the same directory, the printed
    // commands reach the default project anyway, so they carry no path.
    assert!(
        text.contains("`teapot scripts trust tagger`")
            && text.contains("Next: teapot scripts check tagger\n")
            && !text.contains("--project"),
        "{text}"
    );
    let out = run(&["scripts", "list"]);
    let text = stdout(&out);
    assert!(
        text.contains("`teapot scripts trust tagger --dry-run`") && !text.contains("--project"),
        "{text}"
    );
}

/// bn-20av: a `--project` the working directory leads to anyway adds
/// nothing; one it does not lead to is carried by every printed command.
#[test]
fn an_explicit_project_is_carried_only_where_the_directory_does_not_lead() {
    let lab = Lab::new();
    let out = lab.run_in(
        &lab.project,
        &["scripts", "new", "hook", "tagger", "--in-project"],
    );
    let text = stdout(&out);
    assert!(
        text.contains("`teapot scripts trust tagger`") && !text.contains("--project"),
        "{text}"
    );
    let out = lab.run(&["scripts", "new", "hook", "other", "--in-project"]);
    let text = stdout(&out);
    let dir = crate::test_support::canonical_path(&lab.project)
        .display()
        .to_string();
    assert!(
        text.contains(&format!("`teapot scripts trust other --project {dir}`"))
            && text.contains(&format!("Next: teapot scripts check other --project {dir}"))
            && text.contains(&format!("Next: teapot scripts reload --project {dir}")),
        "{text}"
    );
    // The list's rows and advice carry it as well.
    let out = lab.run(&["scripts", "list"]);
    let text = stdout(&out);
    assert!(
        text.contains(&format!(
            "teapot scripts trust other --dry-run --project {dir}"
        )),
        "{text}"
    );
}

#[test]
fn an_existing_file_is_never_overwritten() {
    let lab = Lab::new();
    lab.ok(&["scripts", "new", "hook", "orders"]);
    let file = lab.user_file("orders");
    std::fs::write(&file, "-- mine\n").expect("edit");
    let error = lab.json(&["scripts", "new", "command", "orders"], 1);
    assert_eq!(error["error"]["reason"], "script-exists", "{error}");
    let fix = error["error"]["fix"].as_str().expect("fix");
    assert!(
        fix.starts_with("teapot scripts new command <another-name>"),
        "{fix}"
    );
    assert_eq!(std::fs::read_to_string(&file).expect("read"), "-- mine\n");
    let out = lab.run(&["scripts", "new", "hook", "orders"]);
    insta::assert_snapshot!("exists-text", lab.redact(&stderr(&out)));
    // A dangling symlink is a file too: nothing is written through it.
    let link = lab.user_file("linked");
    std::os::unix::fs::symlink(lab.root().join("elsewhere"), &link).expect("symlink");
    let error = lab.json(&["scripts", "new", "hook", "linked"], 1);
    assert_eq!(error["error"]["reason"], "script-exists", "{error}");
    assert!(!lab.root().join("elsewhere").exists());
}

#[test]
fn names_are_validated_by_the_loaders_rule() {
    let lab = Lab::new();
    for bad in ["a b", "../x", "x.y", "é", &"n".repeat(65)] {
        let error = lab.json(&["scripts", "new", "hook", bad], 1);
        assert_eq!(
            error["error"]["reason"], "bad-script-name",
            "{bad}: {error}"
        );
    }
    assert!(!lab.root().join("config/teapot/scripts").exists());
    // 64 is the longest that works, and `_` and `-` are allowed.
    let long = "n".repeat(64);
    lab.ok(&["scripts", "new", "hook", &long]);
    lab.ok(&["scripts", "new", "hook", "a_b-C9"]);
    // No name: a default, named in the output.
    let v = lab.json(&["scripts", "new", "command"], 0);
    assert_eq!(v["script"]["name"], "my-command");
}

#[test]
fn an_unknown_kind_lists_the_kinds_and_the_bare_check_words_are_not_kinds() {
    let lab = Lab::new();
    for kind in ["check", "passive", "active", "hok"] {
        let error = lab.json(&["scripts", "new", kind], 1);
        assert_eq!(error["error"]["reason"], "unknown-kind", "{error}");
        let message = error["error"]["message"].as_str().unwrap_or_default();
        for known in ["hook", "command", "passive-check", "active-check", "lead"] {
            assert!(message.contains(known), "{error}");
        }
    }
    let out = lab.run(&["scripts", "new", "check", "orders"]);
    insta::assert_snapshot!("check-text", lab.redact(&stderr(&out)));
    assert!(!lab.user_file("my-hook").exists());
    // No name: each check kind has its own default.
    for (kind, name) in [
        ("passive-check", "my-passive-check"),
        ("active-check", "my-active-check"),
        ("lead", "my-lead"),
    ] {
        let v = lab.json(&["scripts", "new", kind], 0);
        assert_eq!(v["script"]["name"], name, "{v}");
        assert_eq!(v["script"]["kind"], kind, "{v}");
    }
}

#[test]
fn the_engine_loads_the_check_and_lead_templates_and_lists_their_checks() {
    let lab = Lab::new();
    lab.ok(&["scripts", "new", "passive-check", "demo-pc"]);
    lab.ok(&["scripts", "new", "active-check", "demo-ac"]);
    lab.ok(&["scripts", "new", "lead", "demo-lead"]);
    lab.start();
    let listed = lab.json(&["scripts", "list"], 0);
    for name in ["demo-pc", "demo-ac", "demo-lead"] {
        assert!(
            listed["scripts"].as_array().is_some_and(|r| r
                .iter()
                .any(|s| s["name"] == name && s["state"] == "running")),
            "{name}: {listed}"
        );
    }
    let checks = lab.json(&["checks", "list"], 0);
    let rows: Vec<(&str, &str)> = checks["checks"]
        .as_array()
        .expect("rows")
        .iter()
        .filter_map(|r| Some((r["id"].as_str()?, r["kind"].as_str()?)))
        .collect();
    assert!(rows.contains(&("custom.demo-pc", "passive")), "{checks}");
    assert!(rows.contains(&("custom.demo-ac", "active")), "{checks}");
}

#[test]
fn dry_run_shows_the_path_and_writes_nothing() {
    let lab = Lab::new();
    let v = lab.json(&["scripts", "new", "hook", "orders", "--dry-run"], 0);
    assert_eq!(v["script"]["dry_run"], true);
    assert!(!lab.user_file("orders").exists());
}

#[test]
fn the_engine_loads_both_templates_and_the_command_template_answers() {
    let lab = Lab::new();
    lab.ok(&["scripts", "new", "hook", "demo-hook"]);
    lab.ok(&["scripts", "new", "command", "demo-cmd"]);
    lab.start();
    let listed = lab.json(&["scripts", "list"], 0);
    let rows = listed["scripts"].as_array().expect("rows");
    let row = |name: &str| {
        rows.iter()
            .find(|r| r["name"] == name)
            .unwrap_or_else(|| panic!("{name} not listed: {listed}"))
    };
    assert_eq!(row("demo-hook")["state"], "running", "{listed}");
    assert_eq!(row("demo-hook")["hooks"].as_array().map(Vec::len), Some(2));
    assert_eq!(row("demo-cmd")["state"], "running", "{listed}");
    assert_eq!(
        row("demo-cmd")["commands"],
        serde_json::json!(["demo-cmd.count", "demo-cmd.probe"])
    );
    // The command reads the engine's flows.
    let counted = lab.json(&["demo-cmd.count", "path:/v1/orders/*"], 0);
    assert_eq!(counted["result"]["count"], 1, "{counted}");
    assert_eq!(counted["result"]["more"], false, "{counted}");
    // `probe` is level 2: off a terminal it needs --yes, and says so.
    let error = lab.json(&["demo-cmd.probe", "http://127.0.0.1:9/"], 1);
    assert_eq!(error["error"]["reason"], "confirmation-required", "{error}");
    // A project script is not approved: the engine lists it as untrusted,
    // and the output's trust command is the one to run.
    let made = lab.json(&["scripts", "new", "hook", "x", "--in-project"], 0);
    let trust = made["advice"]
        .as_array()
        .and_then(|a| a.iter().find(|a| a["type"] == "needs-trust"))
        .and_then(|a| a["command"].as_str())
        .expect("trust command")
        .to_owned();
    assert_eq!(trust, lab.printed("teapot scripts trust x"));
    lab.ok(&["scripts", "reload"]);
    let listed = lab.json(&["scripts", "list"], 0);
    let x = listed["scripts"]
        .as_array()
        .and_then(|r| r.iter().find(|s| s["name"] == "x"))
        .unwrap_or_else(|| panic!("x not listed: {listed}"));
    assert_eq!(x["state"], "untrusted", "{listed}");
    // A script written while the engine runs loads on `scripts reload`.
    lab.ok(&["scripts", "new", "hook", "later"]);
    lab.ok(&["scripts", "reload"]);
    let listed = lab.json(&["scripts", "list"], 0);
    assert!(
        listed["scripts"].as_array().is_some_and(|r| r
            .iter()
            .any(|s| s["name"] == "later" && s["state"] == "running")),
        "{listed}"
    );
}
