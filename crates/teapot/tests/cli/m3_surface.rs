//! CLI tests of bn-61zf (M3, notes/m3-layout.md).
//!
//! The M3 commands as an agent meets them, held to the same rules as the rest
//! of the agent-facing surface:
//!
//! - real output of the commands that need a running engine (`scripts reload`,
//!   `scripts run`, `lua eval`, `commands list`, `scripts list`, `proxy status`
//!   with its `health.scripts`) is checked against the schema `teapot schema`
//!   prints, success and error (these are the `STRUCTURAL_ONLY` entries of
//!   `snapshots.rs`);
//! - text and JSON snapshots of the M3 commands no other module snapshots;
//! - the `scripts` guide topic runs, step by step, against an engine, and the
//!   `lua-api` topic prints every row of the Lua reference;
//! - script-supplied text (a script's first lines, a command's help, an error
//!   message) comes out escaped in text output and intact in JSON.
//!
//! Every directory the binary sees is the test's own (bn-3kop). Loopback
//! only. The engine stops through `Drop`.

use std::collections::BTreeSet;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use serde_json::Value;
use teapot_api::commands::all;
use teapot_api::commands::guide::{command_of, split_command_line, topic};
use teapot_api::registry::error_schema;

use crate::exit_codes::{code, stderr, stdout};
use crate::flows::{project, spec};
use crate::json_schema::check;

/// What a script can put in a comment, a help text or an error message that
/// must never reach a terminal as control bytes.
const EVIL: &str = "\\27]0;pwned\\7\\27[2J";

/// A project with flows, private XDG directories and no script.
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
        Self { tmp, project }
    }

    fn root(&self) -> &Path {
        self.tmp.path()
    }

    /// bn-20av: `command` as a result prints it here: the working directory
    /// does not lead to the project, so it carries `--project`.
    fn printed(&self, command: &str) -> String {
        format!(
            "{command} --project {}",
            crate::test_support::canonical_path(&self.project).display()
        )
    }

    fn user_scripts(&self) -> PathBuf {
        self.root().join("config/teapot/scripts")
    }

    fn project_scripts(&self) -> PathBuf {
        let dir = self.project.join(".teapot/scripts");
        std::fs::create_dir_all(&dir).expect("project scripts");
        dir
    }

    /// `teapot <args> --project <project>`, off a terminal, in `format`
    /// (`None`: the default, text).
    fn run_as(&self, args: &[&str], format: Option<&str>) -> Output {
        let mut command = Command::new(env!("CARGO_BIN_EXE_teapot"));
        command.args(args).arg("--project").arg(&self.project);
        if let Some(format) = format {
            command.args(["--format", format]);
        }
        command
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
        command.output().expect("teapot runs")
    }

    fn run(&self, args: &[&str]) -> Output {
        self.run_as(args, None)
    }

    /// Runs `args` with `--json`, checks the output against the schema of the
    /// command it runs (the result on exit 0 and 3, the error otherwise) and
    /// returns it.
    fn valid(&self, args: &[&str], exit: i32) -> Value {
        let infos = all().expect("registry");
        let line = format!("teapot {}", args.join(" "));
        let info = command_of(&infos, &line).unwrap_or_else(|| panic!("{line} is no command"));
        let out = self.run_as(args, Some("json"));
        assert_eq!(
            code(&out),
            exit,
            "{line}\nstdout: {}\nstderr: {}",
            stdout(&out),
            stderr(&out)
        );
        let text = if exit == 0 || exit == 3 {
            stdout(&out)
        } else {
            stderr(&out)
        };
        let value: Value =
            serde_json::from_str(text.trim()).unwrap_or_else(|e| panic!("{line}: {e}: {text}"));
        let schema = if exit == 0 || exit == 3 {
            info.schema().result.clone()
        } else {
            error_schema()
        };
        let errors = check(&schema, &value);
        assert!(errors.is_empty(), "{line}: {errors:#?}\n{value}");
        value
    }

    fn start(&self) {
        let out = self.run(&["proxy", "start", "--detach", "--listen", "127.0.0.1:0"]);
        assert_eq!(code(&out), 0, "{}{}", stdout(&out), stderr(&out));
    }

    /// Output with the scratch directory replaced.
    fn steady(&self, text: &str) -> String {
        crate::test_support::normalize_temp_path(text, self.root(), "<root>")
    }
}

impl Drop for Lab {
    fn drop(&mut self) {
        // An engine this test started must not outlive it.
        let _ = self.run(&["proxy", "stop", "--timeout", "10"]);
    }
}

fn no_control_bytes(what: &str, text: &str) {
    for c in text.chars() {
        assert!(
            !c.is_control() || c == '\n',
            "{what}: raw control byte {c:?} in:\n{text}"
        );
    }
}

// --------------------------------------------- real output, against schemas

#[test]
fn engine_commands_validate_against_their_schemas() {
    let lab = Lab::new();
    // A command script from the template (the guide's first step), and a file.
    let made = lab.valid(&["scripts", "new", "command", "orders"], 0);
    assert!(
        made["script"]["path"].is_string() || made.is_object(),
        "{made}"
    );
    std::fs::write(
        lab.root().join("probe.lua"),
        "local t = require('teapot')\nreturn { flows = #t.flows.list('in:scope'), args = select('#', ...) }\n",
    )
    .expect("probe");
    lab.start();

    let reload = lab.valid(&["scripts", "reload"], 0);
    assert_eq!(reload["reload"]["failed"], 0, "{reload}");
    lab.valid(&["scripts", "reload", "orders"], 0);
    let run = lab.valid(&["scripts", "run", "./probe.lua"], 0);
    assert_eq!(run["run"]["result"]["args"], 0, "{run}");
    lab.valid(&["scripts", "run", "./missing.lua"], 1);
    let eval = lab.valid(&["lua", "eval", "return 1 + 1", "--yes"], 0);
    assert_eq!(eval["eval"]["result"], 2, "{eval}");
    // An error in the chunk: exit 1 with the line, and the fix.
    let error = lab.valid(&["lua", "eval", "error('boom')", "--yes"], 1);
    assert!(
        error["error"]["message"]
            .as_str()
            .is_some_and(|m| m.contains("eval:1") && m.contains("boom")),
        "{error}"
    );
    // Off a terminal a level 2 chunk needs --yes: the refusal names it.
    let error = lab.valid(&["lua", "eval", "return 1"], 1);
    assert!(
        error["error"]["message"]
            .as_str()
            .is_some_and(|m| m.contains("--yes")),
        "{error}"
    );
    let listed = lab.valid(&["commands", "list"], 0);
    let names: Vec<&str> = listed["commands"]
        .as_array()
        .expect("a list")
        .iter()
        .filter_map(|c| c["name"].as_str())
        .collect();
    assert_eq!(names, ["orders.count", "orders.probe"]);
    let scripts = lab.valid(&["scripts", "list"], 0);
    assert_eq!(scripts["scripts"][0]["state"], "running", "{scripts}");
    // `proxy status` carries the hooks' health and the disable threshold.
    let status = lab.valid(&["proxy", "status"], 0);
    assert_eq!(
        status["proxy"]["health"]["scripts"]["disable_after"], 20,
        "{status}"
    );

    // The text of what ran (digest, generation and counts are stable here).
    for (name, args) in [
        (
            "lua-eval",
            &["lua", "eval", "return {a = 1, b = 'x'}", "--yes"][..],
        ),
        ("scripts-reload", &["scripts", "reload"][..]),
        ("commands-list", &["commands", "list"][..]),
    ] {
        let out = lab.run(args);
        assert_eq!(code(&out), 0, "{name}: {}", stderr(&out));
        insta::assert_snapshot!(format!("m3-{name}-text"), lab.steady(&stdout(&out)));
    }
    let out = lab.run_as(
        &["lua", "eval", "return {a = 1, b = 'x'}", "--yes"],
        Some("json"),
    );
    insta::assert_snapshot!("m3-lua-eval-json", lab.steady(&stdout(&out)));
    let out = lab.run(&["lua", "eval", "error('boom')", "--yes"]);
    insta::assert_snapshot!("m3-lua-eval-error-text", lab.steady(&stderr(&out)));
}

#[test]
fn schema_does_not_list_script_commands_and_says_where_they_are() {
    let lab = Lab::new();
    lab.valid(&["scripts", "new", "command", "orders"], 0);
    lab.start();
    // A script command is not in `schema`: the listing has built-ins only, and
    // asking for one names `commands list` as the place to look.
    let listing = lab.valid(&["schema"], 0);
    let names: BTreeSet<&str> = listing["schema"]
        .as_array()
        .expect("a list")
        .iter()
        .filter_map(|c| c["name"].as_str())
        .collect();
    assert!(!names.contains("orders.count"), "{names:?}");
    let help = stdout(&lab.run(&["schema", "--help"]));
    assert!(help.contains("commands list"), "{help}");
    assert!(help.contains("not here"), "{help}");
    let out = lab.run_as(&["schema", "orders", "count"], Some("json"));
    assert_eq!(code(&out), 1, "{}", stdout(&out));
    let error: Value = serde_json::from_str(stderr(&out).trim()).expect("error envelope");
    assert!(
        error["error"]["fix"]
            .as_str()
            .is_some_and(|f| f.starts_with("teapot ")),
        "{error}"
    );
}

// ------------------------------------------------ text and JSON, no engine

#[test]
fn text_and_json_of_the_m3_commands_without_an_engine() {
    /// (snapshot name, the command, the exit it makes)
    type Case = (&'static str, &'static [&'static str], i32);
    let cases: &[Case] = &[
        ("scripts-new", &["scripts", "new", "hook", "audit"], 0),
        (
            "scripts-new-dry-run",
            &["scripts", "new", "command", "orders", "--dry-run"],
            0,
        ),
        (
            "scripts-new-in-project",
            &["scripts", "new", "hook", "audit", "--in-project"],
            0,
        ),
        (
            "scripts-trust-dry-run",
            &["scripts", "trust", "hello", "--dry-run"],
            0,
        ),
        (
            "scripts-trust-off-a-terminal",
            &["scripts", "trust", "hello"],
            4,
        ),
        (
            "scripts-trust-follow-off-a-terminal",
            &["scripts", "trust", "hello", "--follow"],
            4,
        ),
        (
            "scripts-trust-unknown",
            &["scripts", "trust", "nonesuch", "--dry-run"],
            1,
        ),
        ("scripts-untrust", &["scripts", "untrust", "hello"], 0),
        ("scripts-approvals-none", &["scripts", "approvals"], 0),
        ("scripts-check", &["scripts", "check", "hello"], 0),
        ("scripts-reload-no-engine", &["scripts", "reload"], 2),
        (
            "scripts-run-no-engine",
            &["scripts", "run", "./probe.lua"],
            2,
        ),
        (
            "lua-eval-no-engine",
            &["lua", "eval", "return 1", "--yes"],
            2,
        ),
        ("commands-list-no-engine", &["commands", "list"], 0),
    ];
    // bn-2358: each run has a fresh lab of its own; 8 run at a time, then
    // each is checked and snapshotted in order.
    let runs: Vec<(&Case, &str)> = cases
        .iter()
        .flat_map(|case| ["text", "json"].map(|format| (case, format)))
        .collect();
    let done = crate::snapshots::par_map(&runs, |&(&(_, args, _), format)| {
        let lab = Lab::new();
        std::fs::write(
            lab.project_scripts().join("hello.lua"),
            "local t = require('teapot')\nt.on('request', function() end)\n",
        )
        .expect("script");
        let out = lab.run_as(args, Some(format));
        (lab, out)
    });
    for (&(&(name, _, want), format), (lab, out)) in runs.iter().zip(done) {
        assert_eq!(
            code(&out),
            want,
            "{name} {format}: {}{}",
            stdout(&out),
            stderr(&out)
        );
        let shown = if want == 0 {
            stdout(&out)
        } else {
            stderr(&out)
        };
        // The digest of the one script is the same in every run; the
        // scratch directory is not.
        insta::assert_snapshot!(format!("m3-{name}-{format}"), lab.steady(&shown));
    }
}

// --------------------------------------------------- the guide, executed

/// The exit each step of the `scripts` recipe makes in the walk below, off a
/// terminal, in order. A new step fails the test until it has a row.
const SCRIPTS_WALK: &[(&str, i32)] = &[
    ("teapot scripts new command orders", 0),
    ("teapot scripts check orders", 0),
    ("teapot guide lua-api", 0),
    ("teapot proxy start --detach", 0),
    ("teapot scripts reload", 0),
    ("teapot scripts list", 0),
    ("teapot commands list --json", 0),
    ("teapot lua eval 'return 1 + 1' --yes", 0),
    ("teapot scripts run ./probe.lua", 0),
    ("teapot scripts new hook add-debug-header --in-project", 0),
    ("teapot scripts trust add-debug-header --dry-run", 0),
    // A person trusts at a terminal: level 3 off one.
    ("teapot scripts trust add-debug-header --digest 3f1c...", 4),
    // `3f1c...` is not a digest.
    (
        "teapot scripts trust add-debug-header --changed --digest 3f1c... --yes",
        1,
    ),
    ("teapot scripts trust add-debug-header --follow", 4),
    ("teapot scripts approvals", 0),
    ("teapot scripts untrust add-debug-header", 0),
    ("teapot scripts list --json", 0),
    ("teapot proxy status --json", 0),
    ("teapot config keys lua", 0),
    ("teapot config set lua.disable-after-failures 50", 0),
    ("teapot stop", 0),
];

#[test]
fn the_scripts_guide_walks_from_scripts_new_to_a_working_command() {
    let t = topic("scripts").expect("the scripts topic");
    let lines: Vec<&str> = t.steps.iter().map(|s| s.command).collect();
    let walk: Vec<&str> = SCRIPTS_WALK.iter().map(|(l, _)| *l).collect();
    assert_eq!(
        lines, walk,
        "the scripts recipe and SCRIPTS_WALK differ: give each step its exit"
    );
    let infos = all().expect("registry");
    let lab = Lab::new();
    std::fs::write(
        lab.root().join("probe.lua"),
        "local t = require('teapot')\nreturn 1\n",
    )
    .expect("probe");
    for (line, want) in SCRIPTS_WALK {
        assert!(command_of(&infos, line).is_some(), "{line}");
        let words = split_command_line(line);
        let mut args: Vec<&str> = words.iter().skip(1).map(String::as_str).collect();
        if line.starts_with("teapot proxy start") {
            args.extend(["--listen", "127.0.0.1:0"]);
        }
        let out = lab.run(&args);
        assert_eq!(
            code(&out),
            *want,
            "{line}\nstdout: {}\nstderr: {}",
            stdout(&out),
            stderr(&out)
        );
        if line.starts_with("teapot scripts new command") {
            // The recipe's comment names the commands the template defines.
            assert!(t.steps[0].comment.contains("`orders count`"));
        }
    }
    // The step that lists commands: the one it says runs, runs (and text,
    // `--help` and the dotted spelling agree).
    let listed = lab.valid(&["commands", "list"], 0);
    assert_eq!(listed["commands"][0]["name"], "orders.count", "{listed}");
    let help = lab.run(&["orders", "count", "--help"]);
    assert_eq!(code(&help), 0, "{}", stderr(&help));
    let ran = lab.run(&["orders", "count", "--json"]);
    assert_eq!(code(&ran), 0, "{}{}", stdout(&ran), stderr(&ran));
    let value: Value = serde_json::from_str(stdout(&ran).trim()).expect("JSON");
    assert_eq!(value["result"]["count"], 0, "{value}");
    assert_eq!(code(&lab.run(&["orders.count"])), 0);
}

/// The `inspect` recipe's noise steps run (the rest of that recipe is run
/// by `snapshots.rs` and `flows.rs`).
#[test]
fn the_noise_steps_of_the_guide_run() {
    let lab = Lab::new();
    let t = topic("inspect").expect("the inspect topic");
    let mut ran = 0;
    for step in t.steps.iter().filter(|s| s.command.contains("noise")) {
        let words = split_command_line(step.command);
        let args: Vec<&str> = words.iter().skip(1).map(String::as_str).collect();
        let out = lab.run(&args);
        assert_eq!(
            code(&out),
            0,
            "{}\n{}{}",
            step.command,
            stdout(&out),
            stderr(&out)
        );
        ran += 1;
    }
    assert_eq!(ran, 3);
    // The setting it wrote is read back and is valid for the engine.
    let out = lab.run(&["config", "reload"]);
    assert_eq!(code(&out), 0, "{}{}", stdout(&out), stderr(&out));
}

#[test]
fn the_lua_api_topic_prints_every_row_of_the_reference() {
    let lab = Lab::new();
    let text = stdout(&lab.run(&["guide", "lua-api"]));
    let json = lab.valid(&["guide", "lua-api"], 0);
    let rows = json["guide"]["reference"].as_array().expect("rows");
    // The rows are the code's own table (`REFERENCE`, whose every installed
    // field is checked in teapot-lua); the text prints each of them.
    assert!(rows.len() > 100, "{} rows", rows.len());
    assert_eq!(json["guide"]["content"], text.as_str());
    for row in rows {
        for key in ["name", "signature", "summary"] {
            let value = row[key].as_str().expect("a string");
            assert!(text.contains(value), "{value} is not printed");
        }
    }
    for name in [
        "t.http.send",
        "t.command",
        "t.on",
        "flow:tag",
        "flow.note",
        "t.util.json.encode",
    ] {
        assert!(rows.iter().any(|r| r["name"] == name), "{name}");
    }
    // The other topics carry no reference.
    let other = lab.valid(&["guide", "scripts"], 0);
    assert!(other["guide"].get("reference").is_none(), "{other}");
    // `t.later` is the reserved name of a later version, and says so
    // (`t.check` came in M5, bn-2324; `t.lead` and `t.findings`, bn-3jf5).
    let check = rows
        .iter()
        .find(|r| r["name"] == "t.later")
        .expect("t.later");
    assert_eq!(check["works_in"], "later", "{check}");
    assert_eq!(check["available_in"], "a later version", "{check}");
    for name in ["t.lead", "t.findings.list", "t.findings.get"] {
        let row = rows.iter().find(|r| r["name"] == name).expect(name);
        assert_ne!(row["works_in"], "later", "{row}");
    }
}

// ----------------------------------------- script-supplied text is escaped

#[test]
fn script_supplied_text_is_escaped_in_text_output_and_intact_in_json() {
    let lab = Lab::new();
    // A project script whose comments and command help hold control bytes.
    let hostile = format!(
        "-- {EVIL_RAW}\nlocal t = require('teapot')\n-- {EVIL_RAW}\nt.on('request', function() end)\n",
        EVIL_RAW = "\u{1b}]0;pwned\u{7}\u{1b}[2J"
    );
    std::fs::write(lab.project_scripts().join("hello.lua"), hostile).expect("script");
    // A user script (runs without trust) with hostile help and an error.
    std::fs::write(
        lab.user_scripts().join("evil.lua"),
        format!(
            "local t = require('teapot')\n\
             t.command('evil.run', {{ help = '{EVIL}', level = 1, mutates = false }}, function()\n\
               error('{EVIL}')\n\
             end)\n"
        ),
    )
    .expect("script");

    // Without an engine: the dry-run look, the check, the approvals.
    for args in [
        &["scripts", "trust", "hello", "--dry-run"][..],
        &["scripts", "check", "hello"][..],
        &["scripts", "list"][..],
        &["scripts", "approvals"][..],
        &["scripts", "untrust", "hello"][..],
    ] {
        for format in ["text", "pretty"] {
            let out = lab.run_as(args, Some(format));
            assert!(code(&out) <= 4, "{args:?}");
            no_control_bytes(&args.join(" "), &stdout(&out));
            no_control_bytes(&args.join(" "), &stderr(&out));
        }
    }
    // JSON keeps the bytes, as escapes of the JSON string.
    let out = lab.run_as(&["scripts", "trust", "hello", "--dry-run"], Some("json"));
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    assert!(!stdout(&out).contains('\u{1b}'), "raw ESC in JSON");

    // With an engine: a script command's help and its error.
    lab.start();
    for args in [
        &["commands", "list"][..],
        &["evil.run", "--help"][..],
        &["evil.run"][..],
        &["scripts", "list"][..],
        &["scripts", "reload"][..],
        &["proxy", "status"][..],
    ] {
        for format in ["text", "pretty"] {
            let out = lab.run_as(args, Some(format));
            no_control_bytes(&args.join(" "), &stdout(&out));
            no_control_bytes(&args.join(" "), &stderr(&out));
        }
    }
}

// ------------------------------------------------------------ small fixes

#[test]
fn a_config_dry_run_has_no_next_step_and_a_save_has() {
    let lab = Lab::new();
    let dry = lab.valid(
        &[
            "config",
            "set",
            "lua.disable-after-failures",
            "5",
            "--dry-run",
        ],
        0,
    );
    assert_eq!(dry["setting"]["saved"], false, "{dry}");
    assert!(
        !dry["advice"]
            .as_array()
            .expect("advice")
            .iter()
            .any(|a| a["type"] == "next"),
        "{dry}"
    );
    let saved = lab.valid(&["config", "set", "lua.disable-after-failures", "5"], 0);
    assert!(
        saved["advice"]
            .as_array()
            .expect("advice")
            .iter()
            .any(|a| a["command"] == lab.printed("teapot config get lua.disable-after-failures")),
        "{saved}"
    );
}

#[test]
fn a_level_3_refusal_names_the_command_for_a_person() {
    let lab = Lab::new();
    std::fs::write(
        lab.project_scripts().join("hello.lua"),
        "local t = require('teapot')\nt.on('request', function() end)\n",
    )
    .expect("script");
    // The look comes first for a command that has one.
    let error = lab.valid(&["scripts", "trust", "hello", "--follow"], 4);
    assert_eq!(
        error["error"]["fix"],
        lab.printed("teapot scripts trust hello --dry-run"),
        "{error}"
    );
    let error = lab.valid(&["rules", "approve", "r1"], 4);
    assert_eq!(
        error["error"]["fix"],
        lab.printed("teapot rules approve r1"),
        "{error}"
    );
}
