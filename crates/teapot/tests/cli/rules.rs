//! CLI tests of `teapot rules`.
//!
//! Owner: bn-2us.
//!
//! The binary runs over a project in a temporary directory: offline (the
//! handlers write `config.toml` themselves) and against a real engine in this
//! process (the handlers write it and put the compiled set in force, and a
//! request through the proxy then meets the rule).

use std::io::{Read as _, Write as _};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::Duration;

use serde_json::Value;
use teapot_store::project::ProjectDir;

use crate::exit_codes::{code, stderr, stdout};
use crate::flows::{Spec, project, spec};
use teapot_test_support::sock::bounded_within;

fn host_spec(host: &'static str, path: &str) -> Spec {
    Spec {
        host,
        request_headers: vec![(b"host".to_vec(), host.as_bytes().to_vec())],
        ..spec(path)
    }
}

/// A project with three recorded flows on two hosts.
fn recorded() -> (tempfile::TempDir, PathBuf) {
    project(vec![
        host_spec("api.example.test", "/a"),
        host_spec("api.example.test", "/b"),
        host_spec("other.example", "/c"),
    ])
}

fn run(root: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_teapot"))
        .args(args)
        .arg("--project")
        .arg(root)
        .env("HOME", root)
        .env_remove("XDG_DATA_HOME")
        .env("XDG_STATE_HOME", root.join("state"))
        .env_remove("TEAPOT_PASS")
        .env_remove("TEAPOT_FORMAT")
        .env("TERM", "xterm")
        .env("NO_COLOR", "1")
        .current_dir(root)
        .stdin(Stdio::null())
        .output()
        .expect("teapot runs")
}

/// `args --json`: the parsed envelope, with `want` as the exit code.
fn json(root: &Path, args: &[&str], want: i32) -> Value {
    let mut all = args.to_vec();
    all.push("--json");
    let out = run(root, &all);
    assert_eq!(
        code(&out),
        want,
        "{args:?}: {}{}",
        stdout(&out),
        stderr(&out)
    );
    let text = if want == 0 {
        stdout(&out)
    } else {
        stderr(&out)
    };
    serde_json::from_str(text.trim()).unwrap_or_else(|e| panic!("{e}: {text}"))
}

fn text(root: &Path, args: &[&str], want: i32) -> String {
    let out = run(root, args);
    assert_eq!(
        code(&out),
        want,
        "{args:?}: {}{}",
        stdout(&out),
        stderr(&out)
    );
    if want == 0 {
        stdout(&out)
    } else {
        stderr(&out)
    }
}

fn config(root: &Path) -> String {
    std::fs::read_to_string(root.join(".teapot/config.toml")).unwrap_or_default()
}

fn names(root: &Path) -> Vec<String> {
    json(root, &["rules", "list"], 0)["rules"]
        .as_array()
        .expect("rules")
        .iter()
        .map(|r| r["name"].as_str().expect("name").to_owned())
        .collect()
}

#[test]
fn text_and_json_output_are_stable() {
    let (_tmp, root) = recorded();
    insta::assert_snapshot!("rules-list-empty-text", text(&root, &["rules", "list"], 0));
    insta::assert_snapshot!(
        "rules-list-empty-json",
        text(&root, &["rules", "list", "--json"], 0)
    );
    text(&root, &["scope", "add", "example.test", "--subdomains"], 0);
    insta::assert_snapshot!(
        "rules-add-text",
        text(
            &root,
            &[
                "rules",
                "add",
                "set-header",
                "host:api.example.test",
                "X-Test: 1"
            ],
            0
        )
    );
    insta::assert_snapshot!(
        "rules-add-no-filter-json",
        text(
            &root,
            &["rules", "add", "block", "-", "--name", "quiet", "--json"],
            0
        )
    );
    insta::assert_snapshot!(
        "rules-add-dry-run-json",
        text(
            &root,
            &[
                "rules",
                "add",
                "replace",
                "host:api.example.test",
                "beta",
                "gamma",
                "--direction",
                "response",
                "--dry-run",
                "--json"
            ],
            0
        )
    );
    text(
        &root,
        &["rules", "add", "map-local", "path:/x", "fixture.json"],
        0,
    );
    insta::assert_snapshot!("rules-list-text", text(&root, &["rules", "list"], 0));
    insta::assert_snapshot!(
        "rules-list-json",
        text(&root, &["rules", "list", "--json"], 0)
    );
    insta::assert_snapshot!(
        "rules-toggle-text",
        text(&root, &["rules", "toggle", "set-header-1"], 0)
    );
    insta::assert_snapshot!(
        "rules-remove-text",
        text(&root, &["rules", "remove", "2"], 0)
    );
    insta::assert_snapshot!(
        "rules-remove-missing",
        text(&root, &["rules", "remove", "9"], 1)
    );
}

#[test]
fn a_rule_with_no_filter_is_listed_as_in_scope() {
    let (_tmp, root) = recorded();
    for filter in ["-", "in:scope"] {
        let name = format!("quiet-{}", names(&root).len());
        let added = json(
            &root,
            &["rules", "add", "block", filter, "--name", &name],
            0,
        );
        assert_eq!(added["added"][0]["filter"], "in:scope", "{added}");
    }
    let listed = json(&root, &["rules", "list"], 0);
    for rule in listed["rules"].as_array().expect("rules") {
        assert_eq!(rule["filter"], "in:scope", "{listed}");
        assert_eq!(rule["status"], "running", "{listed}");
    }
    assert!(
        !config(&root).contains("filter"),
        "no filter is written: {}",
        config(&root)
    );
}

#[test]
fn a_host_term_outside_scope_is_refused_with_the_fix() {
    let (_tmp, root) = recorded();
    let before = config(&root);
    let err = json(
        &root,
        &[
            "rules",
            "add",
            "set-header",
            "host:other.example",
            "X-Test: 1",
        ],
        4,
    );
    assert_eq!(err["error"]["reason"], "out-of-scope-host", "{err}");
    assert_eq!(
        err["error"]["fix"], "teapot scope add other.example",
        "{err}"
    );
    let in_advice = err["advice"]
        .as_array()
        .expect("advice")
        .iter()
        .any(|a| a["command"] == "teapot scope add other.example");
    assert!(in_advice, "{err}");
    assert_eq!(config(&root), before, "nothing was added");
    assert_eq!(names(&root), Vec::<String>::new());

    // A wildcard is aimed at its base name; a `not` term is not an aim.
    let wild = json(&root, &["rules", "add", "block", "host:*.other.example"], 4);
    assert_eq!(
        wild["error"]["fix"], "teapot scope add '*.other.example'",
        "{wild}"
    );
    // The fix works, and the same command then succeeds.
    json(&root, &["scope", "add", "other.example"], 0);
    json(
        &root,
        &[
            "rules",
            "add",
            "set-header",
            "host:other.example",
            "X-Test: 1",
        ],
        0,
    );
    json(
        &root,
        &["rules", "add", "block", "not host:elsewhere.example"],
        0,
    );
    assert_eq!(names(&root).len(), 2);
}

#[test]
fn dry_run_lists_the_matching_flows_and_writes_nothing() {
    let (_tmp, root) = recorded();
    json(&root, &["scope", "add", "api.example.test"], 0);
    let before = config(&root);
    let dry = json(
        &root,
        &[
            "rules",
            "add",
            "set-header",
            "host:api.example.test",
            "X-Test: 1",
            "--dry-run",
        ],
        0,
    );
    let row = &dry["added"][0];
    assert_eq!(row["change"], "would-add", "{dry}");
    assert_eq!(row["flows"], 2, "{dry}");
    assert_eq!(row["flow_ids"].as_array().map(Vec::len), Some(2), "{dry}");
    // With no filter: the in-scope flows.
    let none = json(&root, &["rules", "add", "block", "-", "--dry-run"], 0);
    assert_eq!(none["added"][0]["flows"], 2, "{none}");
    assert_eq!(config(&root), before, "a dry run writes nothing");
    assert_eq!(names(&root), Vec::<String>::new());
}

#[test]
fn add_list_toggle_and_remove_keep_the_order_and_the_file() {
    let (_tmp, root) = recorded();
    json(&root, &["scope", "add", "example.test", "--subdomains"], 0);
    json(
        &root,
        &[
            "rules",
            "add",
            "set-header",
            "host:api.example.test",
            "X-Test: 1",
        ],
        0,
    );
    json(
        &root,
        &[
            "rules",
            "add",
            "set-header",
            "-",
            "X-Late",
            "--remove",
            "--order",
            "5",
        ],
        0,
    );
    json(
        &root,
        &["rules", "add", "block", "path:/ads/*", "--order=-1"],
        0,
    );
    // Run order: by `order`, then file position; names follow `<kind>-<k>`.
    assert_eq!(names(&root), ["block-1", "set-header-1", "set-header-2"]);
    let listed = json(&root, &["rules", "list"], 0);
    assert_eq!(listed["rules"][0]["n"], 1, "{listed}");
    assert_eq!(listed["rules"][1]["summary"], "set X-Test: 1", "{listed}");
    assert_eq!(listed["rules"][2]["summary"], "remove X-Late", "{listed}");

    let off = json(&root, &["rules", "toggle", "2"], 0);
    assert_eq!(off["toggled"][0]["change"], "disabled", "{off}");
    assert_eq!(off["toggled"][0]["status"], "off", "{off}");
    assert!(config(&root).contains("enabled = false"));
    let on = json(&root, &["rules", "toggle", "set-header-1"], 0);
    assert_eq!(on["toggled"][0]["status"], "running", "{on}");

    let gone = json(&root, &["rules", "remove", "block-1"], 0);
    assert_eq!(gone["removed"][0]["name"], "block-1", "{gone}");
    let restore = gone["advice"]
        .as_array()
        .expect("advice")
        .iter()
        .find(|a| a["type"] == "restore")
        .expect("restore advice");
    let command = restore["command"].as_str().expect("command").to_owned();
    assert_eq!(
        command,
        "teapot rules add block 'path:/ads/*' --name block-1 --order=-1"
    );
    assert_eq!(names(&root), ["set-header-1", "set-header-2"]);

    // Names are unique, and a number is never a name.
    json(
        &root,
        &["rules", "add", "block", "-", "--name", "set-header-1"],
        1,
    );
    json(&root, &["rules", "add", "block", "-", "--name", "7"], 1);
    json(&root, &["rules", "toggle", "nope"], 1);
    json(&root, &["rules", "toggle", "3"], 1);
    json(&root, &["rules", "remove", "0"], 1);
}

#[test]
fn bad_rules_are_usage_errors_that_say_how_to_write_them() {
    let (_tmp, root) = recorded();
    for (args, needle) in [
        (
            &["rules", "add", "set-header", "-", "NoColon"][..],
            "Name: value",
        ),
        (&["rules", "add", "block", "-", "extra"][..], "no arguments"),
        (&["rules", "add", "map-remote", "-"][..], "destination"),
        (
            &["rules", "add", "map-remote", "-", "ftp://example.test"][..],
            "http://",
        ),
        (
            &["rules", "add", "replace", "-", "x", "y", "z"][..],
            "pattern",
        ),
        (
            &["rules", "add", "replace", "-", "(", "y", "--regex"][..],
            "regex",
        ),
        (&["rules", "add", "block", "host:("][..], "filter"),
        (
            &["rules", "add", "block", "-", "--direction", "response"][..],
            "requests only",
        ),
        (
            &["rules", "add", "block", "-", "--remove"][..],
            "set-header",
        ),
    ] {
        let err = json(&root, args, 1);
        let message = err["error"]["message"].as_str().unwrap_or_default();
        assert!(message.contains(needle), "{args:?}: {err}");
        assert!(err["error"]["fix"].is_string(), "{args:?}: {err}");
    }
    assert_eq!(names(&root), Vec::<String>::new());
}

#[test]
fn a_map_local_rule_is_added_unapproved_and_names_its_approve_command() {
    let (_tmp, root) = recorded();
    let added = json(
        &root,
        &[
            "rules",
            "add",
            "map-local",
            "path:/x",
            "fixture.json",
            "--status",
            "201",
        ],
        0,
    );
    assert_eq!(added["added"][0]["status"], "unapproved", "{added}");
    let advice = added["advice"].as_array().expect("advice");
    assert!(
        advice
            .iter()
            .any(|a| a["command"] == "teapot rules approve map-local-1"),
        "{added}"
    );
    let listed = json(&root, &["rules", "list"], 0);
    assert_eq!(listed["rules"][0]["status"], "unapproved", "{listed}");
    // Off a terminal neither approving nor `--approve` works (level 3).
    json(&root, &["rules", "approve", "1"], 4);
    json(
        &root,
        &[
            "rules",
            "add",
            "map-local",
            "-",
            "f.json",
            "--approve",
            "--name",
            "other",
        ],
        4,
    );
    assert_eq!(
        names(&root),
        ["map-local-1"],
        "the refused add added nothing"
    );
    json(&root, &["rules", "approve", "nope"], 4);
    // Only a map-local rule has anything to approve.
    json(&root, &["rules", "add", "block", "-"], 0);
    json(&root, &["rules", "revoke", "block-1"], 1);
}

#[test]
fn each_change_is_in_the_audit_log() {
    let (_tmp, root) = recorded();
    json(&root, &["rules", "add", "block", "-"], 0);
    json(&root, &["rules", "toggle", "1"], 0);
    json(&root, &["rules", "remove", "1"], 0);
    json(&root, &["rules", "list"], 0);
    let conn = teapot_store::open::open_read(&ProjectDir::new(&root)).expect("open");
    let rows = teapot_store::audit::recent(&conn, 100).expect("rows");
    let rules: Vec<_> = rows
        .iter()
        .filter(|e| e.command.starts_with("rules."))
        .collect();
    let names: Vec<&str> = rules.iter().map(|e| e.command.as_str()).collect();
    assert_eq!(
        names,
        ["rules.add", "rules.toggle", "rules.remove"],
        "a read is not audited, every change is"
    );
    for event in &rules {
        assert_eq!((event.exit_code, event.destructive), (0, 1), "{event:?}");
    }
}

/// A plain-HTTP request through the proxy at `proxy`, to `host`.
fn through(proxy: std::net::SocketAddr, host: &str) -> String {
    let mut stream = bounded_within(
        TcpStream::connect(proxy).expect("connect"),
        Duration::from_secs(30),
    );
    // A hang guard, not a performance bound.
    write!(
        stream,
        "GET http://{host}/x HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n"
    )
    .expect("write");
    let mut reply = Vec::new();
    let _ = stream.read_to_end(&mut reply);
    String::from_utf8_lossy(&reply).into_owned()
}

#[test]
fn a_running_engine_applies_a_rule_to_the_next_request() {
    let (tmp, root) = recorded();
    std::fs::write(root.join(".teapot/config.toml"), "[proxy]\nport = 0\n").expect("config");
    let run_dir = tmp.path().join("run");
    std::fs::create_dir_all(&run_dir).expect("run dir");
    let vars = [
        ("XDG_RUNTIME_DIR", run_dir),
        ("XDG_DATA_HOME", tmp.path().join("data")),
        ("XDG_STATE_HOME", tmp.path().join("state")),
    ];
    let mut env = teapot_core::dirs::Env::new();
    for (k, v) in &vars {
        env = env.with(k, v.clone());
    }
    let mut options = teapot_engine::engine::EngineOptions::new(ProjectDir::new(&root), env);
    options.handle_signals = false;
    options.log = None;
    let (tx, rx) = std::sync::mpsc::channel();
    let thread = std::thread::spawn(move || {
        teapot_engine::engine::run(options, |started| {
            tx.send(started.clone()).expect("send started");
        })
    });
    // A hang guard, not a performance bound.
    let started = rx
        .recv_timeout(Duration::from_secs(60))
        .expect("the engine started");
    let cli = |args: &[&str], want: i32| -> Value {
        let mut command = Command::new(env!("CARGO_BIN_EXE_teapot"));
        command
            .args(args)
            .arg("--json")
            .arg("--project")
            .arg(&root)
            .env("HOME", &root)
            .env_remove("TEAPOT_FORMAT")
            .env("NO_COLOR", "1")
            .current_dir(&root)
            .stdin(Stdio::null());
        for (k, v) in &vars {
            command.env(k, v);
        }
        let out = command.output().expect("teapot runs");
        assert_eq!(
            code(&out),
            want,
            "{args:?}: {}{}",
            stdout(&out),
            stderr(&out)
        );
        let text = if want == 0 {
            stdout(&out)
        } else {
            stderr(&out)
        };
        serde_json::from_str(text.trim()).unwrap_or(Value::Null)
    };
    let running = || started.engine.rules.current().len();
    let host = "blocked.example.test";

    // No rule: the request is not answered by one.
    assert_eq!(running(), 0);
    assert!(!through(started.listener, host).contains("blocked-by-rule"));

    // The rule is in force before `rules add` returns, so the very next
    // request meets it.
    cli(&["scope", "add", host], 0);
    let added = cli(&["rules", "add", "block", &format!("host:{host}")], 0);
    assert_eq!(added["added"][0]["status"], "running", "{added}");
    assert_eq!(running(), 1);
    let blocked = through(started.listener, host);
    assert!(blocked.starts_with("HTTP/1.1 403"), "{blocked}");
    assert!(blocked.contains("blocked-by-rule"), "{blocked}");

    // Off: the next request is not blocked. On again: it is.
    cli(&["rules", "toggle", "block-1"], 0);
    assert_eq!(running(), 0);
    assert!(!through(started.listener, host).contains("blocked-by-rule"));
    cli(&["rules", "toggle", "1"], 0);
    assert_eq!(running(), 1);
    assert!(through(started.listener, host).contains("blocked-by-rule"));

    // Removed: gone from the engine and from the file.
    cli(&["rules", "remove", "block-1"], 0);
    assert_eq!(running(), 0);
    assert!(!through(started.listener, host).contains("blocked-by-rule"));
    assert!(!config(&root).contains("block-1"), "{}", config(&root));

    // A map-local rule the engine holds is listed unapproved and does not run.
    cli(&["rules", "add", "map-local", "-", "fixture.json"], 0);
    assert_eq!(running(), 0);
    assert_eq!(
        started.engine.rules.current().disabled().len(),
        1,
        "listed as not running"
    );
    let listed = cli(&["rules", "list"], 0);
    assert_eq!(listed["rules"][0]["status"], "unapproved", "{listed}");

    started.shutdown.request();
    thread
        .join()
        .expect("engine thread")
        .expect("engine stopped cleanly");
}
