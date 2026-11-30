//! CLI tests of `teapot scope`, including the atomic rewrite under a kill.
//!
//! Owner: bn-3hf.
//!
//! The binary runs over a project in a temporary directory: offline (the
//! handlers write `config.toml` themselves) and against a real engine in this
//! process (the handlers write it and swap the engine's scope snapshot, and
//! the gate's own check then judges a request).

use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::Duration;

use serde_json::Value;
use teapot_core::flow::{
    ConnectionFacts, Destination, Headers, HttpVersion, Request, RequestLine, Scheme, Timing,
    WireBytes,
};
use teapot_store::project::ProjectDir;

use crate::exit_codes::{code, stderr, stdout};
use crate::flows::{Spec, project, spec};

const PASS: &str = r#"format = 1
id = "scope-1"
name = "scope tests"

[approval]
owner = "Owner Ltd"
reference = "SOW-9"
operator = "tester"
valid_from = "2020-01-01T00:00:00Z"
valid_until = "2099-01-01T00:00:00Z"
revoked = false

[[destination]]
label = "app"
address = "192.0.2.10"
protocol = "tcp"
ports = [443]
names = ["app.example.test", "api.example.test"]

[[destination]]
label = "same"
address = "192.0.2.11"
protocol = "tcp"
ports = [443]
names = ["app.example.test"]

[[destination]]
label = "plain"
address = "192.0.2.20"
protocol = "tcp"
ports = [80]
hostname = "hint.example.test"
"#;

/// A pass whose destinations list no names and no hints.
const PASS_NO_NAMES: &str = r#"format = 1
id = "scope-2"
name = "no names"

[approval]
owner = "Owner Ltd"
reference = "SOW-9"
operator = "tester"
valid_from = "2020-01-01T00:00:00Z"
valid_until = "2099-01-01T00:00:00Z"
revoked = false

[[destination]]
label = "plain"
address = "192.0.2.20"
protocol = "tcp"
ports = [80]
"#;

fn host_spec(host: &'static str, path: &str) -> Spec {
    Spec {
        host,
        request_headers: vec![(b"host".to_vec(), host.as_bytes().to_vec())],
        ..spec(path)
    }
}

/// A project with four recorded flows on three hosts.
fn recorded() -> (tempfile::TempDir, PathBuf) {
    project(vec![
        host_spec("app.example.test", "/a"),
        host_spec("app.example.test", "/b"),
        host_spec("api.example.test", "/c"),
        host_spec("other.example", "/d"),
    ])
}

fn run(root: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_teapot"))
        .args(args)
        .arg("--project")
        .arg(root)
        .env("HOME", root)
        .env_remove("XDG_DATA_HOME")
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

fn entries(root: &Path) -> Vec<String> {
    json(root, &["scope", "list"], 0)["scope"]
        .as_array()
        .expect("scope")
        .iter()
        .map(|r| r["entry"].as_str().expect("entry").to_owned())
        .collect()
}

fn pass_file(dir: &Path, body: &str) -> PathBuf {
    let path = dir.join("engagement.pass.toml");
    std::fs::write(&path, body).expect("pass");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).expect("mode");
    path
}

fn flows_in_scope(root: &Path) -> Vec<String> {
    let found = json(
        root,
        &["flows", "list", "in:scope", "--fields", "id,path"],
        0,
    );
    found["flows"]
        .as_array()
        .expect("flows")
        .iter()
        .map(|f| f["path"].as_str().unwrap_or("?").to_owned())
        .collect()
}

#[test]
fn adding_twice_leaves_one_entry_and_exits_zero() {
    let (_tmp, root) = recorded();
    let first = json(&root, &["scope", "add", "app.example.test"], 0);
    assert_eq!(first["added"][0]["status"], "added", "{first}");
    let second = json(&root, &["scope", "add", "APP.example.test."], 0);
    assert_eq!(second["added"][0]["status"], "already-in-scope", "{second}");
    assert_eq!(entries(&root), ["app.example.test"]);
    assert_eq!(
        config(&root).matches("[[scope]]").count(),
        1,
        "{}",
        config(&root)
    );
    // The same host with other flags is another entry.
    json(
        &root,
        &["scope", "add", "app.example.test", "--path", "/api/*"],
        0,
    );
    assert_eq!(entries(&root), ["app.example.test", "app.example.test"]);
}

#[test]
fn text_and_json_output_are_stable() {
    let (_tmp, root) = recorded();
    insta::assert_snapshot!("scope-list-empty-text", text(&root, &["scope", "list"], 0));
    insta::assert_snapshot!(
        "scope-list-empty-json",
        text(&root, &["scope", "list", "--json"], 0)
    );
    insta::assert_snapshot!(
        "scope-add-text",
        text(&root, &["scope", "add", "example.test", "--subdomains"], 0)
    );
    insta::assert_snapshot!(
        "scope-add-again-text",
        text(&root, &["scope", "add", "example.test", "--subdomains"], 0)
    );
    text(
        &root,
        &[
            "scope",
            "add",
            "https://app.example.test:8443",
            "--path",
            "/api/*",
        ],
        0,
    );
    insta::assert_snapshot!("scope-list-text", text(&root, &["scope", "list"], 0));
    insta::assert_snapshot!(
        "scope-list-json",
        text(&root, &["scope", "list", "--json"], 0)
    );
    insta::assert_snapshot!(
        "scope-add-dry-run-json",
        text(
            &root,
            &["scope", "add", "other.example", "--dry-run", "--json"],
            0
        )
    );
    insta::assert_snapshot!(
        "scope-remove-text",
        text(
            &root,
            &["scope", "remove", "example.test", "--subdomains"],
            0
        )
    );
    insta::assert_snapshot!(
        "scope-remove-missing",
        text(&root, &["scope", "remove", "example.test"], 1)
    );
    insta::assert_snapshot!("scope-clear-text", text(&root, &["scope", "clear"], 0));
    insta::assert_snapshot!("scope-clear-again", text(&root, &["scope", "clear"], 0));
}

#[test]
fn bad_entries_are_usage_errors_that_say_how_to_write_them() {
    let (_tmp, root) = recorded();
    for (args, needle) in [
        (&["scope", "add", "ftp://example.test"][..], "scheme"),
        (&["scope", "add", "example.test/path"][..], "not a host"),
        (&["scope", "add", "com", "--subdomains"][..], "single label"),
        (
            &["scope", "add", "example.test", "--path", "api"][..],
            "path",
        ),
        (&["scope", "add"][..], "name what to add"),
    ] {
        let err = json(&root, args, 1);
        let message = err["error"]["message"].as_str().unwrap_or_default();
        assert!(message.contains(needle), "{args:?}: {err}");
        assert!(err["error"]["fix"].is_string(), "{args:?}: {err}");
    }
    assert_eq!(entries(&root), Vec::<String>::new());
}

#[test]
fn dry_run_shows_the_entry_and_the_flows_it_would_put_in_scope() {
    let (_tmp, root) = recorded();
    let before = config(&root);
    let dry = json(
        &root,
        &["scope", "add", "example.test", "--subdomains", "--dry-run"],
        0,
    );
    assert_eq!(dry["added"][0]["status"], "would-add", "{dry}");
    assert_eq!(dry["added"][0]["flows"], 3, "{dry}");
    let narrow = json(&root, &["scope", "add", "app.example.test", "--dry-run"], 0);
    assert_eq!(narrow["added"][0]["flows"], 2, "{narrow}");
    assert_eq!(config(&root), before, "a dry run writes nothing");
    assert_eq!(entries(&root), Vec::<String>::new());
}

#[test]
fn flows_list_answers_in_scope_from_the_cli() {
    let (_tmp, root) = recorded();
    assert_eq!(flows_in_scope(&root), Vec::<String>::new(), "empty scope");
    json(&root, &["scope", "add", "app.example.test"], 0);
    let mut inside = flows_in_scope(&root);
    inside.sort();
    assert_eq!(inside, ["/a", "/b"]);
    json(&root, &["scope", "add", "example.test", "--subdomains"], 0);
    assert_eq!(flows_in_scope(&root).len(), 3);
    let count = json(&root, &["flows", "list", "in:scope", "--count"], 0);
    assert_eq!(count["flows"]["matched"], 3, "{count}");
    let out = json(
        &root,
        &["flows", "list", "not in:scope", "--fields", "path"],
        0,
    );
    assert_eq!(out["flows"][0]["path"], "/d", "{out}");
}

/// bn-1ca5: every flows command that takes a filter answers `in:scope`.
#[test]
fn tag_export_and_delete_answer_in_scope() {
    let (_tmp, root) = recorded();
    json(&root, &["scope", "add", "app.example.test"], 0);

    let tagged = json(&root, &["flows", "tag", "in:scope", "inside"], 0);
    assert_eq!(tagged["tagged"]["count"], 2, "{tagged}");
    let found = json(
        &root,
        &["flows", "list", "tag:inside", "--fields", "path"],
        0,
    );
    let mut paths: Vec<&str> = found["flows"]
        .as_array()
        .expect("flows")
        .iter()
        .map(|f| f["path"].as_str().unwrap_or("?"))
        .collect();
    paths.sort_unstable();
    assert_eq!(paths, ["/a", "/b"], "{found}");

    let exported = json(&root, &["flows", "export", "in:scope"], 0);
    let flows = exported["export"]["flows"].as_array().expect("flows");
    assert_eq!(flows.len(), 2, "{exported}");

    let deleted = json(&root, &["flows", "delete", "in:scope", "--yes"], 0);
    assert_eq!(deleted["deleted"]["deleted"], 2, "{deleted}");
    assert_eq!(flows_in_scope(&root), Vec::<String>::new());
    let rest = json(&root, &["flows", "list", "--count"], 0);
    assert_eq!(rest["flows"]["matched"], 2, "{rest}");
}

#[test]
fn remove_and_clear_narrow_the_scope() {
    let (_tmp, root) = recorded();
    json(&root, &["scope", "add", "app.example.test"], 0);
    json(&root, &["scope", "add", "example.test", "--subdomains"], 0);
    let missing = json(&root, &["scope", "remove", "api.example.test"], 1);
    assert_eq!(missing["error"]["reason"], "not-in-scope", "{missing}");
    assert!(
        missing["error"]["message"]
            .as_str()
            .is_some_and(|m| m.contains("app.example.test")),
        "{missing}"
    );
    let dry = json(
        &root,
        &["scope", "remove", "app.example.test", "--dry-run"],
        0,
    );
    assert_eq!(dry["removed"][0]["status"], "would-remove", "{dry}");
    assert_eq!(entries(&root).len(), 2);
    let removed = json(&root, &["scope", "remove", "app.example.test"], 0);
    assert_eq!(removed["removed"][0]["status"], "removed", "{removed}");
    assert_eq!(entries(&root), ["example.test"]);
    // Level 1: no --yes, and the advice spells out how to put it back.
    let cleared = json(&root, &["scope", "clear"], 0);
    assert_eq!(cleared["cleared"][0]["entry"], "example.test", "{cleared}");
    let restore = cleared["advice"]
        .as_array()
        .expect("advice")
        .iter()
        .filter_map(|a| a["command"].as_str())
        .any(|c| c == "teapot scope add example.test --subdomains");
    assert!(restore, "{cleared}");
    assert_eq!(entries(&root), Vec::<String>::new());
    assert!(!config(&root).contains("[[scope]]"), "{}", config(&root));
}

#[test]
fn config_keeps_the_rest_of_the_file() {
    let (_tmp, root) = recorded();
    std::fs::write(
        root.join(".teapot/config.toml"),
        "# my notes\n[proxy]\nport = 0\n",
    )
    .expect("config");
    json(&root, &["scope", "add", "example.test"], 0);
    let after = config(&root);
    assert!(
        after.contains("# my notes") && after.contains("port = 0"),
        "{after}"
    );
    assert!(after.contains("[[scope]]"), "{after}");
}

#[test]
fn from_pass_adds_one_entry_per_distinct_name() {
    let (tmp, root) = recorded();
    let file = pass_file(tmp.path(), PASS);

    // No pass attached: exit 1, naming the command that attaches one.
    let none = json(&root, &["scope", "add", "--from-pass"], 1);
    assert_eq!(none["error"]["reason"], "no-pass", "{none}");
    assert!(
        none["error"]["fix"]
            .as_str()
            .is_some_and(|f| f.contains("teapot pass attach")),
        "{none}"
    );
    assert_eq!(entries(&root), Vec::<String>::new());

    json(&root, &["pass", "attach", &file.to_string_lossy()], 0);
    let dry = json(&root, &["scope", "add", "--from-pass", "--dry-run"], 0);
    let shown: Vec<(&str, &str)> = dry["added"]
        .as_array()
        .expect("rows")
        .iter()
        .map(|r| {
            (
                r["entry"].as_str().unwrap_or(""),
                r["status"].as_str().unwrap_or(""),
            )
        })
        .collect();
    assert_eq!(
        shown,
        [
            ("app.example.test", "would-add"),
            ("api.example.test", "would-add"),
            ("hint.example.test", "would-add"),
        ],
        "{dry}"
    );
    assert_eq!(
        entries(&root),
        Vec::<String>::new(),
        "a dry run adds nothing"
    );

    let added = json(&root, &["scope", "add", "--from-pass"], 0);
    assert_eq!(added["added"].as_array().map(Vec::len), Some(3), "{added}");
    assert_eq!(
        entries(&root),
        ["app.example.test", "api.example.test", "hint.example.test"]
    );
    // No subdomains: pass names are exact.
    let listed = json(&root, &["scope", "list"], 0);
    assert!(
        listed["scope"]
            .as_array()
            .expect("rows")
            .iter()
            .all(|r| r["subdomains"] == false),
        "{listed}"
    );
    // Again: nothing new.
    let again = json(&root, &["scope", "add", "--from-pass"], 0);
    assert!(
        again["added"]
            .as_array()
            .expect("rows")
            .iter()
            .all(|r| r["status"] == "already-in-scope"),
        "{again}"
    );
    // A target next to --from-pass is a mistake.
    json(&root, &["scope", "add", "x.example.test", "--from-pass"], 1);
}

#[test]
fn from_pass_with_no_names_adds_nothing_and_says_so() {
    let (tmp, root) = recorded();
    let file = pass_file(tmp.path(), PASS_NO_NAMES);
    json(&root, &["pass", "attach", &file.to_string_lossy()], 0);
    let out = json(&root, &["scope", "add", "--from-pass"], 0);
    assert_eq!(out["added"].as_array().map(Vec::len), Some(0), "{out}");
    let said = out["advice"]
        .as_array()
        .expect("advice")
        .iter()
        .any(|a| a["type"] == "pass-lists-no-names");
    assert!(said, "{out}");
    assert_eq!(entries(&root), Vec::<String>::new());
}

#[test]
fn each_change_is_in_the_audit_log() {
    let (_tmp, root) = recorded();
    json(&root, &["scope", "add", "example.test", "--subdomains"], 0);
    json(
        &root,
        &["scope", "remove", "example.test", "--subdomains"],
        0,
    );
    json(&root, &["scope", "add", "a.example.test"], 0);
    json(&root, &["scope", "clear"], 0);
    json(&root, &["scope", "list"], 0);
    let conn = teapot_store::open::open_read(&ProjectDir::new(&root)).expect("open");
    let rows = teapot_store::audit::recent(&conn, 100).expect("rows");
    let scope: Vec<_> = rows
        .iter()
        .filter(|e| e.command.starts_with("scope."))
        .collect();
    let names: Vec<&str> = scope.iter().map(|e| e.command.as_str()).collect();
    assert_eq!(
        names,
        ["scope.add", "scope.remove", "scope.add", "scope.clear"],
        "a read is not audited, every change is"
    );
    for event in &scope {
        assert_eq!((event.exit_code, event.destructive), (0, 1), "{event:?}");
    }
    assert!(scope[0].args.contains("example.test"), "{}", scope[0].args);
}

#[test]
fn config_survives_a_kill_between_write_and_rename() {
    let (_tmp, root) = recorded();
    json(&root, &["scope", "add", "app.example.test"], 0);
    let good = config(&root);

    // A process killed after it wrote its temporary file and before the
    // rename leaves exactly this behind: a partial copy next to the real one.
    let stray = root.join(".teapot/.config.toml.0123456789abcdef.tmp");
    std::fs::write(&stray, &good.as_bytes()[..good.len() / 2]).expect("stray");
    assert_eq!(config(&root), good, "the file itself is untouched");
    assert_eq!(entries(&root), ["app.example.test"]);
    json(&root, &["scope", "add", "api.example.test"], 0);
    assert_eq!(entries(&root), ["app.example.test", "api.example.test"]);

    // And while commands rewrite the file, a reader never sees a part of it:
    // every read is a whole file that holds every entry written before it.
    let path = root.join(".teapot/config.toml");
    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let reader = {
        let stop = std::sync::Arc::clone(&stop);
        std::thread::spawn(move || {
            let mut reads = 0_u32;
            while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                let text = std::fs::read_to_string(&path).expect("config readable");
                assert!(
                    text.ends_with('\n') && text.contains("app.example.test"),
                    "a torn read: {text:?}"
                );
                reads += 1;
            }
            reads
        })
    };
    for i in 0..12 {
        let host = format!("h{i}.example.test");
        json(&root, &["scope", "add", &host], 0);
    }
    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    assert!(reader.join().expect("reader") > 0);
    assert_eq!(entries(&root).len(), 14);
}

/// A GET to `host` the way an originated request would be judged.
fn originated(host: &str) -> (Request, ConnectionFacts, Destination) {
    let mut headers = Headers::default();
    headers.push("Host", host);
    let request = Request {
        line: Some(RequestLine {
            method: WireBytes::from("GET"),
            target: WireBytes::from("/"),
            version: HttpVersion::Http11,
        }),
        headers,
        body: None,
        trailers: None,
        raw_head: WireBytes::from(""),
        anomalies: Vec::new(),
        timing: Timing::starting(time::OffsetDateTime::UNIX_EPOCH),
    };
    let destination = Destination {
        scheme: Scheme::Https,
        host: host.to_owned(),
        port: 443,
    };
    (request, ConnectionFacts::default(), destination)
}

/// Every change the engine made is an audit row with the pass and digest in
/// force; the reads are not rows.
fn assert_engine_changes_audited(root: &Path) {
    let conn = teapot_store::open::open_read(&ProjectDir::new(root)).expect("open");
    let rows = teapot_store::audit::recent(&conn, 100).expect("rows");
    let names: Vec<&str> = rows
        .iter()
        .map(|e| e.command.as_str())
        .filter(|c| c.starts_with("scope."))
        .collect();
    assert_eq!(
        names,
        [
            "scope.add",
            "scope.remove",
            "scope.add",
            "scope.clear",
            "scope.add"
        ]
    );
    for event in rows.iter().filter(|e| e.command.starts_with("scope.")) {
        assert_eq!(
            event.pass.as_ref().map(|(id, _)| id.as_str()),
            Some("scope-1"),
            "{event:?}"
        );
        assert!(event.pass.as_ref().is_some_and(|(_, d)| !d.is_empty()));
    }
}

#[test]
fn a_running_engine_refuses_the_host_as_soon_as_remove_returns() {
    let (tmp, root) = recorded();
    // An engine under a pass: its audit rows carry the pass in force.
    let pass = pass_file(tmp.path(), PASS);
    std::fs::write(
        root.join(".teapot/config.toml"),
        format!(
            "[proxy]\nport = 0\n[pass]\npath = {:?}\n",
            pass.to_string_lossy()
        ),
    )
    .expect("config");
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
    let cli = |args: &[&str]| -> Value {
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
        assert_eq!(code(&out), 0, "{args:?}: {}{}", stdout(&out), stderr(&out));
        serde_json::from_str(stdout(&out).trim()).unwrap_or(Value::Null)
    };
    let judge = |host: &str| {
        let (request, facts, destination) = originated(host);
        teapot_engine::gate::scope::check_originated(
            &started.engine.scope.current(),
            &request,
            &facts,
            &destination,
        )
    };

    // Empty scope: refused, and the refusal carries the command that fixes it.
    let refused = judge("app.example.test").expect_err("empty scope");
    assert_eq!(
        refused.fix.as_deref(),
        Some("teapot scope add app.example.test")
    );

    let added = cli(&["scope", "add", "app.example.test"]);
    assert_eq!(added["added"][0]["status"], "added", "{added}");
    // The engine uses it before the command returned; no wait.
    judge("app.example.test").expect("in scope after add");
    judge("api.example.test").expect_err("another host is still out");
    assert_eq!(
        cli(&["scope", "list"])["scope"][0]["entry"],
        "app.example.test"
    );
    assert!(config(&root).contains("app.example.test"));

    cli(&["scope", "remove", "app.example.test"]);
    let refused = judge("app.example.test").expect_err("refused after remove");
    assert_eq!(refused.code.as_str(), "out-of-scope");
    assert!(started.engine.scope.current().is_empty());
    assert!(
        !config(&root).contains("app.example.test"),
        "{}",
        config(&root)
    );

    // Clear, and a whole scope of several entries.
    cli(&["scope", "add", "example.test", "--subdomains"]);
    judge("deep.app.example.test").expect("subdomain in scope");
    cli(&["scope", "clear"]);
    judge("deep.app.example.test").expect_err("refused after clear");

    // `in:scope` through the engine answers from the snapshot.
    cli(&["scope", "add", "other.example"]);
    let in_scope = cli(&["flows", "list", "in:scope", "--fields", "path"]);
    assert_eq!(in_scope["flows"][0]["path"], "/d", "{in_scope}");

    started.shutdown.request();
    thread
        .join()
        .expect("engine thread")
        .expect("engine stopped cleanly");

    assert_engine_changes_audited(&root);
}
