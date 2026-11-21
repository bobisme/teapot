//! CLI tests of `params list` (bn-9y70, M4, notes/m4-layout.md).
//!
//! The built binary with no engine, over a project whose flows went in
//! through the real store writer and were folded into the site map by the
//! store's own builder ([`fold`]). Covered: the text and JSON of the command
//! (snapshots); a session cookie's sample masked while a query id is shown;
//! `--values` showing both, marked, warned and audited; the credential
//! marker (plan 14) in a session cookie, an `Authorization` header, a
//! sensitive field name and a secret-format query value, which appears in no
//! text, JSON or pretty output, no error and no audit row without `--values`;
//! a sample that became sensitive after it was stored, masked at print;
//! filters, order and paging; hostile names and values escaped in text and
//! intact in JSON; a deleted first flow.

use std::path::Path;
use std::process::{Command, Output, Stdio};

use serde_json::Value;
use teapot_store::audit;
use teapot_store::open;
use teapot_store::project::ProjectDir;
use teapot_store::sitemap::{Builder, apply_batch};

use crate::exit_codes::{code, stderr, stdout};
use crate::flows::{Spec, project, spec};

/// The credential marker: in every credential the fixture holds.
const MARKER: &str = "zq7MARKERzq7";

/// A JWT whose signature part holds the marker: a secret format under a
/// harmless name.
const JWT: &str = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NSJ9.c2lnbmF0dXJlzq7MARKERzq7";

/// A HAR with a query id, a harmless query value and a session cookie, for
/// the real-output cases of `snapshots.rs`.
pub const PARAMS_HAR: &str = r#"{"log":{"version":"1.2","creator":{"name":"params"},"entries":[
{"startedDateTime":"2026-11-19T10:00:00Z","request":{"method":"GET","url":"https://app.example.test/orders?id=7&view=full","httpVersion":"HTTP/1.1","headers":[{"name":"Host","value":"app.example.test"},{"name":"Cookie","value":"sid=s3cr3t-session-value"}],"bodySize":0},
 "response":{"status":200,"statusText":"OK","httpVersion":"HTTP/1.1","headers":[],"bodySize":2,"content":{"size":2,"text":"ok"}}},
{"startedDateTime":"2026-11-19T10:00:01Z","request":{"method":"GET","url":"https://app.example.test/orders?id=9","httpVersion":"HTTP/1.1","headers":[{"name":"Host","value":"app.example.test"}],"bodySize":0},
 "response":{"status":200,"statusText":"OK","httpVersion":"HTTP/1.1","headers":[],"bodySize":2,"content":{"size":2,"text":"ok"}}}]}}"#;

/// Folds every flow of the project at `root` into the site map, as the
/// engine's follower does, with no engine running. Shared with
/// `snapshots.rs`.
pub fn fold(root: &Path) {
    let dir = ProjectDir::new(root);
    let acquired = dir.acquire("test").expect("acquire");
    let mut conn = open::open_write(&dir, &acquired.lock).expect("open");
    let mut builder = Builder::open_read(&dir).expect("builder");
    loop {
        let batch = builder.next_batch(None).expect("build");
        if batch.is_empty() {
            break;
        }
        apply_batch(&mut conn, &batch).expect("apply");
    }
}

/// A flow with a request line `GET <path>` to `host` and these headers.
fn get(host: &'static str, path: &str, headers: &[(&str, String)]) -> Spec {
    let mut request_headers = vec![(b"host".to_vec(), host.as_bytes().to_vec())];
    for (name, value) in headers {
        request_headers.push((name.as_bytes().to_vec(), value.as_bytes().to_vec()));
    }
    Spec {
        host,
        request_headers,
        ..spec(path)
    }
}

/// The fixture's flows, in order: a session cookie, a theme cookie and an
/// `Authorization` header on `/orders?id=7`; a `password` query field and a
/// JWT under the name `q`; `/items`; `/orders` on another host.
fn flows() -> Vec<Spec> {
    vec![
        get(
            "app.example.test",
            "/orders?id=7&view=full",
            &[
                ("cookie", format!("sid={MARKER}-sid; theme=dark")),
                ("authorization", format!("Bearer {MARKER}-auth")),
            ],
        ),
        get(
            "app.example.test",
            &format!("/orders?id=9&password={MARKER}-pw&q={JWT}"),
            &[],
        ),
        get("app.example.test", "/items?id=1&note=hello", &[]),
        get("other.example.test", "/orders?id=7", &[]),
    ]
}

/// A project with the fixture flows, folded.
fn fixture() -> (tempfile::TempDir, std::path::PathBuf) {
    let (tmp, root) = project(flows());
    fold(&root);
    (tmp, root)
}

fn run(root: &Path, args: &[&str]) -> Output {
    run_as(root, args, None)
}

fn run_as(root: &Path, args: &[&str], format: Option<&str>) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_teapot"));
    command.args(["params", "list"]).args(args);
    if let Some(format) = format {
        command.args(["--format", format]);
    }
    command
        .arg("--project")
        .arg(root)
        .env("HOME", root)
        .env_remove("XDG_DATA_HOME")
        .env_remove("TEAPOT_FORMAT")
        .env("TERM", "xterm")
        .env("NO_COLOR", "1")
        .current_dir(root)
        .stdin(Stdio::null())
        .output()
        .expect("teapot runs")
}

fn json(out: &Output) -> Value {
    serde_json::from_str(stdout(out).trim()).unwrap_or_else(|e| panic!("{e}: {}", stdout(out)))
}

fn rows(out: &Output) -> Vec<Value> {
    json(out)["params"].as_array().expect("params").clone()
}

fn row(rows: &[Value], location: &str, name: &str) -> Value {
    rows.iter()
        .find(|r| r["location"] == location && r["name"] == name)
        .unwrap_or_else(|| panic!("{location} {name} missing: {rows:#?}"))
        .clone()
}

fn samples(row: &Value) -> Vec<String> {
    row["samples"]
        .as_array()
        .expect("samples")
        .iter()
        .map(|s| s.as_str().expect("text").to_owned())
        .collect()
}

/// The advice of a JSON run.
fn advice(out: &Output) -> Vec<Value> {
    json(out)["advice"].as_array().cloned().unwrap_or_default()
}

/// Every text the project's audit log holds, as one string.
fn audit_log(root: &Path) -> String {
    let conn = open::open_read(&ProjectDir::new(root)).expect("open");
    format!("{:?}", audit::recent(&conn, 100).expect("events"))
}

fn assert_no_marker(what: &str, text: &str) {
    assert!(!text.contains(MARKER), "the marker is in {what}:\n{text}");
}

#[test]
fn text_masks_a_session_cookie_and_shows_a_query_id() {
    let (_tmp, root) = fixture();
    let out = run(&root, &[]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    insta::assert_snapshot!("text", stdout(&out));
    let text = stdout(&out);
    assert!(text.contains("7; 9; 1"), "the id is shown: {text}");
    assert!(text.contains("[REDACTED]"), "the cookie is masked: {text}");
}

#[test]
fn json_has_the_shape_of_a_row() {
    let (_tmp, root) = fixture();
    let out = run_as(&root, &["--json"], None);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    let rows = rows(&out);
    let id = row(&rows, "query", "id");
    // The parameter names are part of the shape key, so each flow with
    // another set of names is its own endpoint.
    assert_eq!(id["nodes"], 4);
    assert_eq!(id["count"], 4);
    assert_eq!(id["example"], "GET https://app.example.test/orders");
    assert_eq!(samples(&id), ["7", "9", "1"]);
    assert_eq!(id["samples_shown"], id["samples"]);
    assert_eq!(id["masked"], false);
    assert_eq!(id["sensitive"], false);
    assert_eq!(id["first_flow"], 1);
    assert!(id["example_node"].as_i64().is_some_and(|n| n > 0));
    // Most carried first.
    let counts: Vec<u64> = rows
        .iter()
        .map(|r| r["count"].as_u64().expect("count"))
        .collect();
    assert!(counts.windows(2).all(|w| w[0] >= w[1]), "{counts:?}");
    insta::assert_snapshot!(
        "json_id_row",
        serde_json::to_string_pretty(&id).expect("json")
    );
}

#[test]
fn credentials_are_masked_and_the_marker_is_nowhere_without_values() {
    let (_tmp, root) = fixture();
    let mut outputs = Vec::new();
    for (format, args) in [
        ("text", vec![]),
        ("json", vec![]),
        ("pretty", vec![]),
        ("text", vec!["--limit", "1"]),
        ("json", vec!["--location", "cookie"]),
        ("json", vec!["--name", "pass"]),
        // Errors, which are not allowed to echo a value either.
        ("text", vec!["--limit", "0"]),
        ("json", vec!["--limit", "9999"]),
        ("json", vec!["--location", "nowhere"]),
    ] {
        let out = run_as(&root, &args, Some(format));
        outputs.push((format!("{format} {args:?}"), out));
    }
    for (what, out) in &outputs {
        assert_no_marker(&format!("stdout of {what}"), &stdout(out));
        assert_no_marker(&format!("stderr of {what}"), &stderr(out));
    }
    assert_no_marker("the audit log", &audit_log(&root));

    let all = rows(&outputs[1].1);
    let cookie = row(&all, "cookie", "sid");
    assert_eq!(samples(&cookie), ["[REDACTED]"]);
    assert_eq!(cookie["masked"], true);
    assert_eq!(cookie["sensitive"], false);
    assert_eq!(samples(&row(&all, "cookie", "theme")), ["[REDACTED]"]);
    assert_eq!(
        samples(&row(&all, "header", "authorization")),
        ["[REDACTED]"]
    );
    assert_eq!(samples(&row(&all, "query", "password")), ["[REDACTED]"]);
    assert_eq!(
        samples(&row(&all, "query", "q")),
        ["[REDACTED]"],
        "a secret format under a harmless name"
    );
    // Harmless values are shown: the check is not vacuous.
    assert_eq!(samples(&row(&all, "query", "view")), ["full"]);
    assert_eq!(samples(&row(&all, "query", "note")), ["hello"]);
}

#[test]
fn values_shows_the_credentials_warns_and_is_audited_without_a_value() {
    let (_tmp, root) = fixture();
    // Off a terminal it needs --yes, and nothing is shown without it.
    let refused = run(&root, &["--values"]);
    assert_eq!(code(&refused), 1, "{}", stderr(&refused));
    assert_no_marker(
        "a refused --values",
        &(stdout(&refused) + &stderr(&refused)),
    );

    let out = run_as(&root, &["--values", "--yes"], Some("json"));
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    let all = rows(&out);
    let cookie = row(&all, "cookie", "sid");
    assert_eq!(samples(&cookie), [format!("{MARKER}-sid")]);
    assert_eq!(cookie["sensitive"], true);
    assert_eq!(cookie["masked"], false);
    assert_eq!(
        samples(&row(&all, "header", "authorization")),
        [format!("Bearer {MARKER}-auth")]
    );
    assert_eq!(
        samples(&row(&all, "query", "password")),
        [format!("{MARKER}-pw")]
    );
    assert_eq!(samples(&row(&all, "query", "q")), [JWT]);
    // The query id, which was never a secret, is not marked.
    assert_eq!(row(&all, "query", "id")["sensitive"], false);
    assert_eq!(samples(&row(&all, "query", "id")), ["7", "9", "1"]);
    let notes = advice(&out);
    assert!(
        notes.iter().any(|a| a["type"] == "sensitive-output"),
        "{notes:?}"
    );

    // Text: the warning follows the table (the framework prints advice
    // lines with the result).
    let text = run(&root, &["--values", "--yes", "--location", "cookie"]);
    assert_eq!(code(&text), 0, "{}", stderr(&text));
    let shown = stdout(&text);
    assert!(shown.contains(&format!("{MARKER}-sid")), "{shown}");
    assert!(
        shown.contains("Warn:") && shown.contains("credential values"),
        "{shown}"
    );

    // The audit log names the command and its filters, never a value.
    let log = audit_log(&root);
    assert!(log.contains("params.list"), "{log}");
    assert!(log.contains("values"), "{log}");
    assert_no_marker("the audit log after --values", &log);
}

#[test]
fn a_sample_that_became_sensitive_after_capture_is_masked_at_print() {
    let (_tmp, root) = fixture();
    // As if folded by a build whose rules did not know this format or name:
    // a GitHub token under a harmless name, a harmless-looking sample under
    // a name the rules call sensitive.
    let token = format!("ghp_{MARKER}{}", "a".repeat(24));
    {
        let dir = ProjectDir::new(&root);
        let acquired = dir.acquire("test").expect("acquire");
        let conn = open::open_write(&dir, &acquired.lock).expect("open");
        conn.execute(
            &format!("UPDATE params SET samples = '[\"{token}\"]' WHERE name = 'note'"),
            (),
        )
        .expect("update");
        conn.execute(
            &format!("UPDATE params SET samples = '[\"{MARKER}-view\"]' WHERE name = 'view'"),
            (),
        )
        .expect("update");
        conn.execute(
            &format!("UPDATE params SET name = 'api_token', samples = '[\"{MARKER}-t\"]' WHERE name = 'password'"),
            (),
        )
        .expect("update");
    }
    let out = run_as(&root, &["--name", "note"], Some("json"));
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    assert_no_marker("a token stored before the rule", &stdout(&out));
    let note = row(&rows(&out), "query", "note");
    assert_eq!(samples(&note), [format!("••••({})", token.chars().count())]);
    assert_eq!(note["masked"], true);

    let all = run_as(&root, &[], Some("json"));
    // `view` is harmless by name and by format: shown as it is stored.
    assert_eq!(
        samples(&row(&rows(&all), "query", "view")),
        [format!("{MARKER}-view")]
    );
    // `api_token` is sensitive by name: masked at print whatever is stored.
    let token_row = row(&rows(&all), "query", "api_token");
    assert_eq!(samples(&token_row), [format!("••••({})", MARKER.len() + 2)]);
}

#[test]
fn filters_order_and_paging() {
    let (_tmp, root) = fixture();
    let names = |args: &[&str]| -> Vec<String> {
        let out = run_as(&root, args, Some("json"));
        assert_eq!(code(&out), 0, "{args:?}: {}", stderr(&out));
        rows(&out)
            .iter()
            .map(|r| {
                format!(
                    "{} {}",
                    r["location"].as_str().expect("l"),
                    r["name"].as_str().expect("n")
                )
            })
            .collect()
    };
    let all = names(&[]);
    assert_eq!(all[0], "query id", "most carried first: {all:?}");
    assert_eq!(
        names(&["--location", "cookie"]),
        ["cookie sid", "cookie theme"]
    );
    assert_eq!(
        names(&["--name", "SID"]),
        ["cookie sid"],
        "a part of the name, no case"
    );
    assert_eq!(names(&["--host", "OTHER.example.test"]), ["query id"]);
    assert_eq!(names(&["--host", "nowhere.test"]).len(), 0);
    assert_eq!(names(&["--name", "%"]).len(), 0, "no wildcards");

    // Paging: two pages and a `more` line that runs as printed.
    let first = run_as(&root, &["--limit", "2"], Some("json"));
    assert_eq!(rows(&first).len(), 2);
    let more = advice(&first)
        .into_iter()
        .find(|a| a["type"] == "more")
        .expect("more line");
    let command = more["command"].as_str().expect("command");
    assert_eq!(command, "teapot params list --limit 2 --offset 2");
    let second = run_as(&root, &["--limit", "2", "--offset", "2"], Some("json"));
    assert_eq!(code(&second), 0);
    let paged: Vec<String> = [first, second]
        .iter()
        .flat_map(rows)
        .map(|r| {
            format!(
                "{} {}",
                r["location"].as_str().expect("l"),
                r["name"].as_str().expect("n")
            )
        })
        .collect();
    assert_eq!(paged, all[..paged.len()], "pages follow the one list");
    let last = names(&["--limit", "500"]);
    assert_eq!(last, all, "no more line past the end");
    assert!(
        advice(&run_as(&root, &["--limit", "500"], Some("json")))
            .iter()
            .all(|a| a["type"] != "more")
    );
}

#[test]
fn bad_arguments_are_usage_errors() {
    let (_tmp, root) = fixture();
    for args in [
        &["--limit", "0"][..],
        &["--limit", "501"],
        &["--name", ""],
        &["--location", "nowhere"],
    ] {
        let out = run(&root, args);
        // A usage error: exit 1 from the handler, 2 from the argument parser.
        assert!(
            [1, 2].contains(&code(&out)),
            "{args:?}: {}{}",
            stdout(&out),
            stderr(&out)
        );
        assert!(stdout(&out).is_empty(), "nothing on stdout: {args:?}");
    }
}

#[test]
fn an_unfolded_project_says_how_far_behind_the_map_is() {
    let (_tmp, root) = project(flows());
    let out = run_as(&root, &[], Some("json"));
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    assert_eq!(rows(&out).len(), 0);
    let behind = advice(&out)
        .into_iter()
        .find(|a| a["type"] == "sitemap-behind")
        .expect("the backlog is said");
    assert!(
        behind["message"]
            .as_str()
            .expect("message")
            .contains("4 flows"),
        "{behind}"
    );
    // Folded and empty of matches: the other line.
    fold(&root);
    let none = run_as(&root, &["--name", "no-such-parameter"], Some("json"));
    assert!(advice(&none).iter().any(|a| a["type"] == "no-params"));
}

#[test]
fn a_deleted_first_flow_keeps_the_mask_under_values_and_says_so() {
    let (_tmp, root) = fixture();
    let deleted = Command::new(env!("CARGO_BIN_EXE_teapot"))
        .args(["flows", "delete", "1", "--yes", "--project"])
        .arg(&root)
        .env("HOME", &root)
        .env_remove("XDG_DATA_HOME")
        .env_remove("TEAPOT_FORMAT")
        .current_dir(&root)
        .stdin(Stdio::null())
        .output()
        .expect("teapot runs");
    assert_eq!(code(&deleted), 0, "{}", stderr(&deleted));
    let out = run_as(
        &root,
        &["--values", "--yes", "--location", "cookie"],
        Some("json"),
    );
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    let cookie = row(&rows(&out), "cookie", "sid");
    assert_eq!(samples(&cookie), ["[REDACTED]"]);
    assert_eq!(cookie["first_flow"], Value::Null);
    assert_eq!(cookie["masked"], true);
    assert!(
        advice(&out)
            .iter()
            .any(|a| a["type"] == "value-unavailable"),
        "{:?}",
        advice(&out)
    );
    assert_no_marker("the output", &stdout(&out));
}

/// An engine in this process for the project at `root`, stopped on drop.
struct Engine {
    started: Option<teapot_engine::engine::Started>,
    thread: Option<std::thread::JoinHandle<()>>,
    vars: Vec<(&'static str, std::path::PathBuf)>,
}

impl Engine {
    fn start(tmp: &Path, root: &Path) -> Self {
        let run_dir = tmp.join("run");
        std::fs::create_dir_all(&run_dir).expect("run dir");
        let vars = vec![
            ("XDG_RUNTIME_DIR", run_dir),
            ("XDG_DATA_HOME", tmp.join("data")),
            ("XDG_STATE_HOME", tmp.join("state")),
        ];
        let mut env = teapot_core::dirs::Env::new();
        for (k, v) in &vars {
            env = env.with(k, v.clone());
        }
        let mut options = teapot_engine::engine::EngineOptions::new(ProjectDir::new(root), env);
        options.handle_signals = false;
        options.log = None;
        let (tx, rx) = std::sync::mpsc::channel();
        let thread = std::thread::spawn(move || {
            teapot_engine::engine::run(options, |started| {
                tx.send(started.clone()).expect("send started");
            })
            .expect("engine stopped cleanly");
        });
        // A hang guard, not a performance bound.
        let started = rx
            .recv_timeout(std::time::Duration::from_secs(60))
            .expect("the engine started");
        Self {
            started: Some(started),
            thread: Some(thread),
            vars,
        }
    }

    fn run(&self, root: &Path, args: &[&str]) -> Output {
        let mut command = Command::new(env!("CARGO_BIN_EXE_teapot"));
        command
            .args(["params", "list"])
            .args(args)
            .arg("--project")
            .arg(root)
            .env("HOME", root)
            .env_remove("TEAPOT_FORMAT")
            .env("TERM", "xterm")
            .env("NO_COLOR", "1")
            .current_dir(root)
            .stdin(Stdio::null());
        for (k, v) in &self.vars {
            command.env(k, v);
        }
        command.output().expect("teapot runs")
    }
}

impl Drop for Engine {
    fn drop(&mut self) {
        if let Some(started) = self.started.take() {
            started.shutdown.request();
        }
        if let Some(thread) = self.thread.take() {
            let joined = thread.join();
            if !std::thread::panicking() {
                joined.expect("engine thread");
            }
        }
    }
}

#[test]
fn a_running_engine_folds_the_flows_and_answers_with_the_same_masking() {
    // Flows no one has folded: the engine's own follower does it.
    let (tmp, root) = project(flows());
    let engine = Engine::start(tmp.path(), &root);
    // A hang guard, not a performance bound.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
    let all = loop {
        let out = engine.run(&root, &["--json", "--limit", "100"]);
        assert_eq!(code(&out), 0, "{}", stderr(&out));
        let found = rows(&out);
        // Every flow is folded once the cookie row exists and no backlog
        // is reported.
        if found.iter().any(|r| r["name"] == "sid")
            && advice(&out).iter().all(|a| a["type"] != "sitemap-behind")
        {
            assert_no_marker("the engine's text", &(stdout(&out) + &stderr(&out)));
            break found;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "the engine did not fold the flows: {found:?}"
        );
        std::thread::sleep(std::time::Duration::from_millis(50));
    };
    assert_eq!(samples(&row(&all, "cookie", "sid")), ["[REDACTED]"]);
    assert_eq!(samples(&row(&all, "query", "view")), ["full"]);

    // --values through the engine: the value from the first flow, and the
    // engine's own audit sink records the call without it.
    let out = engine.run(
        &root,
        &["--json", "--values", "--yes", "--location", "cookie"],
    );
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    assert_eq!(
        samples(&row(&rows(&out), "cookie", "sid")),
        [format!("{MARKER}-sid")]
    );
    assert!(advice(&out).iter().any(|a| a["type"] == "sensitive-output"));
    // Stopped, the project's audit log holds the call and no value.
    drop(engine);
    let log = audit_log(&root);
    assert!(log.contains("params.list"), "{log}");
    assert_no_marker("the engine's audit log", &log);
}

#[test]
fn hostile_names_and_values_are_escaped_in_text_and_intact_in_json() {
    let long_name = "n".repeat(10 * 1024);
    let hostile = [
        // ESC, BEL, newline (as %0A), a bidi override and a 10 KiB name.
        "/h?%1B%5B31mred=1".to_owned(),
        "/h?bell%07=2".to_owned(),
        "/h?line%0Abreak=3".to_owned(),
        "/h?bidi%E2%80%AEevil=4".to_owned(),
        format!("/h?{long_name}=5"),
        // Hostile values.
        "/h?v=%1B%5D0%3Bpwned%07%0Aforged%E2%80%AE".to_owned(),
        format!("/h?long={}", "x".repeat(900)),
    ];
    let specs: Vec<Spec> = hostile
        .iter()
        .map(|path| get("app.example.test", path, &[]))
        .collect();
    let (_tmp, root) = project(specs);
    fold(&root);

    let text = run(&root, &["--limit", "100"]);
    assert_eq!(code(&text), 0, "{}", stderr(&text));
    let shown = stdout(&text);
    assert!(
        shown
            .bytes()
            .all(|b| b == b'\n' || (b >= 0x20 && b != 0x7f)),
        "a control byte in text: {shown:?}"
    );
    for forbidden in ['\u{202e}', '\u{1b}', '\u{7}', '\r'] {
        assert!(!shown.contains(forbidden), "{forbidden:?} in {shown:?}");
    }
    assert!(shown.contains("\\x1b"), "the escape is shown: {shown}");
    assert!(
        shown.contains("\\u{202e}"),
        "the override is shown: {shown}"
    );
    // A long value is clipped, with its whole length.
    assert!(shown.contains("...(900 chars)"), "{shown}");
    assert!(
        shown.lines().all(|l| l.chars().count() < 1000),
        "a line of text is bounded"
    );
    assert_no_marker("text", &shown);

    // JSON keeps the strings.
    let out = run_as(&root, &["--limit", "100"], Some("json"));
    let all = rows(&out);
    assert!(all.iter().any(|r| r["name"] == "\u{1b}[31mred"), "{all:?}");
    assert!(all.iter().any(|r| r["name"] == "bell\u{7}"));
    assert!(all.iter().any(|r| r["name"] == "line\nbreak"));
    assert!(all.iter().any(|r| r["name"] == "bidi\u{202e}evil"));
    let value = row(&all, "query", "v");
    assert_eq!(samples(&value), ["\u{1b}]0;pwned\u{7}\nforged\u{202e}"]);
    let long = row(&all, "query", "long");
    assert_eq!(samples(&long), ["x".repeat(900)], "JSON is not clipped");
    assert!(
        long["samples_shown"][0]
            .as_str()
            .expect("t")
            .ends_with("...(900 chars)")
    );
    // The 10 KiB name is not a name the map keeps: the shape module reads a
    // name that long as a variable one and groups it as `{id}`, so neither
    // JSON nor text carries it (no line above is 10 KiB).
    assert!(all.iter().any(|r| r["name"] == "{id}"));
    assert!(
        all.iter()
            .all(|r| r["name"].as_str().is_some_and(|n| n.len() <= 256)),
        "names are bounded"
    );
}
