//! CLI tests of bn-3j1u (M3, notes/m3-layout.md): `scripts list`, `scripts
//! reload` and `scripts run` against a real engine on loopback, in a private
//! HOME and XDG directories (user scripts live under `XDG_CONFIG_HOME`).
//!
//! Every wait has a hang guard of at least 30 s; nothing asserts a
//! wall-clock duration. Each test stops its engine.

use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use serde_json::Value;
use teapot_store::project::ProjectDir;

use crate::exit_codes::{code, stderr, stdout};
use teapot_test_support::sock::bounded_within;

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
        // Global flags first: after a `--` they would be arguments.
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

    /// Runs with `--json`: the exit code and the envelope (stdout on
    /// success, stderr otherwise).
    fn json(&self, args: &[&str]) -> (i32, Value) {
        // `--json` goes before a `--`: after it, it would be an argument.
        let mut all = args.to_vec();
        let at = all.iter().position(|a| *a == "--").unwrap_or(all.len());
        all.insert(at, "--json");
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

    fn start(&self, extra: &[&str]) {
        let mut args = vec!["proxy", "start", "--detach", "--listen", "127.0.0.1:0"];
        args.extend_from_slice(extra);
        let (exit, value) = self.json(&args);
        assert_eq!(exit, 0, "{value:#}");
    }

    /// The commands of the `events` rows, oldest first, once there are
    /// `at_least` of `command` (the writer is asynchronous; hang guard 45 s).
    fn audited_with(&self, command: &str, at_least: usize) -> Vec<String> {
        let began = std::time::Instant::now();
        loop {
            let rows = self.audited();
            if rows.iter().filter(|c| *c == command).count() >= at_least
                || began.elapsed() > std::time::Duration::from_secs(45)
            {
                return rows;
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
    }

    fn audited(&self) -> Vec<String> {
        let conn = teapot_store::open::open_read(&ProjectDir::new(self.project())).expect("open");
        let mut rows: Vec<_> = teapot_store::audit::recent(&conn, 1000)
            .expect("rows")
            .into_iter()
            .map(|e| (e.at_ns, e.command))
            .collect();
        rows.sort_by_key(|r| r.0);
        rows.into_iter().map(|r| r.1).collect()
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

const HOOKED: &str = "local t = require('teapot')\nt.on('request', function(flow) end)\n";

fn row<'a>(value: &'a Value, name: &str) -> &'a Value {
    value["scripts"]
        .as_array()
        .or_else(|| value["reload"]["scripts"].as_array())
        .expect("rows")
        .iter()
        .find(|r| r["name"] == name)
        .unwrap_or_else(|| panic!("no row {name}: {value:#}"))
}

#[test]
fn offline_list_reads_the_files_and_says_nothing_is_loaded() {
    let w = World::new();
    write(&w.user_dir().join("mine.lua"), HOOKED);
    write(&w.project_dir().join("theirs.lua"), HOOKED);
    let (exit, v) = w.json(&["scripts", "list"]);
    assert_eq!(exit, 0, "{v:#}");
    let mine = row(&v, "mine");
    assert_eq!(
        (mine["source"].as_str(), mine["state"].as_str()),
        (Some("user"), Some("not-loaded"))
    );
    assert!(mine["generation"].is_null() && mine["hooks"] == serde_json::json!([]));
    assert_eq!(row(&v, "theirs")["source"], "project");
    assert!(
        v["advice"]
            .as_array()
            .expect("advice")
            .iter()
            .any(|a| a["type"] == "engine-not-running"),
        "{v:#}"
    );
    // Text names the same two, and listing is not audited.
    let out = w.run(&["scripts", "list"]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    let text = stdout(&out);
    assert!(text.contains("mine") && text.contains("theirs"), "{text}");
    // `--help` carries examples and the agent workflow.
    let help = stdout(&w.run(&["scripts", "list", "--help"]));
    assert!(
        help.contains("Examples:") && help.contains("--json"),
        "{help}"
    );
}

/// The health row of the script `name` in `proxy status` (the bundled
/// scripts are listed too, so the row is found by name).
fn health_of<'a>(scripts: &'a Value, name: &str) -> &'a Value {
    let rows = scripts["scripts"].as_array().expect("rows");
    rows.iter()
        .find(|s| s["name"] == name)
        .unwrap_or_else(|| panic!("no health row for {name}: {scripts:#}"))
}

#[test]
fn an_added_script_runs_after_reload_and_a_broken_edit_keeps_the_old_revision() {
    let w = World::new();
    w.start(&[]);
    let (exit, v) = w.json(&["scripts", "list"]);
    assert_eq!(exit, 0, "{v:#}");
    // Only the binary's bundled scripts (the passive packs) are there.
    assert!(
        v["scripts"]
            .as_array()
            .expect("rows")
            .iter()
            .all(|r| r["source"] == "bundled"),
        "{v:#}"
    );
    let bundled = v["scripts"].as_array().expect("rows").len();

    let file = w.user_dir().join("tagger.lua");
    write(&file, HOOKED);
    let (exit, v) = w.json(&["scripts", "reload"]);
    assert_eq!(exit, 0, "{v:#}");
    let generation = v["reload"]["generation"].as_u64().expect("generation");
    assert_eq!(v["reload"]["running"], 1 + bundled);
    assert_eq!(v["reload"]["hooks"], 1);
    let (_, v) = w.json(&["scripts", "list"]);
    let r = row(&v, "tagger");
    assert_eq!(r["state"], "running", "{v:#}");
    assert_eq!(
        r["hooks"],
        serde_json::json!([{"event": "request", "filter": null, "line": 2, "text": "request (line 2)"}])
    );
    assert_eq!(r["generation"], generation);

    // Break it: a syntax error on line 3.
    write(
        &file,
        "local t = require('teapot')\nt.on('request', function(flow) end)\nthis is not lua\n",
    );
    let (exit, v) = w.json(&["scripts", "reload"]);
    assert_eq!(exit, 0, "a failed script is a result, not a failure: {v:#}");
    assert_eq!(v["reload"]["failed"], 1);
    let (_, v) = w.json(&["scripts", "list"]);
    let r = row(&v, "tagger");
    assert_eq!(r["state"], "error", "{v:#}");
    assert_eq!(r["previous_running"], true);
    assert_eq!(r["error_line"], 3);
    assert_eq!(r["error_kind"], "syntax");
    let error = r["error"].as_str().expect("error");
    assert!(
        error.starts_with(&format!("{}:3:", file.display())),
        "{error}"
    );
    // The old revision still runs: its hook is listed.
    assert_eq!(r["hooks"][0]["text"], "request (line 2)");
    let text = stdout(&w.run(&["scripts", "list"]));
    assert!(text.contains("error") && text.contains(":3:"), "{text}");

    // Fix it; reload shows only the one asked for.
    write(&file, HOOKED);
    let (exit, v) = w.json(&["scripts", "reload", "tagger"]);
    assert_eq!(exit, 0, "{v:#}");
    assert_eq!(v["reload"]["scripts"].as_array().expect("rows").len(), 1);
    assert_eq!(row(&v, "tagger")["state"], "running");
    let (exit, v) = w.json(&["scripts", "reload", "nothing-of-the-sort"]);
    assert_eq!(exit, 1, "{v:#}");
    assert_eq!(v["error"]["reason"], "no-such-script");

    // Audit rows for reload, none for list.
    let audited = w.audited_with("scripts.reload", 4);
    assert!(
        audited.iter().filter(|c| *c == "scripts.reload").count() >= 4,
        "{audited:?}"
    );
    assert!(!audited.iter().any(|c| c == "scripts.list"), "{audited:?}");
}

#[test]
fn a_project_script_is_untrusted_until_approved() {
    let w = World::new();
    write(&w.project_dir().join("theirs.lua"), HOOKED);
    w.start(&[]);
    let (_, v) = w.json(&["scripts", "list"]);
    let r = row(&v, "theirs");
    assert_eq!(r["state"], "untrusted", "{v:#}");
    assert_eq!(r["hooks"], serde_json::json!([]));
    assert!(
        v["advice"]
            .as_array()
            .expect("advice")
            .iter()
            .any(|a| a["type"] == "script-untrusted"),
        "{v:#}"
    );
    // And it does not run.
    let file = w.project_dir().join("theirs.lua");
    let (exit, v) = w.json(&["scripts", "run", file.to_str().expect("utf-8")]);
    assert_eq!(exit, 4, "{v:#}");
    assert_eq!(v["error"]["reason"], "script-not-trusted");
}

#[test]
fn run_gives_the_file_its_arguments_and_prints_its_value() {
    let w = World::new();
    w.start(&[]);
    let file = w.root().join("work/sum.lua");
    write(
        &file,
        "local t = require('teapot')\nlocal a, b = ...\nreturn { sum = tonumber(a) + tonumber(b), t = type(t) }\n",
    );
    // A relative path means the caller's directory.
    let (exit, v) = w.json(&["scripts", "run", "sum.lua", "--", "40", "2"]);
    assert_eq!(exit, 0, "{v:#}");
    assert_eq!(
        v["run"]["result"],
        serde_json::json!({"sum": 42, "t": "table"})
    );
    assert!(
        v["run"]["file"]
            .as_str()
            .expect("file")
            .ends_with("/work/sum.lua"),
        "{v:#}"
    );
    let text = stdout(&w.run(&["scripts", "run", "sum.lua", "--", "1", "1"]));
    assert!(text.contains("sum"), "{text}");

    // An error in the file is an error with its line, exit 1.
    let bad = w.root().join("work/bad.lua");
    write(&bad, "local x = 1\nerror('boom')\n");
    let (exit, v) = w.json(&["scripts", "run", "bad.lua"]);
    assert_eq!(exit, 1, "{v:#}");
    assert_eq!(v["error"]["reason"], "script-error");
    let message = v["error"]["message"].as_str().expect("message");
    assert!(
        message.contains("bad.lua:2:") && message.contains("boom"),
        "{message}"
    );

    // A file that is not there.
    let (exit, v) = w.json(&["scripts", "run", "missing.lua"]);
    assert_eq!(exit, 1, "{v:#}");
    assert_eq!(v["error"]["reason"], "no-such-file");

    // A user script directory file runs as well, and `run` is audited.
    let own = w.user_dir().join("own.lua");
    write(&own, "return 'ok'\n");
    let (exit, v) = w.json(&["scripts", "run", own.to_str().expect("utf-8")]);
    assert_eq!(exit, 0, "{v:#}");
    assert_eq!(v["run"]["result"], "ok");
    let audited = w.audited_with("scripts.run", 5);
    assert!(
        audited.iter().filter(|c| *c == "scripts.run").count() >= 5,
        "{audited:?}"
    );
}

#[test]
fn a_locked_policy_refuses_a_file_outside_the_script_directories() {
    let w = World::new();
    w.start(&["--lock-policy"]);
    let outside = w.root().join("work/outside.lua");
    write(&outside, "return 1\n");
    let (exit, v) = w.json(&["scripts", "run", "outside.lua"]);
    assert_eq!(exit, 4, "{v:#}");
    assert_eq!(v["error"]["reason"], "policy-locked");
    // The user's own script directory is not outside.
    let own = w.user_dir().join("own.lua");
    write(&own, "return 2\n");
    let (exit, v) = w.json(&["scripts", "run", own.to_str().expect("utf-8")]);
    assert_eq!(exit, 0, "{v:#}");
    assert_eq!(v["run"]["result"], 2);
}

#[test]
fn hostile_script_names_and_errors_are_escaped_everywhere() {
    let w = World::new();
    // A file name with control bytes is not a valid script name: it is a
    // problem row, whose name and error are printed.
    let evil = w.project_dir().join("x\u{1b}[2J\u{7}.lua");
    write(&evil, "return 1\n");
    // A script whose error message carries control bytes, and a result
    // that does.
    let loud = w.user_dir().join("loud.lua");
    write(&loud, "error('\\27]0;pwned\\7\\27[2J')\n");
    let quiet = w.root().join("work/quiet.lua");
    write(&quiet, "return '\\27[31mred\\27[0m\\0'\n");
    w.start(&[]);
    let inert = |what: &str, text: &str| {
        for (i, c) in text.char_indices() {
            assert!(
                !(c.is_control() && c != '\n'),
                "{what}: control {c:?} at {i} in {text:?}"
            );
        }
    };
    for format in ["text", "pretty"] {
        for args in [
            vec!["scripts", "list"],
            vec!["scripts", "reload"],
            vec!["scripts", "run", "quiet.lua"],
        ] {
            let mut all = args.clone();
            all.extend(["--format", format]);
            let out = w.run(&all);
            assert_eq!(code(&out), 0, "{args:?} {format}: {}", stderr(&out));
            inert(&format!("{args:?} {format}"), &stdout(&out));
            inert(&format!("{args:?} {format} stderr"), &stderr(&out));
        }
    }
    // JSON keeps the bytes, as JSON escapes.
    let (exit, v) = w.json(&["scripts", "run", "quiet.lua"]);
    assert_eq!(exit, 0, "{v:#}");
    assert_eq!(v["run"]["result"], "\u{1b}[31mred\u{1b}[0m\u{0}");
}

/// The run's temporary directory is not part of a snapshot.
fn redact(w: &World, text: &str) -> String {
    crate::test_support::normalize_temp_path(text, w.root(), "<root>")
}

#[test]
fn text_and_json_of_scripts_list_and_reload() {
    let w = World::new();
    write(&w.user_dir().join("tagger.lua"), HOOKED);
    write(
        &w.user_dir().join("broken.lua"),
        "local t = require('teapot')\nthis is not lua\n",
    );
    write(&w.user_dir().join("dup.lua"), HOOKED);
    write(&w.project_dir().join("dup.lua"), HOOKED);
    write(&w.project_dir().join("theirs.lua"), HOOKED);

    // No engine: the files, none loaded.
    let text = redact(
        &w,
        &stdout(&w.run(&["scripts", "list", "--format", "text"])),
    );
    insta::assert_snapshot!("scripts-list-offline-text", text);
    let (_, v) = w.json(&["scripts", "list"]);
    insta::assert_snapshot!(
        "scripts-list-offline-json",
        redact(&w, &serde_json::to_string_pretty(&v).expect("json"))
    );

    // An engine: what it loaded.
    w.start(&[]);
    let text = redact(
        &w,
        &stdout(&w.run(&["scripts", "list", "--format", "text"])),
    );
    insta::assert_snapshot!("scripts-list-engine-text", text);
    let (_, v) = w.json(&["scripts", "list"]);
    insta::assert_snapshot!(
        "scripts-list-engine-json",
        redact(&w, &serde_json::to_string_pretty(&v).expect("json"))
    );
    let (_, v) = w.json(&["scripts", "reload"]);
    insta::assert_snapshot!(
        "scripts-reload-json",
        redact(&w, &serde_json::to_string_pretty(&v).expect("json"))
    );
    let file = w.root().join("work/r.lua");
    write(&file, "return { n = select('#', ...), ... }\n");
    let text = redact(
        &w,
        &stdout(&w.run(&[
            "scripts", "run", "r.lua", "--format", "text", "--", "a", "b",
        ])),
    );
    insta::assert_snapshot!("scripts-run-text", text);
}

/// One GET through the engine's listener to `origin`: the status line.
fn relayed_get(listener: &str, origin: std::net::SocketAddr, path: &str) -> String {
    use std::io::{Read as _, Write as _};
    let mut stream = bounded_within(
        std::net::TcpStream::connect(listener).expect("connect"),
        std::time::Duration::from_secs(30),
    );
    // Only a hang guard.
    write!(
        stream,
        "GET http://{origin}{path} HTTP/1.1\r\nhost: {origin}\r\nconnection: close\r\n\r\n"
    )
    .expect("write");
    let mut reply = Vec::new();
    stream.read_to_end(&mut reply).expect("read");
    String::from_utf8_lossy(&reply)
        .lines()
        .next()
        .unwrap_or("")
        .to_owned()
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "one script lifecycle is asserted in chronological order"
)]
fn a_script_that_always_errors_is_disabled_and_visible_until_reload() {
    let w = World::new();
    let store = w.project().join(".teapot");
    fs::create_dir_all(&store).expect("store dir");
    fs::set_permissions(&store, fs::Permissions::from_mode(0o700)).expect("chmod");
    fs::write(
        store.join("config.toml"),
        "[lua]\ndisable-after-failures = 3\n",
    )
    .expect("config");
    write(
        &w.user_dir().join("flaky.lua"),
        "local t = require('teapot')\nt.on('request', function(flow)\n  error('boom')\nend)\n",
    );
    let testbed = teapot_testbed::server::Testbed::start().expect("testbed");
    let origin = testbed.http_addr();
    w.start(&[]);
    let (_, status) = w.json(&["proxy", "status"]);
    let listener = status["proxy"]["engine"]["listener"]
        .as_str()
        .expect("listener")
        .to_owned();

    // Two failures: still running, the flow went on (the hook failed open).
    for _ in 0..2 {
        assert_eq!(relayed_get(&listener, origin, "/hello"), "HTTP/1.1 200 OK");
    }
    let (_, v) = w.json(&["scripts", "list"]);
    assert_eq!(row(&v, "flaky")["state"], "running", "{v:#}");
    assert_eq!(row(&v, "flaky")["consecutive_failures"], 2);

    // The third crosses the setting.
    assert_eq!(relayed_get(&listener, origin, "/hello"), "HTTP/1.1 200 OK");
    let (exit, v) = w.json(&["scripts", "list"]);
    assert_eq!(exit, 0, "{v:#}");
    let flaky = row(&v, "flaky");
    assert_eq!(flaky["state"], "disabled", "{v:#}");
    assert_eq!(flaky["error_line"], 3);
    assert_eq!(flaky["error_kind"], "error");
    // bn-20av: the working directory does not lead to the project.
    assert_eq!(
        flaky["fix"],
        format!(
            "teapot scripts reload --project {}",
            crate::test_support::canonical_path(&w.project()).display()
        )
    );
    assert_eq!(
        (flaky["calls"].as_u64(), flaky["errors"].as_u64()),
        (Some(3), Some(3))
    );
    assert_eq!(flaky["last_failure"], "request hook, line 3: boom");
    assert!(
        flaky["error"]
            .as_str()
            .is_some_and(|e| e.ends_with("flaky.lua:3: boom")),
        "{flaky:#}"
    );
    let text = redact(
        &w,
        &stdout(&w.run(&["scripts", "list", "--format", "text"])),
    );
    // The round trip varies from run to run: the number is checked above.
    let p95 = flaky["p95_us"].as_u64().expect("a round trip");
    // bn-20av: the columns line up under a header, so the cell is the
    // number and its padding up to the next column.
    let cell = format!(" {p95} ");
    let text = match text.find(&cell) {
        Some(at) => {
            let start = at + 1;
            let spaces = text[start + p95.to_string().len()..]
                .chars()
                .take_while(|c| *c == ' ')
                .count();
            let end = start + p95.to_string().len() + spaces;
            format!("{}<p95>  {}", &text[..start], &text[end..])
        }
        None => text,
    };
    assert!(text.contains("<p95>"), "{text}");
    insta::assert_snapshot!("scripts-list-disabled-text", text);

    // A disabled script is not called: a fourth flow changes no count.
    assert_eq!(relayed_get(&listener, origin, "/hello"), "HTTP/1.1 200 OK");

    // Health in `proxy status`.
    let (_, status) = w.json(&["proxy", "status"]);
    let scripts = &status["proxy"]["health"]["scripts"];
    assert_eq!(
        (
            scripts["disable_after"].as_u64(),
            scripts["disabled"].as_u64()
        ),
        (Some(3), Some(1))
    );
    let one = health_of(scripts, "flaky");
    assert_eq!(one["state"], "disabled");
    assert_eq!(
        (
            one["calls"].as_u64(),
            one["errors"].as_u64(),
            one["timeouts"].as_u64(),
            one["busy"].as_u64()
        ),
        (Some(3), Some(3), Some(0), Some(0)),
        "{scripts:#}"
    );
    assert!(one["p95_us"].is_u64(), "{one:#}");
    assert_eq!(one["last_failure"]["hook"], "request");

    // `scripts reload` enables it again.
    let (exit, v) = w.json(&["scripts", "reload"]);
    assert_eq!(exit, 0, "{v:#}");
    assert_eq!(row(&v, "flaky")["state"], "running", "{v:#}");
    let (_, v) = w.json(&["scripts", "list"]);
    assert_eq!(row(&v, "flaky")["state"], "running");
    assert_eq!(row(&v, "flaky")["calls"], 0);
}

/// bn-339l: a running script whose hook failed shows the failure in the note
/// column (escaped: the message is the script's), its hooks as plain text,
/// and the next step of an all-running set with no commands is none.
#[test]
fn a_running_script_with_a_failed_hook_shows_the_failure_and_plain_hooks() {
    let w = World::new();
    write(
        &w.user_dir().join("flaky.lua"),
        "local t = require('teapot')\nt.on('request', { filter = 'method:GET' }, function(flow)\n  error('\\27]0;pwned\\7\\27[2J boom')\nend)\n",
    );
    let testbed = teapot_testbed::server::Testbed::start().expect("testbed");
    let origin = testbed.http_addr();
    w.start(&[]);
    let (_, status) = w.json(&["proxy", "status"]);
    let listener = status["proxy"]["engine"]["listener"]
        .as_str()
        .expect("listener")
        .to_owned();
    assert_eq!(relayed_get(&listener, origin, "/hello"), "HTTP/1.1 200 OK");
    let (_, v) = w.json(&["scripts", "list"]);
    assert_eq!(row(&v, "flaky")["state"], "running", "{v:#}");
    let out = w.run(&["scripts", "list", "--format", "text"]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    let text = stdout(&out);
    for (i, c) in text.char_indices() {
        assert!(
            !(c.is_control() && c != '\n'),
            "control {c:?} at {i} in {text:?}"
        );
    }
    assert!(
        text.contains("request method:GET (line 2)") && !text.contains("[\"request"),
        "hooks are plain text: {text}"
    );
    assert!(
        text.contains("last failure: request hook, line 3: "),
        "{text}"
    );
    assert!(text.contains("boom"), "{text}");
    assert!(
        !text.contains("Next:"),
        "all running, no commands: no next step: {text}"
    );
}

/// bn-2kig: a loaded check and lead rule are listed with the state word
/// `checks list` gives them (`enabled` while the engine runs them).
#[test]
fn a_loaded_check_and_lead_rule_show_the_state_checks_list_shows() {
    let w = World::new();
    w.start(&[]);
    write(
        &w.user_dir().join("headers.lua"),
        "local t = require('teapot')\n\
         t.check.passive{ id = 'headers.csp', title = 'CSP missing', severity = 'low', run = function(flow) end }\n\
         t.lead{ id = 'headers.hint', title = 'Hint', weight = 3, run = function(flow) end }\n",
    );
    let (exit, v) = w.json(&["scripts", "reload"]);
    assert_eq!(exit, 0, "{v:#}");

    let (exit, v) = w.json(&["scripts", "list"]);
    assert_eq!(exit, 0, "{v:#}");
    let r = row(&v, "headers");
    assert_eq!(r["state"], "running", "{v:#}");
    let check = &r["checks"][0];
    assert_eq!(check["id"], "headers.csp", "{v:#}");
    assert_eq!(check["kind"], "passive", "{v:#}");
    assert_eq!(check["severity"], "low", "{v:#}");
    assert_eq!(check["line"], 2, "{v:#}");
    assert_eq!(check["state"], "enabled", "{v:#}");
    let lead = &r["leads"][0];
    assert_eq!(lead["id"], "headers.hint", "{v:#}");
    assert_eq!(lead["weight"], 3, "{v:#}");
    assert_eq!(lead["line"], 3, "{v:#}");
    assert_eq!(lead["state"], "enabled", "{v:#}");

    // The same word as `checks list` for that check.
    let (_, v) = w.json(&["checks", "list"]);
    let listed = v["checks"]
        .as_array()
        .expect("checks")
        .iter()
        .find(|c| c["id"] == "headers.csp")
        .unwrap_or_else(|| panic!("{v:#}"));
    assert_eq!(listed["state"], check["state"], "{v:#}");
}
