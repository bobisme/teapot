//! CLI tests of bn-hnd4 (M3, notes/m3-layout.md).
//!
//! Lua eval: a value, a Lua error, the locked engine, standard input, the
//! audit row, hostile output. Against a real engine on loopback, in a
//! private HOME and XDG directories. Every wait has a hang guard of at
//! least 30 s; each test stops its engine.

use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use serde_json::Value;
use teapot_store::project::ProjectDir;

use crate::exit_codes::{code, stderr, stdout};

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

    /// A world whose project already holds three flows of `api.example.com`,
    /// two of them under `/in/` (and so in scope once the host is added).
    fn with_flows() -> Self {
        let (tmp, _) = crate::flows::project(vec![
            crate::flows::spec("/in/1"),
            crate::flows::spec("/in/2"),
            crate::flows::spec("/other/3"),
        ]);
        for dir in ["bin", "run", "work", "config/teapot/scripts"] {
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

    /// Runs with `input` on standard input.
    fn run_with_stdin(&self, args: &[&str], input: &[u8]) -> Output {
        use std::io::Write as _;
        let mut child = self
            .command(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn");
        let mut stdin = child.stdin.take().expect("stdin");
        let input = input.to_vec();
        // A thread, so a large input cannot fill the pipe against a child that is not reading.
        let writer = std::thread::spawn(move || {
            let _ = stdin.write_all(&input);
        });
        let out = child.wait_with_output().expect("output");
        let _ = writer.join();
        out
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

fn eval_json(w: &World, extra: &[&str]) -> (i32, Value) {
    let mut args = vec!["lua", "eval"];
    args.extend_from_slice(extra);
    args.push("--yes");
    w.json(&args)
}

#[test]
fn eval_returns_the_value_with_its_length_and_digest() {
    let w = World::new();
    w.start(&[]);
    let (exit, v) = eval_json(&w, &["return 1 + 1"]);
    assert_eq!(exit, 0, "{v:#}");
    assert_eq!(v["eval"]["result"], 2);
    assert_eq!(v["eval"]["length"], 12);
    let digest = v["eval"]["digest"].as_str().expect("digest");
    assert_eq!(digest.len(), 64, "{digest}");
    assert!(digest.bytes().all(|b| b.is_ascii_hexdigit()));
    // A table is JSON; nothing is null.
    let (exit, v) = eval_json(&w, &["return {n = 3, list = {1, 2}}"]);
    assert_eq!(exit, 0, "{v:#}");
    assert_eq!(
        v["eval"]["result"],
        serde_json::json!({"n": 3, "list": [1, 2]})
    );
    let (_, v) = eval_json(&w, &["local x = 1"]);
    assert!(v["eval"]["result"].is_null(), "{v:#}");
    // Text mode prints the value.
    let out = w.run(&["lua", "eval", "return 'hello'", "--yes"]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    assert!(stdout(&out).contains("hello"), "{}", stdout(&out));
    // Help says the level, the lock and `--json`.
    let help = stdout(&w.run(&["lua", "eval", "--help"]));
    for word in ["--json", "--yes", "locked", "Examples:"] {
        assert!(help.contains(word), "{word} missing: {help}");
    }
}

#[test]
fn eval_counts_the_in_scope_flows_of_a_project() {
    let w = World::with_flows();
    // Scope: the host's `/in/` paths; the third flow is outside it.
    let scoped = w.run(&["scope", "add", "api.example.com", "--path", "/in/*"]);
    assert_eq!(code(&scoped), 0, "{}", stderr(&scoped));
    w.start(&[]);
    let (exit, v) = eval_json(&w, &["return #t.flows.list(\"in:scope\")"]);
    assert_eq!(exit, 0, "{v:#}");
    assert_eq!(v["eval"]["result"], 2, "{v:#}");
    let (exit, v) = eval_json(&w, &["return #t.flows.list(\"host:api.example.com\")"]);
    assert_eq!(exit, 0, "{v:#}");
    assert_eq!(v["eval"]["result"], 3, "{v:#}");
}

#[test]
fn eval_reads_the_chunk_from_standard_input() {
    let w = World::new();
    w.start(&[]);
    let out = w.run_with_stdin(&["lua", "eval", "-", "--yes", "--json"], b"return 6 * 7\n");
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    let v: Value = serde_json::from_str(stdout(&out).lines().last().expect("line")).expect("json");
    assert_eq!(v["eval"]["result"], 42);
    // Too long, and not text.
    let big = vec![b'a'; 70_000];
    let out = w.run_with_stdin(&["lua", "eval", "-", "--yes", "--json"], &big);
    assert_eq!(code(&out), 1, "{}", stderr(&out));
    assert!(stderr(&out).contains("code-too-large"), "{}", stderr(&out));
    let out = w.run_with_stdin(&["lua", "eval", "-", "--yes", "--json"], &[0xff, 0xfe]);
    assert_eq!(code(&out), 1, "{}", stderr(&out));
    assert!(stderr(&out).contains("stdin-not-text"), "{}", stderr(&out));
}

#[test]
fn a_lua_error_exits_1_with_line_and_message() {
    let w = World::new();
    w.start(&[]);
    let (exit, v) = eval_json(&w, &["local x = 1\nerror('boom')"]);
    assert_eq!(exit, 1, "{v:#}");
    assert_eq!(v["error"]["reason"], "script-error");
    let message = v["error"]["message"].as_str().expect("message");
    assert!(
        message.contains("eval:2:") && message.contains("boom"),
        "{message}"
    );
    // A syntax error is the same exit, and the engine goes on.
    let (exit, v) = eval_json(&w, &["return +"]);
    assert_eq!(exit, 1, "{v:#}");
    assert!(
        v["error"]["message"]
            .as_str()
            .expect("message")
            .contains("eval:1:"),
        "{v:#}"
    );
    let (exit, v) = eval_json(&w, &["error('again')"]);
    assert_eq!(exit, 1, "{v:#}");
    let (exit, v) = eval_json(&w, &["return 'still alive'"]);
    assert_eq!(exit, 0, "{v:#}");
    // An infinite loop meets the instruction limit, not a hang.
    let (exit, v) = eval_json(&w, &["while true do end"]);
    assert_eq!(exit, 1, "{v:#}");
    assert_eq!(v["error"]["reason"], "script-instruction-limit");
    // Nothing to run.
    let (exit, v) = eval_json(&w, &["   "]);
    assert_eq!(exit, 1, "{v:#}");
    assert_eq!(v["error"]["reason"], "no-code");
}

#[test]
fn a_locked_policy_refuses_eval_with_exit_4() {
    let w = World::new();
    w.start(&["--lock-policy"]);
    let (exit, v) = eval_json(&w, &["return 1"]);
    assert_eq!(exit, 4, "{v:#}");
    assert_eq!(v["error"]["reason"], "policy-locked");
    assert!(
        v["error"]["message"]
            .as_str()
            .expect("message")
            .contains("--allow-eval"),
        "{v:#}"
    );
    // The refusal is recorded; the code never ran.
    let audited = w.audited_with("lua.eval", 1);
    assert!(audited.iter().any(|c| c == "lua.eval"), "{audited:?}");
    // The engine's own flag keeps `lua eval` while locked.
    let w2 = World::new();
    w2.start(&["--lock-policy", "--allow-eval"]);
    let (exit, v) = eval_json(&w2, &["return 1"]);
    assert_eq!(exit, 0, "{v:#}");
}

#[test]
fn without_an_engine_the_error_says_how_to_start_one() {
    let w = World::new();
    let (exit, v) = w.json(&["lua", "eval", "return 1", "--yes"]);
    assert_ne!(exit, 0, "{v:#}");
    assert!(
        v["error"]["fix"]
            .as_str()
            .is_some_and(|f| f.contains("proxy start")),
        "{v:#}"
    );
}

#[test]
fn off_a_terminal_it_needs_yes() {
    let w = World::new();
    w.start(&[]);
    let (exit, v) = w.json(&["lua", "eval", "return 1"]);
    assert_eq!(exit, 1, "{v:#}");
    assert_eq!(v["error"]["reason"], "confirmation-required", "{v:#}");
    // bn-2tajq: the line lacks the code, so it would not run: the message has it, with
    // a note, and it is no fix.
    assert!(v["error"]["fix"].is_null(), "{v:#}");
    assert!(
        v["error"]["message"]
            .as_str()
            .is_some_and(|m| m.contains("confirm it with --yes") && m.contains("as you gave them")),
        "{v:#}"
    );
}

/// The `lua.eval` audit rows, oldest first, once there are `n` of them.
fn eval_rows(w: &World, n: usize) -> Vec<Value> {
    w.audited_with("lua.eval", n);
    let conn = teapot_store::open::open_read(&ProjectDir::new(w.project())).expect("open");
    let mut rows: Vec<_> = teapot_store::audit::recent(&conn, 1000)
        .expect("rows")
        .into_iter()
        .filter(|e| e.command == "lua.eval")
        .collect();
    rows.sort_by_key(|e| e.at_ns);
    assert_eq!(
        (rows.iter().map(|e| e.destructive).min(), rows.len()),
        (Some(2), n)
    );
    rows.iter()
        .map(|e| {
            assert_eq!(e.confirmation, "yes");
            serde_json::from_str(&e.args).expect("args are JSON")
        })
        .collect()
}

#[test]
fn the_audit_row_names_the_code_by_digest_and_length_not_by_text() {
    let w = World::new();
    w.start(&[]);
    let first = "return 'tok-3f9a-secret-marker'";
    let second = "return 'another-secret-marker'";
    let mut digests = Vec::new();
    for code_text in [first, second, first] {
        let (exit, v) = eval_json(&w, &[code_text]);
        assert_eq!(exit, 0, "{v:#}");
        digests.push(v["eval"]["digest"].as_str().expect("digest").to_owned());
    }
    let rows = eval_rows(&w, 3);
    let reference = |i: usize| &rows[i]["code"];
    for (i, text) in [first, second, first].iter().enumerate() {
        assert_eq!(reference(i)["secret"], "code", "{:?}", rows[i]);
        assert_eq!(reference(i)["length"], text.len(), "{:?}", rows[i]);
        // The row holds the same digest the result gave.
        assert_eq!(reference(i)["sha256"], digests[i].as_str());
        assert!(
            !rows[i].to_string().contains("secret-marker"),
            "{:?}",
            rows[i]
        );
    }
    // Same code, same digest; different code, different digest.
    assert_eq!(reference(0)["sha256"], reference(2)["sha256"]);
    assert_ne!(reference(0)["sha256"], reference(1)["sha256"]);
}
#[test]
fn a_hostile_result_is_escaped_in_text() {
    let w = World::new();
    w.start(&[]);
    let out = w.run(&["lua", "eval", "return '\\27]0;pwned\\7\\27[2J\\0'", "--yes"]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    for what in [stdout(&out), stderr(&out)] {
        for (i, c) in what.char_indices() {
            assert!(
                !(c.is_control() && c != '\n'),
                "control {c:?} at {i} in {what:?}"
            );
        }
    }
    // An error message with control bytes is escaped as well.
    let out = w.run(&["lua", "eval", "error('\\27[2J\\7')", "--yes"]);
    assert_eq!(code(&out), 1);
    for (i, c) in stderr(&out).char_indices() {
        assert!(!(c.is_control() && c != '\n'), "control {c:?} at {i}");
    }
}

/// bn-pba0: `lua eval` is a job on the stop path. A chunk that loops over a
/// waiting API ends at once on `teapot stop`, with exit 4 and the stop's
/// reason; the engine still evaluates afterwards.
#[test]
fn teapot_stop_ends_an_eval_that_loops_over_a_waiting_api() {
    let w = World::new();
    w.start(&[]);
    let child = w
        .command(&[
            "lua",
            "eval",
            "while true do t.flows.list('path:/x') end",
            "--yes",
            "--json",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("eval runs");
    // Hang guard only (rule 11): stop until the stop finds the job.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    loop {
        let (exit, stopped) = w.json(&["stop"]);
        assert_eq!(exit, 0, "{stopped:#}");
        let found = stopped["stop"]["cancelled"]
            .as_array()
            .expect("cancelled")
            .iter()
            .any(|c| c["kind"] == "job");
        if found {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "the job never showed on the stop path"
        );
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    let out = child.wait_with_output().expect("eval ends");
    assert_eq!(code(&out), 4, "{}{}", stdout(&out), stderr(&out));
    let error: Value = serde_json::from_str(stderr(&out).trim()).expect("json error");
    assert_eq!(error["error"]["reason"], "operator", "{error}");
    assert!(
        error["error"]["message"]
            .as_str()
            .expect("message")
            .contains("stopped (operator)"),
        "{error}"
    );
    let (exit, v) = eval_json(&w, &["return 'still here'"]);
    assert_eq!(exit, 0, "{v:#}");
}

/// bn-13yf round 10: a script error that names a table key, the key a URL
/// whose user information runs past the old 64-character cut: neither the
/// JSON nor the text error, nor the audit log, shows any of it
/// (TESTMARKER-13yf-lua-key-cut).
#[test]
fn a_script_errors_table_key_never_shows_a_cut_user_information() {
    let w = World::new();
    w.start(&[]);
    let user = format!("U10user{}", "x".repeat(60));
    let code = format!(
        "return t.http.send({{ url = 'http://h.test/', ['http://{user}:P10pass@h.test/'] = 1 }})"
    );
    let (exit, v) = eval_json(&w, &[&code]);
    assert_ne!(exit, 0, "{v:#}");
    let message = v["error"]["message"].as_str().expect("message");
    assert!(message.contains("unknown field"), "{v:#}");
    let out = w.run(&["lua", "eval", &code, "--yes"]);
    let text = format!(
        "{v}\n{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    for marker in ["U10user", "xxxxxxxxxx", "P10pass"] {
        assert!(!text.contains(marker), "{marker}: {text}");
    }
}
