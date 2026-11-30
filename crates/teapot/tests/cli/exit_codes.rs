//! Exit codes and terminal escaping (bn-1qi).
//!
//! Process tests of the built binary through the hidden `debug` noun, with no
//! engine running: each exit class, the sibling-tool translation with a stub,
//! confirmation levels off a terminal, and hostile bytes in text and JSON
//! output.

use std::path::Path;
use std::process::{Command, Output, Stdio};
use std::sync::OnceLock;

use serde_json::Value;

/// The binary with its own data, state, runtime, config and cache
/// directories: never the user's. With the real ones a test without
/// `--project` finds the user's default project, and an engine running for it
/// gets the test's commands (bn-3kop).
static HOME: OnceLock<tempfile::TempDir> = OnceLock::new();

fn binary() -> Command {
    let home = HOME
        .get_or_init(|| tempfile::tempdir().expect("temp dir"))
        .path();
    let mut command = Command::new(env!("CARGO_BIN_EXE_teapot"));
    for (name, dir) in [
        ("XDG_DATA_HOME", "data"),
        ("XDG_STATE_HOME", "state"),
        ("XDG_RUNTIME_DIR", "run"),
        ("XDG_CONFIG_HOME", "config"),
        ("XDG_CACHE_HOME", "cache"),
    ] {
        command.env(name, home.join(dir));
    }
    command
}

/// Runs the binary off a terminal with a clean output environment.
pub fn teapot(args: &[&str]) -> Output {
    binary()
        .args(args)
        .env_remove("TEAPOT_FORMAT")
        .env_remove("FORMAT")
        .env_remove("NO_COLOR")
        .env("TERM", "xterm")
        .stdin(Stdio::null())
        .output()
        .expect("teapot runs")
}

/// The exit code.
pub fn code(out: &Output) -> i32 {
    out.status.code().expect("exited normally")
}

pub fn stdout(out: &Output) -> String {
    steady(String::from_utf8(out.stdout.clone()).expect("utf-8 stdout"))
}

pub fn stderr(out: &Output) -> String {
    steady(String::from_utf8(out.stderr.clone()).expect("utf-8 stderr"))
}

/// bn-20av: [`teapot`]'s private directories as `<home>`: the default
/// project under them is in every printed command's `--project`.
fn steady(text: String) -> String {
    match HOME.get() {
        Some(home) => text.replace(home.path().to_string_lossy().as_ref(), "<home>"),
        None => text,
    }
}

#[test]
fn success_is_0() {
    let out = teapot(&["debug", "echo", "hi"]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    assert_eq!(
        stdout(&out),
        "id  bytes  text\n1   2      hi\nNext: teapot debug echo again\n"
    );
    assert_eq!(stderr(&out), "");
}

#[test]
fn help_and_version_are_0_on_stdout() {
    for args in [
        &["--help"][..],
        &["debug", "echo", "--help"],
        &["--version"],
    ] {
        let out = teapot(args);
        assert_eq!(code(&out), 0, "{args:?}");
        assert_ne!(stdout(&out), "");
        assert_eq!(stderr(&out), "");
    }
}

#[test]
fn usage_errors_are_1() {
    for args in [
        &["nope"][..],
        &["debug", "ecko"],
        &["debug", "echo", "--levle", "2"],
        &["debug", "echo", "--level", "two"],
        &["debug", "echo", "--fail", "nope"],
        &["debug"],
        &["debug", "echo", "--fail", "usage"],
        &["debug", "echo", "--json", "--format", "text"],
        &["debug", "echo", "--pass", "p.toml"],
    ] {
        let out = teapot(args);
        assert_eq!(code(&out), 1, "{args:?}: {}", stderr(&out));
        assert_eq!(stdout(&out), "", "{args:?}");
        assert!(
            stderr(&out).contains("Fix: teapot "),
            "{args:?}: {}",
            stderr(&out)
        );
    }
}

#[test]
fn system_errors_are_2() {
    let out = teapot(&["debug", "echo", "x", "--fail", "system"]);
    assert_eq!(code(&out), 2);
    assert_eq!(stderr(&out), "Error: failed on: x (debug-system)\n");
}

#[test]
fn a_failed_gate_is_3_and_still_prints_the_result() {
    let out = teapot(&["debug", "echo", "x", "--fail", "gate"]);
    assert_eq!(code(&out), 3);
    assert_eq!(
        stdout(&out),
        "id  bytes  text\n1   1      x\nNext: teapot debug echo again\nError: debug-gate: the debug gate failed\n"
    );
    let out = teapot(&["debug", "echo", "x", "--fail", "gate", "--json"]);
    assert_eq!(code(&out), 3);
    let v: Value = serde_json::from_slice(&out.stdout).expect("JSON");
    assert_eq!(v["advice"][1]["type"], "gate-failed");
}

#[test]
fn refusals_are_4() {
    let out = teapot(&["debug", "echo", "x", "--fail", "refused"]);
    assert_eq!(code(&out), 4);
    assert_eq!(
        stderr(&out),
        "Error: refused: x (debug-refused)\nFix: teapot debug echo hello\n"
    );
}

#[test]
fn confirmation_levels_off_a_terminal() {
    // Level 2 needs --yes.
    let out = teapot(&["debug", "echo", "x", "--level", "2"]);
    assert_eq!(code(&out), 1);
    assert!(
        // bn-slr6: the whole call, so the fix runs as printed.
        stderr(&out).contains("Fix: teapot debug echo x --level 2 --yes"),
        "{}",
        stderr(&out)
    );
    assert_eq!(
        code(&teapot(&["debug", "echo", "x", "--level", "2", "--yes"])),
        0
    );
    // Level 3: no flag skips it.
    let out = teapot(&["debug", "echo", "x", "--level", "3", "--yes"]);
    assert_eq!(code(&out), 4);
    assert!(stderr(&out).contains("human-confirmation-required"));
    // --dry-run maps onto the command's dry_run argument: level 1.
    assert_eq!(
        code(&teapot(&[
            "debug",
            "echo",
            "x",
            "--level",
            "3",
            "--dry-run"
        ])),
        0
    );
}

/// Runs `teapot {args}` with standard input, output and error on a real
/// terminal (`script`), feeding `input` to the terminal. The run is bounded:
/// a prompt nobody answers ends in `timeout`'s exit 124.
#[cfg(target_os = "linux")]
fn on_a_terminal(args: &str, envs: &[(&str, &str)], input: Option<&[u8]>) -> Output {
    use std::io::Write as _;
    let command = format!(r#"exec timeout --kill-after=1s 3s "$TEAPOT_TEST_BIN" {args}"#);
    let mut run = Command::new("script");
    run.args(["-qec", &command, "/dev/null"])
        .env("TEAPOT_TEST_BIN", env!("CARGO_BIN_EXE_teapot"))
        .env("NO_COLOR", "1")
        .env_remove("TEAPOT_FORMAT");
    // The test's own data, state and runtime directories.
    for (name, value) in binary().get_envs() {
        if let Some(value) = value {
            run.env(name, value);
        }
    }
    for (name, value) in envs {
        run.env(name, value);
    }
    run.stdout(Stdio::piped()).stderr(Stdio::piped());
    run.stdin(if input.is_some() {
        Stdio::piped()
    } else {
        Stdio::null()
    });
    let mut child = run.spawn().expect("run in a PTY");
    if let Some(input) = input {
        let mut stdin = child.stdin.take().expect("stdin");
        stdin.write_all(input).expect("write the answer");
    }
    child.wait_with_output().expect("PTY output")
}

/// bn-obj1: JSON output, by flag or `TEAPOT_FORMAT`, never waits on a yes/no
/// question at a terminal: the structured refusal comes back at once, with no
/// confirmation input. Text output still asks, and a command only a person may
/// run still asks for its typed confirmation.
#[cfg(target_os = "linux")]
#[test]
fn json_output_refuses_at_a_terminal_without_asking() {
    let empty = tempfile::tempdir().expect("empty project dir");
    let project = empty.path().to_string_lossy().into_owned();
    for (args, envs) in [
        ("debug echo x --level 2 --json", &[][..]),
        ("debug echo x --level 2", &[("TEAPOT_FORMAT", "json")][..]),
        (
            &*format!("--project {project} findings show 1 --values --json"),
            &[][..],
        ),
    ] {
        let out = on_a_terminal(args, envs, None);
        let all = format!("{}{}", stdout(&out), stderr(&out));
        assert_eq!(code(&out), 1, "{args}: {all}");
        assert!(!all.contains("[y/N]"), "{args}: {all}");
        assert!(all.contains("\"confirmation-required\""), "{args}: {all}");
    }
    // Text output asks; the answer "n" refuses.
    let out = on_a_terminal("debug echo x --level 2", &[], Some(b"n\n"));
    let all = format!("{}{}", stdout(&out), stderr(&out));
    assert!(all.contains("Run it? [y/N]"), "{all}");
    assert_eq!(code(&out), 1, "{all}");
    // --yes still confirms with JSON output.
    let out = on_a_terminal("debug echo x --level 2 --yes --json", &[], None);
    assert_eq!(code(&out), 0, "{}", stdout(&out));
    // A typed confirmation is still asked for with JSON output.
    let out = on_a_terminal("debug echo x --level 3 --json", &[], Some(b"debug echo\n"));
    let all = format!("{}{}", stdout(&out), stderr(&out));
    assert!(all.contains("Type 'debug echo' to confirm"), "{all}");
    assert_eq!(code(&out), 0, "{all}");
}

/// Writes an executable stub standing in for hallpass or playpen.
fn stub(dir: &Path, name: &str, exit: i32) -> String {
    use std::os::unix::fs::PermissionsExt as _;
    let path = dir.join(name);
    std::fs::write(&path, format!("#!/bin/sh\nexit {exit}\n")).expect("write stub");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    path.to_string_lossy().into_owned()
}

#[test]
fn a_wrapped_sibling_refusal_is_4() {
    let dir = tempfile::tempdir().expect("tempdir");
    for (exit, want) in [(0, 0), (1, 2), (2, 4), (7, 2)] {
        let playpen = stub(dir.path(), &format!("playpen-{exit}"), exit);
        let out = teapot(&["debug", "sibling", "--", &playpen]);
        assert_eq!(code(&out), want, "stub exit {exit}: {}", stderr(&out));
    }
    let out = teapot(&["debug", "sibling", "--json", "--", "sh", "-c", "exit 2"]);
    assert_eq!(code(&out), 4);
    let v: Value = serde_json::from_slice(&out.stderr).expect("JSON error on stderr");
    assert_eq!(v["error"]["code"], 4);
    assert_eq!(v["error"]["reason"], "sibling-refused");
}

/// A body a hostile server might send: window title, clear screen, cursor
/// home, 8-bit CSI, DEL, right-to-left override, a tag character, a bare
/// carriage return.
const HOSTILE: &str =
    "\u{1b}]0;pwned\u{7}\u{1b}[2J\u{1b}[H\u{9b}31m\u{7f}\u{202e}gpj.exe\u{e0041}\rok";

fn assert_terminal_safe(bytes: &[u8]) {
    let text = std::str::from_utf8(bytes).expect("utf-8");
    for c in text.chars() {
        let code = u32::from(c);
        assert!(
            c == '\n' || !(code < 0x20 || (0x7f..0xa0).contains(&code)),
            "control {c:?} in {text:?}"
        );
        assert!(
            !matches!(code, 0x200b..=0x200f | 0x202a..=0x202e | 0x2066..=0x2069 | 0xe0000..=0xe0fff),
            "invisible {c:?} in {text:?}"
        );
    }
}

#[test]
fn escape_sequences_in_captured_data_are_neutralised_in_text() {
    for format in ["text", "pretty"] {
        let out = teapot(&["debug", "echo", HOSTILE, "--format", format]);
        assert_eq!(code(&out), 0);
        assert_terminal_safe(&out.stdout);
        assert!(
            stdout(&out).contains(
                r"\x1b]0;pwned\x07\x1b[2J\x1b[H\u{9b}31m\x7f\u{202e}gpj.exe\u{e0041}\x0dok"
            ),
            "{}",
            stdout(&out)
        );
    }
    // In one object's fields too, and in error messages on stderr.
    let out = teapot(&["debug", "echo", HOSTILE, "--one"]);
    assert_terminal_safe(&out.stdout);
    let out = teapot(&["debug", "echo", HOSTILE, "--fail", "usage"]);
    assert_terminal_safe(&out.stderr);
    // A hostile word in an unknown command is escaped in clap's message too.
    let out = teapot(&[HOSTILE]);
    assert_eq!(code(&out), 1);
    assert_terminal_safe(&out.stderr);
}

#[test]
fn raw_opts_out_of_escaping() {
    let out = teapot(&["debug", "echo", HOSTILE, "--raw"]);
    assert_eq!(code(&out), 0);
    assert!(stdout(&out).contains(HOSTILE));
}

#[test]
fn json_carries_the_bytes_escaped_by_json() {
    let out = teapot(&["debug", "echo", HOSTILE, "--json"]);
    assert_eq!(code(&out), 0);
    assert_terminal_safe(&out.stdout);
    let v: Value = serde_json::from_slice(&out.stdout).expect("JSON");
    assert_eq!(v["echoes"][0]["text"], HOSTILE);
}

#[test]
fn json_errors_go_to_stderr_and_stdout_stays_empty() {
    for args in [
        &["debug", "echo", "--fail", "usage", "--json"][..],
        &["nope", "--json"],
        &["debug", "ecko", "--format=json"],
    ] {
        let out = teapot(args);
        assert_eq!(code(&out), 1, "{args:?}");
        assert_eq!(stdout(&out), "", "{args:?}");
        let v: Value = serde_json::from_slice(&out.stderr).expect("one JSON envelope");
        assert_eq!(v["error"]["code"], 1);
        assert!(
            v["error"]["fix"]
                .as_str()
                .is_some_and(|f| f.starts_with("teapot "))
        );
        assert_eq!(v["advice"], serde_json::json!([]));
    }
}

#[test]
fn format_env_var_and_fields() {
    let out = binary()
        .args(["debug", "echo", "a"])
        .env("TEAPOT_FORMAT", "json")
        .env_remove("FORMAT")
        .stdin(Stdio::null())
        .output()
        .expect("runs");
    let v: Value = serde_json::from_slice(&out.stdout).expect("TEAPOT_FORMAT=json gives JSON");
    assert_eq!(v["echoes"][0]["text"], "a");
    // A bare FORMAT (the conventions' name) is not read.
    let out = binary()
        .args(["debug", "echo", "a"])
        .env("FORMAT", "json")
        .env_remove("TEAPOT_FORMAT")
        .stdin(Stdio::null())
        .output()
        .expect("runs");
    assert_eq!(
        stdout(&out),
        "id  bytes  text\n1   1      a\nNext: teapot debug echo again\n"
    );
    let out = teapot(&["debug", "echo", "a", "bb", "--fields", "text,id", "--quiet"]);
    assert_eq!(stdout(&out), "text  id\na     1\nbb    2\n");
    // bn-20av: `--no-header` leaves the header out.
    let out = teapot(&[
        "debug",
        "echo",
        "a",
        "bb",
        "--fields",
        "text,id",
        "--quiet",
        "--no-header",
    ]);
    assert_eq!(stdout(&out), "a   1\nbb  2\n");
}

#[test]
fn no_arguments_off_a_terminal_prints_the_quick_start() {
    let out = teapot(&[]);
    assert_eq!(code(&out), 0);
    let text = stdout(&out);
    assert!(text.starts_with("teapot: "), "{text}");
    assert!(text.contains("--json"));
    assert!(text.contains("Exit codes: 0 ok"));
    assert!(!text.contains("debug"));
}

#[test]
fn streaming_is_one_item_per_line() {
    let out = teapot(&["debug", "tail", "a", "b"]);
    // bn-20av: the stream's header comes before its first record.
    assert_eq!(stdout(&out), "id  bytes  text\n1  1  a\n2  1  b\nsent  2\n");
    let out = teapot(&["debug", "tail", "a", "b", "--json"]);
    let lines: Vec<Value> = stdout(&out)
        .lines()
        .map(|l| serde_json::from_str(l).expect("JSON line"))
        .collect();
    assert_eq!(lines.len(), 3);
    assert_eq!(lines[2]["tail"]["sent"], 2);
}
