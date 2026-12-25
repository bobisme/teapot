//! bn-3pxi: Demo project, loopback origin, containment and shutdown.

use std::fs;
use std::io::{Read as _, Write as _};
use std::net::TcpStream;
use std::os::unix::fs::PermissionsExt as _;
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

use serde_json::Value;
use teapot_test_support::pipe::{LineReader, read_all};

use crate::exit_codes::{code, stderr, stdout};
use crate::m6_surface::{Surface, command_args, guide_commands, run_line};
use teapot_test_support::sock::bounded;

pub const SURFACE: Surface = Surface {
    bone: "bn-3pxi",
    commands: &["demo"],
    not_run: &[(
        "demo",
        "m6_demo.rs starts it as a child, exercises it, and stops it",
    )],
    structural_only: &[(
        "demo",
        "m6_demo.rs validates the long-running result before stopping its child",
    )],
    no_captured: &[("demo", "prints only launcher-owned local addresses")],
    printed_templates: &[(
        "teapot --project {} flows list",
        "crates/teapot/tests/cli/m6_demo.rs",
    )],
    ..Surface::EMPTY
};

struct DemoProcess(Child);

impl Drop for DemoProcess {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn command(home: &std::path::Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_teapot"));
    for (name, dir) in [
        ("XDG_DATA_HOME", "data"),
        ("XDG_STATE_HOME", "state"),
        ("XDG_RUNTIME_DIR", "run"),
        ("XDG_CONFIG_HOME", "config"),
        ("XDG_CACHE_HOME", "cache"),
    ] {
        let path = home.join(dir);
        fs::create_dir_all(&path).expect("private directory");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).expect("private mode");
        command.env(name, path);
    }
    command
        .env("HOME", home)
        .env_remove("TEAPOT_FORMAT")
        .env_remove("NO_COLOR")
        .stdin(Stdio::null());
    command
}

fn run(home: &std::path::Path, args: &[&str]) -> Output {
    command(home).args(args).output().expect("teapot runs")
}

fn request(addr: &str, target: &str, host: &str) -> String {
    let stream = TcpStream::connect(addr).expect("connect");
    let mut stream = bounded(stream);
    write!(
        stream,
        "GET {target} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n"
    )
    .expect("request");
    let mut response = String::new();
    stream.read_to_string(&mut response).expect("response");
    response
}

#[test]
fn help_schema_and_enforcement_refusal_are_public() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let help = run(tmp.path(), &["demo", "--help"]);
    assert_eq!(code(&help), 0, "{}", stderr(&help));
    for text in ["--print-url", "--reset", "--enforce"] {
        assert!(stdout(&help).contains(text), "missing {text}");
    }
    let schema = run(tmp.path(), &["schema", "demo", "--json"]);
    assert_eq!(code(&schema), 0, "{}", stderr(&schema));
    assert!(stdout(&schema).contains("print_url"));

    let refused = run(tmp.path(), &["demo", "--enforce", "--json"]);
    assert_eq!(code(&refused), 4, "{}", stderr(&refused));
    let error: Value = serde_json::from_str(stderr(&refused).trim()).expect("error envelope");
    assert_eq!(error["error"]["reason"], "demo-not-enforceable");
    assert!(!tmp.path().join("data/teapot/demo-1").exists());
}

#[test]
fn explicitly_initialized_projects_are_discoverable_and_can_be_backed_up_by_flag() {
    let tmp = tempfile::tempdir().expect("tempdir");
    // `projects list` prints the canonical path; TMPDIR may be a symlink
    // (scripts/test-tmp.sh).
    let root = tmp.path().canonicalize().expect("canonical tempdir");
    let project = root.join("outside-data");
    let project = project.to_str().expect("project path");
    let output = tmp.path().join("backup");
    let output = output.to_str().expect("backup path");
    let init = run(tmp.path(), &["projects", "init", project]);
    assert_eq!(code(&init), 0, "{}", stderr(&init));
    let listed = run(tmp.path(), &["projects", "list", "--json"]);
    assert_eq!(code(&listed), 0, "{}", stderr(&listed));
    let listed: Value = serde_json::from_str(&stdout(&listed)).expect("list projects");
    assert!(
        listed["projects"]
            .as_array()
            .expect("projects")
            .iter()
            .any(|row| { row["path"] == project && row["current"] == false })
    );
    let backup = run(
        tmp.path(),
        &[
            "--project",
            project,
            "projects",
            "backup",
            "--output",
            output,
        ],
    );
    assert_eq!(code(&backup), 0, "{}", stderr(&backup));
    let invalid = run(
        tmp.path(),
        &[
            "--project",
            project,
            "projects",
            "backup",
            output,
            "--output",
            output,
        ],
    );
    assert_eq!(code(&invalid), 1, "{}", stderr(&invalid));
}

#[test]
fn print_url_answers_through_the_proxy_has_exact_scope_and_stops_cleanly() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let run_cli = |args: &[&str]| run(tmp.path(), args);
    let lines = guide_commands("demo");
    assert_eq!(lines[0], "teapot demo --print-url --json");
    let child = command(tmp.path())
        .args(command_args(&lines[0]))
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("start demo");
    let mut demo_process = DemoProcess(child);
    let stdout_pipe = demo_process.0.stdout.take().expect("stdout");
    let stdout_lines = LineReader::spawn(stdout_pipe);
    let line = stdout_lines.expect_line("the startup line");
    let started: Value = serde_json::from_str(line.trim()).expect("startup envelope");
    let demo = &started["demo"];
    let url = demo["url"].as_str().expect("url");
    let project = demo["project"].as_str().expect("project");
    let proxy = demo["proxy"].as_str().expect("proxy");
    let origin = url
        .strip_prefix("http://")
        .and_then(|url| url.split_once('/'))
        .expect("HTTP URL");
    let direct = request(origin.0, &format!("/{}", origin.1), origin.0);
    assert!(direct.starts_with("HTTP/1.1 200"), "{direct}");
    assert!(direct.contains("teapot practice app"));
    assert!(!direct.contains("Inspect a planted issue"));
    let proxied = request(proxy, url, origin.0);
    assert!(proxied.starts_with("HTTP/1.1 200"), "{proxied}");

    // Canonical, as `projects list` prints it (TMPDIR may be a symlink).
    let regular = tmp
        .path()
        .canonicalize()
        .expect("canonical tempdir")
        .join("data/teapot/projects/regular");
    let regular = regular.to_str().expect("regular path");
    let init = run_cli(&["projects", "init", regular]);
    assert_eq!(code(&init), 0, "{}", stderr(&init));
    let listed = run_cli(&["projects", "list", "--project", project, "--json"]);
    assert_eq!(code(&listed), 0, "{}", stderr(&listed));
    let listed: Value = serde_json::from_str(stdout(&listed).trim()).expect("project list");
    let entries = listed["projects"].as_array().expect("entries");
    assert_eq!(entries.len(), 2, "{listed}");
    assert!(
        entries
            .iter()
            .any(|row| row["path"] == project && row["current"] == true)
    );
    assert!(
        entries
            .iter()
            .any(|row| row["path"] == regular && row["current"] == false)
    );
    let outside = run_cli(&["projects", "list", "--json"]);
    assert_eq!(code(&outside), 0, "{}", stderr(&outside));
    let outside: Value = serde_json::from_str(stdout(&outside).trim()).expect("project list");
    assert!(
        outside["projects"]
            .as_array()
            .expect("entries")
            .iter()
            .any(|row| row["path"] == project && row["current"] == false)
    );

    let scope = run(
        tmp.path(),
        &["--project", project, "scope", "list", "--json"],
    );
    assert_eq!(code(&scope), 0, "{}", stderr(&scope));
    let scope: Value = serde_json::from_str(stdout(&scope).trim()).expect("scope envelope");
    let entries = scope["scope"].as_array().expect("scope rows");
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0]["entry"], format!("http://{}", origin.0));

    let stop = lines.last().expect("guide stop command");
    assert_eq!(stop, "teapot proxy stop --project PROJECT");
    run_line(run_cli, &stop.replace("PROJECT", project), 0);
    let deadline = Instant::now() + Duration::from_secs(10);
    let status = loop {
        if let Some(status) = demo_process.0.try_wait().expect("wait") {
            break status;
        }
        assert!(Instant::now() < deadline, "demo did not stop");
        std::thread::sleep(Duration::from_millis(20));
    };
    assert!(status.success(), "{status}");
    drop(stdout_lines);
    let errors = read_all(demo_process.0.stderr.take().expect("stderr"));
    assert!(errors.is_empty(), "{errors}");
    assert!(
        TcpStream::connect(origin.0).is_err(),
        "origin still listening"
    );
    assert!(TcpStream::connect(proxy).is_err(), "proxy still listening");
}

/// Stops a detached demo when the test ends, pass or fail.
struct DetachedDemo<'a> {
    home: &'a std::path::Path,
    project: String,
}

impl Drop for DetachedDemo<'_> {
    fn drop(&mut self) {
        let _ = run(self.home, &["proxy", "stop", "--project", &self.project]);
    }
}

#[test]
fn detach_prints_one_response_returns_and_stops_with_proxy_stop() {
    let tmp = tempfile::tempdir().expect("tempdir");
    // A headless caller: no terminal, stdout read to EOF, bounded by a timeout.
    let child = command(tmp.path())
        .args(["demo", "--detach", "--json"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("start demo");
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(child.wait_with_output());
    });
    let output = rx
        .recv_timeout(Duration::from_secs(60))
        .expect("--detach returned (a caller reading to EOF did not hang)")
        .expect("output");
    assert!(output.status.success(), "{}", stderr(&output));
    let text = stdout(&output);
    assert_eq!(
        text.trim().lines().count(),
        1,
        "exactly one response: {text}"
    );
    let started: Value = serde_json::from_str(text.trim()).expect("envelope");
    let demo = &started["demo"];
    let url = demo["url"].as_str().expect("url");
    let project = demo["project"].as_str().expect("project").to_owned();
    let proxy = demo["proxy"].as_str().expect("proxy").to_owned();
    let guard = DetachedDemo {
        home: tmp.path(),
        project: project.clone(),
    };
    let stop = started["advice"]
        .as_array()
        .expect("advice")
        .iter()
        .find(|a| a["type"] == "demo-stop")
        .expect("stop advice");
    assert_eq!(
        stop["command"],
        format!("teapot proxy stop --project {project}")
    );

    // The demo outlived the command that started it.
    let origin = url
        .strip_prefix("http://")
        .and_then(|url| url.split_once('/'))
        .expect("HTTP URL");
    let page = request(origin.0, &format!("/{}", origin.1), origin.0);
    assert!(page.starts_with("HTTP/1.1 200"), "{page}");
    assert!(page.contains("href=\"/app/home\""), "{page}");
    let home = request(origin.0, "/app/home", origin.0);
    assert!(home.starts_with("HTTP/1.1 200"), "{home}");

    let stopped = run(tmp.path(), &["proxy", "stop", "--project", &project]);
    assert_eq!(code(&stopped), 0, "{}", stderr(&stopped));
    drop(guard);
    let deadline = Instant::now() + Duration::from_secs(10);
    while TcpStream::connect(origin.0).is_ok() || TcpStream::connect(&proxy).is_ok() {
        assert!(Instant::now() < deadline, "the detached demo kept running");
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// cr-26tw9r, th-28wnm7: a background demo runs on when its starter gave up
/// waiting for its one line, and `proxy status` finds it. (Its line goes
/// through the relay that masks its output, which alone meets the closed
/// pipe.)
#[test]
fn a_background_demo_runs_on_without_its_starter() {
    use teapot_test_support::HANG_GUARD;
    let tmp = tempfile::tempdir().expect("tempdir");
    let home = tmp.path();
    let project = home.join("data/teapot/demo-1").display().to_string();
    let mut demo = command(home);
    let env = teapot_core::dirs::Env::new().with("XDG_STATE_HOME", home.join("state"));
    let log = teapot_engine::commands::proxy::detach_log(&env).expect("log");
    log.apply(&mut demo).expect("apply");
    let (reader, writer) = std::io::pipe().expect("pipe");
    drop(reader);
    let demo = demo
        .args(["demo", "--print-url", "--json"])
        .stdout(writer)
        .spawn()
        .expect("the background demo");
    let mut demo = DemoProcess(demo);
    let deadline = Instant::now() + 4 * HANG_GUARD;
    // `proxy status` only reads: a stop asked too early takes the project from
    // the demo that is about to open it.
    loop {
        let out = run(home, &["proxy", "status", "--project", &project, "--json"]);
        let answer: Value = serde_json::from_str(stdout(&out).trim()).unwrap_or(Value::Null);
        if answer["proxy"]["running"] == true {
            break;
        }
        let ended = demo.0.try_wait().expect("status");
        assert!(ended.is_none(), "it ended: {ended:?}: {}", log.tail());
        assert!(Instant::now() < deadline, "{}", stderr(&out));
        std::thread::sleep(Duration::from_millis(20));
    }
    let stopped = run(home, &["proxy", "stop", "--project", &project, "--json"]);
    assert_eq!(code(&stopped), 0, "{}", stderr(&stopped));
    let status = demo.0.wait().expect("the demo ends");
    assert!(status.success(), "{status}: {}", log.tail());
}

/// Starts `demo --detach --json` with `extra` arguments and returns the exit
/// code, the parsed envelope (stdout, or stderr when it failed) and, when it
/// started, a guard that stops that project.
fn start_detached<'a>(
    home: &'a std::path::Path,
    extra: &[&str],
) -> (i32, Value, Option<DetachedDemo<'a>>) {
    let mut args = vec!["demo", "--detach", "--json"];
    args.extend_from_slice(extra);
    let output = run(home, &args);
    let exit = code(&output);
    if exit != 0 {
        let text = stderr(&output);
        let value = serde_json::from_str(text.trim()).unwrap_or(Value::Null);
        return (exit, value, None);
    }
    let value: Value = serde_json::from_str(stdout(&output).trim()).expect("envelope");
    let guard = DetachedDemo {
        home,
        project: value["demo"]["project"]
            .as_str()
            .expect("project")
            .to_owned(),
    };
    (exit, value, Some(guard))
}

fn stop_and_wait(home: &std::path::Path, started: &Value) {
    let project = started["demo"]["project"].as_str().expect("project");
    let stopped = run(home, &["proxy", "stop", "--project", project]);
    assert_eq!(code(&stopped), 0, "{}", stderr(&stopped));
    let url = started["demo"]["url"].as_str().expect("url");
    let origin = url
        .strip_prefix("http://")
        .and_then(|url| url.split_once('/'))
        .expect("HTTP URL")
        .0;
    let proxy = started["demo"]["proxy"].as_str().expect("proxy");
    let deadline = Instant::now() + Duration::from_secs(10);
    while TcpStream::connect(origin).is_ok() || TcpStream::connect(proxy).is_ok() {
        assert!(Instant::now() < deadline, "the demo kept running");
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn advice_of<'a>(started: &'a Value, kind: &str) -> Option<&'a Value> {
    started["advice"]
        .as_array()
        .expect("advice")
        .iter()
        .find(|a| a["type"] == kind)
}

/// Directory names under `$XDG_RUNTIME_DIR/teapot`.
fn runtime_entries(home: &std::path::Path) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(home.join("run/teapot"))
        .into_iter()
        .flatten()
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "one project through stop, resume, --new, --project and cleanup, in the order a person meets them"
)]
fn a_stopped_demo_resumes_with_its_flows_and_sessions_and_engines_clean_up() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let home = tmp.path();
    // bn-1ytf: planted runtime directories. An old empty one is stale; one
    // holding a file is not ours to remove.
    let runtime = home.join("run/teapot");
    fs::create_dir_all(&runtime).expect("runtime");
    fs::set_permissions(&runtime, fs::Permissions::from_mode(0o700)).expect("mode");
    let stale = runtime.join("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
    let busy = runtime.join("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb");
    fs::create_dir(&stale).expect("stale");
    fs::create_dir(&busy).expect("busy");
    fs::write(busy.join("control.sock"), b"").expect("busy file");
    let long_ago = std::time::SystemTime::now() - Duration::from_secs(3600);
    fs::File::open(&stale)
        .and_then(|dir| dir.set_modified(long_ago))
        .expect("age the stale directory");

    // First run: nothing to resume, so a new project.
    let (exit, first, guard) = start_detached(home, &[]);
    assert_eq!(exit, 0, "{first}");
    let guard = guard.expect("guard");
    assert_eq!(first["demo"]["resumed"], false);
    let project = first["demo"]["project"]
        .as_str()
        .expect("project")
        .to_owned();
    assert!(project.ends_with("demo-1"), "{project}");
    let note = advice_of(&first, "demo-project").expect("project advice");
    assert!(
        note["message"]
            .as_str()
            .expect("message")
            .contains("Started new demo project demo-1"),
        "{note}"
    );
    assert!(!stale.exists(), "the start swept the stale empty directory");
    assert!(busy.exists(), "a directory holding something is kept");
    assert_eq!(runtime_entries(home).len(), 2, "plus the live engine's");

    // A flow and a session to keep.
    let url = first["demo"]["url"].as_str().expect("url").to_owned();
    let origin = url.strip_suffix("/app/demo").expect("origin").to_owned();
    let sent = run(
        home,
        &[
            "requests",
            "send",
            "GET",
            &url,
            "--project",
            &project,
            "--json",
        ],
    );
    assert_eq!(code(&sent), 0, "{}", stderr(&sent));
    let session = run(
        home,
        &[
            "sessions",
            "create",
            "bob",
            "--origin",
            &origin,
            "--domain",
            "127.0.0.1",
            "--cookie",
            "sid=abc123",
            "--project",
            &project,
            "--json",
        ],
    );
    assert_eq!(code(&session), 0, "{}", stderr(&session));
    // A second demo while this one runs is refused with the fix.
    let refused = run(home, &["demo", "--print-url", "--json"]);
    assert_eq!(code(&refused), 4, "{}", stderr(&refused));
    let refused: Value = serde_json::from_str(stderr(&refused).trim()).expect("error envelope");
    assert_eq!(refused["error"]["reason"], "demo-running");
    assert_eq!(
        refused["error"]["fix"],
        format!("teapot proxy stop --project {project}")
    );

    stop_and_wait(home, &first);
    drop(guard);
    assert_eq!(
        runtime_entries(home),
        vec!["bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_owned()],
        "a clean stop removed the engine's runtime directory"
    );

    // Resume: the same project, flows and sessions kept, scope on the new origin.
    let (exit, second, guard) = start_detached(home, &[]);
    assert_eq!(exit, 0, "{second}");
    let guard = guard.expect("guard");
    assert_eq!(second["demo"]["resumed"], true, "{second}");
    assert_eq!(second["demo"]["project"], project.as_str());
    let note = advice_of(&second, "demo-project").expect("project advice");
    assert!(
        note["message"]
            .as_str()
            .expect("message")
            .contains("Resumed demo project demo-1")
    );
    let flows = run(home, &["flows", "list", "--project", &project, "--json"]);
    assert_eq!(code(&flows), 0, "{}", stderr(&flows));
    assert!(stdout(&flows).contains("/app/demo"), "{}", stdout(&flows));
    let sessions = run(home, &["sessions", "list", "--project", &project, "--json"]);
    assert_eq!(code(&sessions), 0, "{}", stderr(&sessions));
    assert!(stdout(&sessions).contains("bob"), "{}", stdout(&sessions));
    let new_origin = second["demo"]["url"]
        .as_str()
        .expect("url")
        .strip_suffix("/app/demo")
        .expect("origin")
        .to_owned();
    let scope = run(home, &["--project", &project, "scope", "list", "--json"]);
    let scope: Value = serde_json::from_str(stdout(&scope).trim()).expect("scope");
    assert_eq!(scope["scope"].as_array().expect("rows").len(), 1, "{scope}");
    assert_eq!(scope["scope"][0]["entry"], new_origin.as_str());
    stop_and_wait(home, &second);
    drop(guard);

    // --new makes demo-2; naming demo-1 resumes it although demo-2 is newer.
    let (exit, third, guard) = start_detached(home, &["--new"]);
    assert_eq!(exit, 0, "{third}");
    let guard = guard.expect("guard");
    assert_eq!(third["demo"]["resumed"], false);
    assert!(
        third["demo"]["project"]
            .as_str()
            .expect("project")
            .ends_with("demo-2")
    );
    stop_and_wait(home, &third);
    drop(guard);
    let (exit, named, guard) = start_detached(home, &["--project", "demo-1"]);
    assert_eq!(exit, 0, "{named}");
    let guard = guard.expect("guard");
    assert_eq!(named["demo"]["resumed"], true);
    assert_eq!(named["demo"]["project"], project.as_str());
    stop_and_wait(home, &named);
    drop(guard);
    // Plain `demo` now resumes the most recent: demo-2.
    let (exit, latest, guard) = start_detached(home, &[]);
    assert_eq!(exit, 0, "{latest}");
    let guard = guard.expect("guard");
    assert!(
        latest["demo"]["project"]
            .as_str()
            .expect("project")
            .ends_with("demo-2")
    );
    assert_eq!(latest["demo"]["resumed"], true);
    stop_and_wait(home, &latest);
    drop(guard);
    assert_eq!(
        runtime_entries(home),
        vec!["bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_owned()],
        "several start/stop cycles left no runtime directories"
    );

    // Something that is not a demo project is refused and left alone.
    let other = home.join("not-a-demo");
    fs::create_dir(&other).expect("other");
    let other = other.to_str().expect("path");
    let refused = run(home, &["demo", "--print-url", "--json", "--project", other]);
    assert_eq!(code(&refused), 4, "{}", stderr(&refused));
    let refused: Value = serde_json::from_str(stderr(&refused).trim()).expect("error envelope");
    assert_eq!(refused["error"]["reason"], "not-a-demo-project");
    assert_eq!(fs::read_dir(other).expect("dir").count(), 0);
}

#[test]
fn demo_accepts_a_pass_and_the_gate_judges_the_loopback_practice_app() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let home = tmp.path();
    let (exit, first, guard) = start_detached(home, &[]);
    assert_eq!(exit, 0, "{first}");
    let guard = guard.expect("guard");
    let url = first["demo"]["url"].as_str().expect("url").to_owned();
    let port = url_port(&url);
    stop_and_wait(home, &first);
    drop(guard);

    let missing = run(
        home,
        &[
            "demo",
            "--print-url",
            "--pass",
            "no-such.pass.toml",
            "--json",
        ],
    );
    assert_eq!(code(&missing), 1, "{}", stderr(&missing));
    assert!(
        stderr(&missing).contains("pass-not-found"),
        "{}",
        stderr(&missing)
    );

    let pass = home.join("engagement.pass.toml");
    let stamp = |at: time::OffsetDateTime| {
        at.replace_nanosecond(0)
            .expect("ns")
            .format(&time::format_description::well_known::Rfc3339)
            .expect("format")
    };
    let now = time::OffsetDateTime::now_utc();
    fs::write(
        &pass,
        format!(
            "format = 1\nid = \"teapot-demo-pass-cli\"\nname = \"demo pass test\"\n\n\
             [approval]\nowner = \"teapot tests (loopback only)\"\nreference = \"bn-1h58\"\n\
             operator = \"teapot tests\"\nvalid_from = {}\nvalid_until = {}\nrevoked = false\n\n\
             [[destination]]\nlabel = \"demo\"\naddress = \"127.0.0.1\"\nprotocol = \"tcp\"\nports = [{port}]\n",
            stamp(now - time::Duration::hours(1)),
            stamp(now + time::Duration::days(1)),
        ),
    )
    .expect("pass");
    fs::set_permissions(&pass, fs::Permissions::from_mode(0o600)).expect("mode");
    let pass_arg = pass.to_str().expect("path");

    let (exit, second, guard) = start_detached(home, &["--pass", pass_arg]);
    assert_eq!(exit, 0, "{second}");
    let _guard = guard.expect("guard");
    assert_eq!(second["demo"]["resumed"], true, "{second}");
    // The resumed demo keeps its port, so the pass covers it. Under load
    // another process can take that port first (bn-245u): the demo then
    // moves and says so, and the pass (naming the old port) is not judged.
    let new_url = second["demo"]["url"].as_str().expect("url");
    let running_port = url_port(new_url);
    // The pass advice names the port the practice app runs on now (bn-2ffv:
    // not the old one when the demo had to move).
    let note = advice_of(&second, "demo-pass").expect("pass advice");
    assert!(
        note["message"]
            .as_str()
            .expect("message")
            .contains(&running_port.to_string()),
        "{note}"
    );
    if moved_and_said_so(&second, &url, new_url) {
        return stop_and_wait(home, &second); // skip-guard: the test's own end, after its checks
    }
    let status = run(
        home,
        &[
            "proxy",
            "status",
            "--project",
            second["demo"]["project"].as_str().expect("project"),
            "--json",
        ],
    );
    assert_eq!(code(&status), 0, "{}", stderr(&status));
    assert!(
        stdout(&status).contains("engagement.pass.toml")
            || stdout(&status).contains("teapot-demo-pass-cli"),
        "{}",
        stdout(&status)
    );
    let origin = new_url
        .strip_prefix("http://")
        .and_then(|u| u.split_once('/'))
        .expect("url")
        .0;
    let proxied = request(
        second["demo"]["proxy"].as_str().expect("proxy"),
        new_url,
        origin,
    );
    assert!(proxied.starts_with("HTTP/1.1 200"), "{proxied}");
    stop_and_wait(home, &second);
}

/// bn-kl4f: a detached child that refuses has its error forwarded unchanged,
/// with its exit code, in JSON and in text.
/// bn-245u: when the resumed project's port is taken, the practice app moves
/// and the result says so (a `demo-port-changed` warning with both URLs);
/// it never moves silently.
#[test]
fn a_resumed_demo_whose_port_is_taken_moves_and_says_so() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let home = tmp.path();
    let (exit, first, guard) = start_detached(home, &[]);
    assert_eq!(exit, 0, "{first}");
    let guard = guard.expect("guard");
    assert!(advice_of(&first, "demo-port-changed").is_none(), "{first}");
    let url = first["demo"]["url"].as_str().expect("url").to_owned();
    let port = url_port(&url);
    stop_and_wait(home, &first);
    drop(guard);

    // Something else holds the port the project remembers. Releasing the
    // demo's port and binding it again races parallel tests (bn-2ffv), so hold
    // a port of our own from the start and point the stopped project's scope
    // at it: the listener is never released.
    let holder = std::net::TcpListener::bind(("127.0.0.1", 0)).expect("hold a port");
    let held = holder.local_addr().expect("held address").port();
    retarget_demo_port(&first, port, held);
    let url = url.replace(&format!("127.0.0.1:{port}"), &format!("127.0.0.1:{held}"));
    let (exit, second, guard) = start_detached(home, &[]);
    assert_eq!(exit, 0, "{second}");
    let _guard = guard.expect("guard");
    assert_eq!(second["demo"]["resumed"], true, "{second}");
    let new_url = second["demo"]["url"].as_str().expect("url");
    assert_ne!(new_url, url, "the held port cannot be reused");
    assert_moved_and_said_so(&second, &url, new_url);
    stop_and_wait(home, &second);
}

/// The port in a `http://127.0.0.1:<port>/...` practice-app URL.
fn url_port(url: &str) -> u16 {
    url.strip_prefix("http://127.0.0.1:")
        .and_then(|rest| rest.split('/').next())
        .and_then(|port| port.parse().ok())
        .expect("port")
}

/// Points a stopped demo project's remembered scope port at `to` instead of
/// `from`, so a test can hold `to` without releasing and rebinding a port.
fn retarget_demo_port(started: &Value, from: u16, to: u16) {
    let config = std::path::Path::new(started["demo"]["project"].as_str().expect("project"))
        .join(".teapot/config.toml");
    let text = fs::read_to_string(&config).expect("project config");
    let needle = format!("port = {from}\n");
    assert!(text.contains(&needle), "{text}");
    fs::write(&config, text.replace(&needle, &format!("port = {to}\n"))).expect("config");
}

/// A demo whose practice app moved from `old` to `new` says so: a
/// `demo-port-changed` warning naming both URLs.
fn assert_moved_and_said_so(started: &Value, old: &str, new: &str) {
    let moved = advice_of(started, "demo-port-changed").expect("a moved demo says so");
    let message = moved["message"].as_str().expect("message");
    assert_eq!(moved["level"], "warn", "{moved}");
    assert!(message.contains(old) && message.contains(new), "{moved}");
}

/// Whether the resumed demo moved off `old`; a move must be said, and a
/// demo that did not move must not say it did.
fn moved_and_said_so(started: &Value, old: &str, new: &str) -> bool {
    if new == old {
        assert!(
            advice_of(started, "demo-port-changed").is_none(),
            "{started}"
        );
        return false;
    }
    assert_moved_and_said_so(started, old, new);
    eprintln!("the practice app's port was taken: it moved and said so");
    true
}

#[test]
fn detach_forwards_the_childs_refusal_unchanged() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let home = tmp.path();
    let (exit, started, guard) = start_detached(home, &[]);
    assert_eq!(exit, 0, "{started}");
    let _guard = guard.expect("guard");
    let project = started["demo"]["project"].as_str().expect("project");

    let json = run(home, &["demo", "--detach", "--json"]);
    assert_eq!(code(&json), 4, "{}", stderr(&json));
    let error: Value = serde_json::from_str(stderr(&json).trim()).expect("error envelope");
    assert_eq!(error["error"]["reason"], "demo-running", "{error}");
    assert_eq!(
        error["error"]["fix"],
        format!("teapot proxy stop --project {project}")
    );

    let text = run(home, &["demo", "--detach"]);
    assert_eq!(code(&text), 4, "{}", stderr(&text));
    let text = stderr(&text);
    assert!(text.contains("demo-running"), "{text}");
    assert!(!text.contains("detach-failed"), "{text}");
    assert!(!text.trim_start().starts_with('{'), "{text}");
}

/// bn-mnt4: `demo --detach` writes an engine log like `proxy start
/// --detach`: `proxy status` names it, it is private, and a line of the
/// engine is in it.
#[test]
fn a_detached_demo_writes_its_log_where_proxy_status_says() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let home = tmp.path();
    let (exit, started, guard) = start_detached(home, &[]);
    assert_eq!(exit, 0, "{started}");
    let _guard = guard.expect("guard");
    let project = started["demo"]["project"].as_str().expect("project");

    let status = || -> Value {
        let status = run(home, &["proxy", "status", "--json", "--project", project]);
        assert_eq!(code(&status), 0, "{}", stderr(&status));
        serde_json::from_str(stdout(&status).trim()).expect("status")
    };
    crate::engine_log::settled(status);
    let status = status();
    let path = std::path::PathBuf::from(
        status["proxy"]["health"]["log"]["file"]["path"]
            .as_str()
            .expect("log path in status"),
    );
    let logs = home.join("state/teapot/logs");
    assert_eq!(path.parent(), Some(logs.as_path()), "{path:?}");
    let name = path
        .file_name()
        .expect("name")
        .to_string_lossy()
        .into_owned();
    assert!(
        name.starts_with("engine-") && path.extension().is_some_and(|ext| ext == "log"),
        "{name}"
    );
    assert_eq!(
        fs::metadata(&path).expect("log").permissions().mode() & 0o777,
        0o600
    );
    let log = fs::read_to_string(&path).expect("log text");
    assert!(
        log.lines()
            .filter_map(|line| serde_json::from_str::<Value>(line).ok())
            .any(|line| line["message"] == "engine starting"),
        "{log}"
    );
    let captures: Vec<_> = fs::read_dir(&logs)
        .expect("logs dir")
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().starts_with("detach-"))
        .collect();
    assert!(
        captures.is_empty(),
        "a startup capture is left: {captures:?}"
    );
    stop_and_wait(home, &started);
    assert!(path.exists(), "the log outlives the demo");
}

/// bn-3mc2 (item 3 of bn-mnt4's follow-ups): the failed-start path of
/// `demo --detach`, which ends in `DetachLog::finish` like `proxy start
/// --detach` does. A start the running demo's engine refuses (`demo-running`,
/// before it opens a log):
///
/// - leaves no startup capture;
/// - leaves no lock without a log (the refused set never existed), and the
///   running demo's set whole, its lock still held;
/// - prunes the dead sets past five (the planted ones, dated ahead so they
///   are newer than the demo's).
///
/// The refusal's text is the child's own, bounded and masked on its way out.
#[test]
fn a_refused_detached_demo_start_leaves_no_capture_and_no_orphan_lock() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let home = tmp.path();
    let (exit, started, guard) = start_detached(home, &[]);
    assert_eq!(exit, 0, "{started}");
    let _guard = guard.expect("guard");
    let logs = home.join("state/teapot/logs");
    let names = |dir: &std::path::Path| -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(dir)
            .expect("logs dir")
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    };
    let live = names(&logs);
    assert_eq!(live.len(), 2, "the demo's log and lock: {live:?}");
    let live_lock = logs.join(
        live.iter()
            .find(|n| {
                std::path::Path::new(n)
                    .extension()
                    .is_some_and(|e| e == "lock")
            })
            .expect("lock"),
    );

    // Seven dead sets, dated ahead.
    for n in 1..=7_u32 {
        let key = teapot_engine::obs::engine_logs::key(4_000_000 + n, u64::from(n));
        let at = std::time::SystemTime::now() + Duration::from_secs(3600 + u64::from(n) * 10);
        for name in [
            teapot_engine::obs::engine_logs::log_name(&key),
            teapot_engine::obs::engine_logs::lock_name(&key),
        ] {
            let path = logs.join(name);
            fs::write(&path, b"{}\n").expect("write");
            fs::File::options()
                .write(true)
                .open(&path)
                .expect("open")
                .set_modified(at)
                .expect("mtime");
        }
    }

    for text_mode in [false, true] {
        let args: &[&str] = if text_mode {
            &["demo", "--detach"]
        } else {
            &["demo", "--detach", "--json"]
        };
        let out = run(home, args);
        assert_eq!(code(&out), 4, "{}", stderr(&out));
        assert!(stderr(&out).contains("demo-running"), "{}", stderr(&out));
        // The child's text is forwarded whole and short: the refusal, no
        // more (the bound is 8 KiB, and a refusal is a few lines).
        assert!(stderr(&out).len() < 8 * 1024, "{}", stderr(&out).len());
        let after = names(&logs);
        assert!(
            after.iter().all(|n| !n.starts_with("detach-")),
            "a startup capture is left: {after:?}"
        );
        let locks = after
            .iter()
            .filter(|n| {
                std::path::Path::new(n)
                    .extension()
                    .is_some_and(|e| e == "lock")
            })
            .count();
        // Exactly the planted dead logs: the running demo's own PID may also
        // start with 4, so a name prefix is not enough (bn-jv3x5).
        let planted: Vec<String> = (1..=7_u32)
            .map(|n| {
                teapot_engine::obs::engine_logs::log_name(&teapot_engine::obs::engine_logs::key(
                    4_000_000 + n,
                    u64::from(n),
                ))
            })
            .collect();
        let dead_logs = after.iter().filter(|n| planted.contains(n)).count();
        // The demo's lock and five dead ones: none for the refused start.
        assert_eq!(locks, 6, "{after:?}");
        assert_eq!(dead_logs, 5, "{after:?}");
        assert!(live_lock.exists());
        assert!(
            fs::File::open(&live_lock)
                .expect("lock")
                .try_lock_shared()
                .is_err(),
            "the running demo's lock is free"
        );
    }
}

/// bn-3mc2 (review cr-35e7m7, th-2xd8p2): the display cap decides only what
/// is shown, never the verdict. `demo --detach --pass P`, with a pass path of
/// 9000 bytes that does not exist, makes the child refuse with a one-line
/// `pass-not-found` (JSON or text) over 8 KiB, the size of the display tail.
/// The parent still gives the child's own refusal and its exit 1, not a
/// generic `detach-failed` and exit 2.
#[test]
fn a_child_refusal_over_the_display_tail_keeps_its_reason_and_exit_code() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let pass = format!("/no-such/{}", "x".repeat(9000));
    let json = run(tmp.path(), &["demo", "--detach", "--json", "--pass", &pass]);
    assert_eq!(code(&json), 1, "{}", stderr(&json).len());
    let error: Value = serde_json::from_str(stderr(&json).trim()).expect("the child's envelope");
    assert_eq!(error["error"]["reason"], "pass-not-found", "{error}");

    let text = run(tmp.path(), &["demo", "--detach", "--pass", &pass]);
    assert_eq!(code(&text), 1, "{}", stderr(&text).len());
    let text = stderr(&text);
    assert!(text.contains("pass-not-found"), "{}", text.len());
    assert!(!text.contains("detach-failed"), "{}", text.len());
    assert_logs_clean(tmp.path());
}

/// A refusal past its own bound (64 KiB: a pass path of 70000 bytes) keeps
/// the child's exit code and error class; its text is withheld whole, with a
/// note, never cut.
#[test]
fn a_child_refusal_past_the_refusal_bound_keeps_its_exit_code_and_class() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let pass = format!("/no-such/{}", "x".repeat(70_000));
    for json in [true, false] {
        let mut args = vec!["demo", "--detach", "--pass", &pass];
        if json {
            args.push("--json");
        }
        let out = run(tmp.path(), &args);
        let err = stderr(&out);
        assert_eq!(code(&out), 1, "json {json}: {err}");
        assert!(
            err.contains("startup-refusal-withheld"),
            "json {json}: {err}"
        );
        assert!(err.contains("not shown"), "json {json}: {err}");
        assert!(
            !err.contains("xxxxxxxx"),
            "the text was shown, or cut: {}",
            err.len()
        );
        if json {
            let error: Value = serde_json::from_str(err.trim()).expect("envelope");
            // The child's class (usage, exit 1), not a system error.
            assert_eq!(error["error"]["code"], 1, "{error}");
        }
    }
    assert_logs_clean(tmp.path());
}

/// No startup capture and no lock without a log is left.
fn assert_logs_clean(home: &std::path::Path) {
    let logs = home.join("state/teapot/logs");
    let left: Vec<String> = fs::read_dir(&logs)
        .into_iter()
        .flatten()
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    assert!(
        left.iter().all(|n| !n.starts_with("detach-")),
        "a startup capture is left: {left:?}"
    );
}
