//! bn-3pxi: Demo project, loopback origin, containment and shutdown.

use std::fs;
use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::net::TcpStream;
use std::os::unix::fs::PermissionsExt as _;
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

use serde_json::Value;

use crate::exit_codes::{code, stderr, stdout};
use crate::m6_surface::{Surface, command_args, guide_commands, run_line};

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
    let mut stream = TcpStream::connect(addr).expect("connect");
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("timeout");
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
    let project = tmp.path().join("outside-data");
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
    let mut stdout_reader = BufReader::new(stdout_pipe);
    let mut line = String::new();
    stdout_reader.read_line(&mut line).expect("startup line");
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

    let regular = tmp.path().join("data/teapot/projects/regular");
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
    drop(stdout_reader);
    let mut errors = String::new();
    demo_process
        .0
        .stderr
        .take()
        .expect("stderr")
        .read_to_string(&mut errors)
        .expect("read stderr");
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
