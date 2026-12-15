//! CLI tests of `--mode` and `proxy.mode` (parsing, status, doctor). Owner:
//! bn-ouw4 (M4, notes/m4-layout.md).
//!
//! The built binary, private HOME and XDG directories in a temporary
//! directory, loopback only. Nothing here asserts a wall-clock duration;
//! every wait has a hang guard of at least 30 s.

use std::fs;
use std::io::{Read as _, Write as _};
use std::net::TcpStream;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

use serde_json::Value;

use crate::exit_codes::{code, stderr, stdout};

/// Hang guard for one wait.
const GUARD: Duration = Duration::from_secs(45);

/// What the three words that name a mode in a message look like.
const FORMS: &[&str] = &["regular", "reverse:", "upstream:"];

struct World {
    tmp: tempfile::TempDir,
}

impl World {
    fn new() -> Self {
        let tmp = tempfile::tempdir().expect("tempdir");
        for dir in ["bin", "run", "p"] {
            fs::create_dir(tmp.path().join(dir)).expect("dir");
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

    fn run(&self, args: &[&str]) -> Output {
        self.run_at(&self.project(), args)
    }

    fn run_at(&self, project: &Path, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_teapot"))
            .args(args)
            .arg("--project")
            .arg(project)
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
            .env_remove("TEAPOT_ENGINE_LOG")
            .env_remove("NO_COLOR")
            .current_dir(self.root())
            .stdin(Stdio::null())
            .output()
            .expect("teapot runs")
    }

    /// `--json`: the exit code and the parsed last JSON line of stdout (exit
    /// 0) or stderr.
    fn json(&self, args: &[&str]) -> (i32, Value) {
        let mut all = args.to_vec();
        all.push("--json");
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

    fn config(&self, text: &str) {
        let store = self.project().join(".teapot");
        fs::create_dir_all(&store).expect("store dir");
        fs::set_permissions(&store, fs::Permissions::from_mode(0o700)).expect("chmod");
        fs::write(store.join("config.toml"), text).expect("config");
    }

    fn start_detached(&self, extra: &[&str]) -> Value {
        let mut args = vec!["proxy", "start", "--detach", "--listen", "127.0.0.1:0"];
        args.extend_from_slice(extra);
        let (exit, value) = self.json(&args);
        assert_eq!(exit, 0, "{value:#}");
        value["proxy"]["engine"].clone()
    }

    fn leftovers(&self) -> Vec<String> {
        let needle = self.root().to_string_lossy().into_owned();
        let me = std::process::id().to_string();
        let mut out = Vec::new();
        for entry in fs::read_dir("/proc").expect("proc").flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if !name.bytes().all(|b| b.is_ascii_digit()) || name == me {
                continue;
            }
            let Ok(raw) = fs::read(entry.path().join("cmdline")) else {
                continue;
            };
            let line = String::from_utf8_lossy(&raw).replace('\0', " ");
            if line.contains(&needle) && !line.trim().is_empty() {
                out.push(format!("{name}: {line}"));
            }
        }
        out
    }

    /// Stops the engine and waits until nothing of this test is left.
    fn finish(&self) {
        let (exit, value) = self.json(&["proxy", "stop"]);
        assert_eq!(exit, 0, "{value:#}");
        let began = Instant::now();
        while !self.leftovers().is_empty() {
            assert!(began.elapsed() < GUARD, "{:?}", self.leftovers());
            std::thread::sleep(Duration::from_millis(25));
        }
    }
}

impl Drop for World {
    fn drop(&mut self) {
        // Best effort after a failed assertion: nothing outlives the test.
        let _ = self.run(&["proxy", "stop", "--timeout", "10"]);
        for line in self.leftovers() {
            if let Some(pid) = line.split(':').next() {
                let _ = Command::new("kill").args(["-KILL", pid]).status();
            }
        }
    }
}

fn assert_lists_the_forms(text: &str) {
    for form in FORMS {
        assert!(text.contains(form), "no {form} in: {text}");
    }
}

#[test]
fn an_unknown_mode_word_is_exit_1_and_lists_the_valid_forms() {
    let world = World::new();
    let out = world.run(&["proxy", "start", "--mode", "sideways"]);
    assert_eq!(code(&out), 1, "{}", stderr(&out));
    assert_lists_the_forms(&stderr(&out));
    assert!(stderr(&out).contains("sideways"), "{}", stderr(&out));
    let (exit, value) = world.json(&["proxy", "start", "--mode", "sideways"]);
    assert_eq!(exit, 1, "{value:#}");
    assert_eq!(value["error"]["reason"], "invalid-mode", "{value:#}");
    assert_eq!(world.leftovers().len(), 0, "{:?}", world.leftovers());
}

#[test]
fn a_malformed_mode_url_names_the_form_expected() {
    let world = World::new();
    for (mode, says) in [
        ("reverse", "reverse needs a URL"),
        ("reverse:ftp://t", "http or https"),
        ("reverse:https://t/app", "has a path"),
        ("upstream:https://corp:3128", "takes a http URL"),
        ("regular:x", "regular takes no URL"),
    ] {
        let out = world.run(&["proxy", "start", "--mode", mode]);
        assert_eq!(code(&out), 1, "{mode}: {}", stderr(&out));
        assert!(stderr(&out).contains(says), "{mode}: {}", stderr(&out));
    }
    assert_eq!(world.leftovers().len(), 0, "{:?}", world.leftovers());
}

#[test]
fn the_mode_flag_wins_over_the_file_mode() {
    // bn-arg6 and bn-24i0: reverse and upstream modes are served now, so the
    // not-built refusal has no case left on the command line (its text is
    // tested in `modes::tests`; upstream refusals in cli-tests/upstream.rs).
    let world = World::new();
    world.config("[proxy]\nmode = \"upstream:http://127.0.0.1:9\"\n");
    // `--mode regular` over the file's mode serves.
    let engine = world.start_detached(&["--mode", "regular"]);
    assert_eq!(engine["mode"], "regular");
    world.finish();
}

#[test]
fn config_keys_lists_the_mode_and_config_refuses_a_bad_one() {
    let world = World::new();
    let (exit, value) = world.json(&["config", "keys", "proxy"]);
    assert_eq!(exit, 0, "{value:#}");
    let text = value.to_string();
    assert!(text.contains("proxy.mode"), "{text}");
    assert!(text.contains("regular"), "{text}");

    world.start_detached(&[]);
    world.finish();
    world.config("[proxy]\nmode = \"sideways\"\n");
    let out = world.run(&["proxy", "start", "--detach"]);
    assert_eq!(code(&out), 1, "{}", stderr(&out));
    assert!(stderr(&out).contains("mode"), "{}", stderr(&out));
    assert_lists_the_forms(&stderr(&out));

    // A failed check still prints every result, on stdout.
    let out = world.run(&["doctor", "--json"]);
    assert_eq!(code(&out), 3, "{}{}", stdout(&out), stderr(&out));
    let value: Value = serde_json::from_str(stdout(&out).trim()).expect("doctor JSON");
    let config = value["checks"]
        .as_array()
        .and_then(|c| c.iter().find(|c| c["id"] == "config"))
        .expect("config check");
    assert_eq!(config["ok"], false, "{config}");
    assert!(config["detail"].as_str().expect("detail").contains("mode"));
}

#[test]
fn doctor_shows_the_listener_mode_the_next_start_will_use() {
    let world = World::new();
    // An engine start makes the project; doctor reads the config of one that
    // exists.
    world.start_detached(&[]);
    world.finish();
    world.config("[proxy]\nmode = \"regular\"\n");
    let (exit, value) = world.json(&["doctor"]);
    let config = value["checks"]
        .as_array()
        .and_then(|c| c.iter().find(|c| c["id"] == "config"))
        .unwrap_or_else(|| panic!("no config check in {value:#} (exit {exit})"));
    assert!(
        config["detail"]
            .as_str()
            .expect("detail")
            .contains("listener mode: regular"),
        "{config}"
    );
}

/// One GET through the engine's listener, as the wire carries it.
fn get_through(listener: &str, origin: std::net::SocketAddr, path: &str) -> Vec<u8> {
    let mut stream = TcpStream::connect(listener).expect("connect");
    stream.set_read_timeout(Some(GUARD)).expect("hang guard");
    write!(
        stream,
        "GET http://{origin}{path} HTTP/1.1\r\nhost: {origin}\r\nconnection: close\r\n\r\n"
    )
    .expect("write");
    let mut reply = Vec::new();
    stream.read_to_end(&mut reply).expect("read");
    reply
}

/// The default mode's wire behaviour is what it was before modes existed:
/// an engine started with no mode, with `--mode regular` and with
/// `proxy.mode = "regular"` forwards the same request to the same origin and
/// returns the same status line and body, and `proxy status` names the mode.
#[test]
fn regular_mode_is_the_default_and_its_wire_behaviour_is_unchanged() {
    let testbed = teapot_testbed::server::Testbed::start().expect("testbed");
    let origin = testbed.http_addr();
    let mut replies = Vec::new();
    for (how, config, extra) in [
        ("default", "", &[][..]),
        ("flag", "", &["--mode", "regular"][..]),
        ("config", "[proxy]\nmode = \"regular\"\n", &[][..]),
    ] {
        let world = World::new();
        world.config(config);
        let engine = world.start_detached(extra);
        assert_eq!(engine["mode"], "regular", "{how}");
        let (exit, status) = world.json(&["proxy", "status"]);
        assert_eq!(exit, 0, "{status:#}");
        assert_eq!(status["proxy"]["engine"]["mode"], "regular", "{how}");

        let listener = engine["listener"].as_str().expect("listener");
        let reply = get_through(listener, origin, "/hello");
        let text = String::from_utf8_lossy(&reply).into_owned();
        assert!(text.starts_with("HTTP/1.1 200"), "{how}: {text}");
        let body = text.split("\r\n\r\n").nth(1).unwrap_or_default().to_owned();
        assert!(!body.is_empty(), "{how}: {text}");
        replies.push((text.lines().next().unwrap_or_default().to_owned(), body));
        world.finish();
    }
    assert!(replies.windows(2).all(|w| w[0] == w[1]), "{replies:?}");
    testbed.shutdown();
}

#[test]
fn a_second_start_with_another_mode_is_refused_while_an_engine_runs() {
    let world = World::new();
    let engine = world.start_detached(&[]);
    assert_eq!(engine["mode"], "regular");
    // The same mode, written out, is the engine that already runs.
    let (exit, value) = world.json(&["proxy", "start", "--mode", "regular"]);
    assert_eq!(exit, 0, "{value:#}");
    assert_eq!(value["proxy"]["state"], "already-running", "{value:#}");
    // Another mode needs a restart.
    let (exit, value) = world.json(&["proxy", "start", "--mode", "reverse:https://t.example.test"]);
    assert_ne!(exit, 0, "{value:#}");
    let text = value.to_string();
    assert!(
        text.contains("--mode reverse:https://t.example.test"),
        "{text}"
    );
    assert!(text.contains("regular mode"), "{text}");
    world.finish();
}

/// The files of the engines in the world's logs directory.
fn log_dir_names(world: &World) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(world.root().join("state/teapot/logs"))
        .into_iter()
        .flatten()
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
}

fn has_extension(name: &str, extension: &str) -> bool {
    Path::new(name)
        .extension()
        .is_some_and(|ext| ext == extension)
}

/// Where the process `pid`'s open files point: `(fd, target)`.
fn open_files(pid: i64) -> Vec<(String, String)> {
    fs::read_dir(format!("/proc/{pid}/fd"))
        .expect("fd directory")
        .flatten()
        .filter_map(|entry| {
            let target = fs::read_link(entry.path()).ok()?;
            Some((
                entry.file_name().to_string_lossy().into_owned(),
                target.to_string_lossy().into_owned(),
            ))
        })
        .collect()
}

/// bn-mnt4: a detached engine writes one log, `engine-<pid>-<nonce>.log`
/// under the state directory's `logs/`, and `proxy status` (JSON and text)
/// gives its path. Only the engine's logger writes it: it is the one open
/// file on the log, standard error is `/dev/null` once the engine has
/// started, and no startup capture is left. The log is private and stays
/// after the engine ends.
#[test]
fn a_detached_engine_writes_its_log_where_proxy_status_says() {
    let world = World::new();
    let engine = world.start_detached(&[]);
    let logs = world.root().join("state/teapot/logs");

    let (exit, value) = world.json(&["proxy", "status"]);
    assert_eq!(exit, 0, "{value:#}");
    let file = &value["proxy"]["health"]["log"]["file"];
    let path = PathBuf::from(file["path"].as_str().expect("log path in status"));
    assert_eq!(path.parent(), Some(logs.as_path()), "{file:#}");
    let name = path
        .file_name()
        .expect("name")
        .to_string_lossy()
        .into_owned();
    assert!(
        name.starts_with("engine-") && path.extension().is_some_and(|ext| ext == "log"),
        "{name}"
    );
    assert_eq!(file["dropped_lines"], 0, "{file:#}");

    let text = world.run(&["proxy", "status"]);
    assert_eq!(code(&text), 0, "{}", stderr(&text));
    // The summary wraps a long value onto lines under its key.
    let text = stdout(&text);
    let unwrapped: String = text.split_whitespace().collect();
    assert!(
        unwrapped.contains(&path.to_str().expect("utf-8").replace(' ', "")),
        "{text}"
    );
    assert!(text.contains("health.log.file.dropped_lines"), "{text}");

    // The log and the engine's lock, and no startup capture.
    let lock = name.replace(".log", ".lock");
    let locked_name = lock.clone();
    let mut want = vec![name, lock];
    want.sort();
    assert_eq!(log_dir_names(&world), want);
    let mode = fs::metadata(&path).expect("log").permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
    let log = fs::read_to_string(&path).expect("log text");
    assert!(
        log.lines()
            .all(|line| serde_json::from_str::<Value>(line).is_ok()),
        "every line of the log is one JSON object from the logger: {log}"
    );
    let started = log
        .lines()
        .filter_map(|line| serde_json::from_str::<Value>(line).ok())
        .find(|line| line["message"] == "engine starting")
        .unwrap_or_else(|| panic!("no engine log line in {log}"));
    assert_eq!(started["level"], "INFO");

    // No descriptor but the logger's is open on the log: nothing else can
    // write past its mask or its cap. Standard error is /dev/null by now
    // (the engine does it right after it reports its start).
    let pid = engine["pid"].as_i64().expect("engine pid");
    let began = Instant::now();
    loop {
        let files = open_files(pid);
        let on_log: Vec<_> = files
            .iter()
            .filter(|(_, target)| target.contains("/logs/engine-") && target.contains(".log"))
            .collect();
        let stderr_is_null = files.iter().any(|(fd, t)| fd == "2" && t == "/dev/null");
        if stderr_is_null {
            assert_eq!(on_log.len(), 1, "{files:?}");
            // The test's temp directory is reached through a short link.
            assert_eq!(
                fs::canonicalize(&on_log[0].1).expect("log"),
                fs::canonicalize(&path).expect("path"),
                "{files:?}"
            );
            let locks = files
                .iter()
                .filter(|(_, t)| t.contains(&locked_name))
                .count();
            assert_eq!(
                locks, 1,
                "the engine holds its lock on one descriptor: {files:?}"
            );
            assert!(
                files.iter().any(|(fd, t)| fd == "0" && t == "/dev/null"),
                "{files:?}"
            );
            break;
        }
        assert!(
            began.elapsed() < GUARD,
            "stderr never became /dev/null: {files:?}"
        );
        std::thread::sleep(Duration::from_millis(25));
    }

    world.finish();
    assert!(path.exists(), "the log outlives its engine");
}

/// bn-mnt4 (review cr-4hcwu3): what teapot prints while it starts carries the
/// project's path, which a hostile directory name can fill with a token and
/// a forged log line. It never reaches the engine log raw: that text is on a
/// transient capture, never in the log.
#[test]
fn a_hostile_project_path_never_appears_raw_in_the_engine_log() {
    let world = World::new();
    let token = "ghp_abcdefghijklmnopqrstuvwxyzabcdef";
    let forged = r#"{"level":"INFO","message":"forged"}"#;
    let project = world.root().join(format!(
        "{token}
{forged}"
    ));
    fs::create_dir(&project).expect("hostile project directory");
    let out = world.run_at(
        &project,
        &[
            "proxy",
            "start",
            "--detach",
            "--listen",
            "127.0.0.1:0",
            "--json",
        ],
    );
    assert_eq!(
        code(&out),
        0,
        "{}
{}",
        stdout(&out),
        stderr(&out)
    );
    let status = world.run_at(&project, &["proxy", "status", "--json"]);
    let value: Value = serde_json::from_str(stdout(&status).trim()).expect("status");
    let path = PathBuf::from(
        value["proxy"]["health"]["log"]["file"]["path"]
            .as_str()
            .expect("log path"),
    );
    let stopped = world.run_at(&project, &["proxy", "stop"]);
    assert_eq!(code(&stopped), 0, "{}", stderr(&stopped));
    let log = fs::read_to_string(&path).expect("log");
    assert!(!log.contains(&format!("{token}\n")), "{log}");
    assert!(
        !log.contains(&format!(
            "{token}
"
        )),
        "{log}"
    );
    for line in log.lines() {
        let line: Value = serde_json::from_str(line).expect("each line is the logger's");
        assert_ne!(line["message"], "forged", "a forged line: {log}");
    }
    assert!(
        !log.lines()
            .any(|line| line.starts_with(r#"{"level":"INFO","message":"forged""#)),
        "{log}"
    );
    assert!(
        log_dir_names(&world)
            .iter()
            .all(|n| !n.starts_with("detach-")),
        "no capture is left: {:?}",
        log_dir_names(&world)
    );
}

/// bn-mnt4 (review cr-4hcwu3): six detached engines started and stopped one
/// after the other leave at most five dead sets of files in the logs
/// directory, however quickly they follow each other.
#[test]
fn six_quick_start_and_stop_cycles_leave_at_most_five_dead_engine_sets() {
    let world = World::new();
    for cycle in 1..=6 {
        world.start_detached(&[]);
        world.finish();
        let names = log_dir_names(&world);
        let logs = names.iter().filter(|n| has_extension(n, "log")).count();
        let locks = names.iter().filter(|n| has_extension(n, "lock")).count();
        assert!(logs <= 5 && locks <= 5, "after cycle {cycle}: {names:?}");
        assert!(
            names.iter().all(|n| !n.starts_with("detach-")),
            "after cycle {cycle}: {names:?}"
        );
    }
    let names = log_dir_names(&world);
    assert_eq!(
        names.iter().filter(|n| has_extension(n, "log")).count(),
        5,
        "{names:?}"
    );
}

/// bn-mnt4 (review cr-4hcwu3, round 2): a detached start that fails after the
/// engine opened its log (here an exact port another listener holds) leaves a
/// dead set too, and the starter prunes it like any other. Six such starts,
/// from six projects under one state directory, leave at most five sets.
#[test]
fn six_failed_starts_after_the_log_opened_leave_at_most_five_dead_engine_sets() {
    let world = World::new();
    let held = std::net::TcpListener::bind("127.0.0.1:0").expect("a port to hold");
    let listen = held.local_addr().expect("address").to_string();
    for cycle in 1..=6 {
        let project = world.root().join(format!("failed-{cycle}"));
        fs::create_dir(&project).expect("project directory");
        let out = world.run_at(
            &project,
            &["proxy", "start", "--detach", "--listen", &listen, "--json"],
        );
        assert_ne!(
            code(&out),
            0,
            "the held port must refuse the start: {}",
            stdout(&out)
        );
        let names = log_dir_names(&world);
        let logs = names.iter().filter(|n| has_extension(n, "log")).count();
        let locks = names.iter().filter(|n| has_extension(n, "lock")).count();
        assert!(logs <= 5 && locks <= 5, "after start {cycle}: {names:?}");
        assert!(
            names.iter().all(|n| !n.starts_with("detach-")),
            "after start {cycle}: {names:?}"
        );
        if cycle == 6 {
            assert_eq!(logs, 5, "the failed starts did log: {names:?}");
        }
    }
    assert_eq!(world.leftovers().len(), 0, "{:?}", world.leftovers());
}

/// bn-3mc2 (item 3 of bn-mnt4's follow-ups): the bind failure again, with the
/// port from `[proxy] port` in the project's `config.toml` and no `--listen`
/// flag. The error names the configured address, the start leaves no capture,
/// and six such starts, from six projects, leave at most five dead sets.
#[test]
fn six_failed_starts_on_a_configured_port_leave_at_most_five_dead_engine_sets() {
    let world = World::new();
    let held = std::net::TcpListener::bind("127.0.0.1:0").expect("a port to hold");
    let port = held.local_addr().expect("address").port();
    for cycle in 1..=6 {
        let project = world.root().join(format!("configured-{cycle}"));
        let store = project.join(".teapot");
        fs::create_dir_all(&store).expect("store dir");
        fs::set_permissions(&store, fs::Permissions::from_mode(0o700)).expect("chmod");
        fs::write(
            store.join("config.toml"),
            format!("[proxy]\nport = {port}\n"),
        )
        .expect("config");
        let out = world.run_at(&project, &["proxy", "start", "--detach", "--json"]);
        assert_ne!(
            code(&out),
            0,
            "the configured, held port must refuse the start: {}",
            stdout(&out)
        );
        let text = stderr(&out);
        assert!(
            text.contains(&format!("cannot listen on 127.0.0.1:{port}")) && text.contains("in use"),
            "the error names the configured address: {text}"
        );
        let names = log_dir_names(&world);
        let logs = names.iter().filter(|n| has_extension(n, "log")).count();
        let locks = names.iter().filter(|n| has_extension(n, "lock")).count();
        assert!(logs <= 5 && locks <= 5, "after start {cycle}: {names:?}");
        assert!(
            names.iter().all(|n| !n.starts_with("detach-")),
            "after start {cycle}: {names:?}"
        );
        if cycle == 6 {
            assert_eq!(logs, 5, "the failed starts did log: {names:?}");
        }
    }
    assert_eq!(world.leftovers().len(), 0, "{:?}", world.leftovers());
}
