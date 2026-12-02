//! Process tests of `teapot doctor` (bn-2sw): the built binary, no engine, a
//! project and a HOME in a temporary directory, so nothing real is read.

use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::os::unix::process::ExitStatusExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use serde_json::Value;

use crate::exit_codes::{code, stderr, stdout};

const IDS: [&str; 14] = [
    "platform",
    "reactor",
    "directories",
    "config",
    "database",
    "ca",
    "engine",
    "socks5",
    "pass",
    "disk",
    "playpen",
    "fds",
    "browser",
    "browser-sandbox",
];

struct World {
    _tmp: tempfile::TempDir,
    home: PathBuf,
}

impl World {
    fn new() -> Self {
        let (tmp, home) = crate::test_support::short_tempdir();
        fs::create_dir(home.join("bin")).expect("bin");
        fs::create_dir(home.join("tmp")).expect("tmp");
        Self { _tmp: tmp, home }
    }

    fn home(&self) -> &Path {
        &self.home
    }

    fn project(&self) -> PathBuf {
        self.home.join("acme")
    }

    /// Runs the binary with a private HOME, an empty PATH directory and no
    /// XDG variables.
    fn run(&self, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_teapot"))
            .args(args)
            .env("HOME", self.home())
            .env("PATH", self.home().join("bin"))
            .env("TMPDIR", self.home().join("tmp"))
            .env_remove("XDG_DATA_HOME")
            .env_remove("XDG_STATE_HOME")
            .env_remove("XDG_RUNTIME_DIR")
            .env_remove("XDG_CACHE_HOME")
            .env_remove("TEAPOT_PASS")
            .env_remove("TEAPOT_FORMAT")
            .env_remove("FORMAT")
            .env("TERM", "xterm")
            .current_dir(self.home())
            .stdin(Stdio::null())
            .output()
            .expect("teapot runs")
    }

    fn init(&self) {
        let project = self.project();
        let out = self.run(&["projects", "init", project.to_str().expect("utf-8")]);
        assert_eq!(code(&out), 0, "{}", stderr(&out));
    }

    fn doctor(&self, extra: &[&str]) -> Output {
        let project = self.project();
        let mut args = vec!["doctor", "--project", project.to_str().expect("utf-8")];
        args.extend_from_slice(extra);
        self.run(&args)
    }
}

fn json(out: &Output) -> Value {
    serde_json::from_str(stdout(out).trim()).unwrap_or_else(|e| panic!("{e}: {}", stdout(out)))
}

fn check<'a>(value: &'a Value, id: &str) -> &'a Value {
    value["checks"]
        .as_array()
        .and_then(|a| a.iter().find(|c| c["id"] == id))
        .unwrap_or_else(|| panic!("no check {id} in {value}"))
}

#[test]
fn json_lists_every_check_with_ok_status_and_detail_and_exits_0() {
    let world = World::new();
    world.init();
    let out = world.doctor(&["--json"]);
    assert_eq!(code(&out), 0, "{}{}", stdout(&out), stderr(&out));
    assert_eq!(stderr(&out), "");
    let value = json(&out);
    let ids: Vec<&str> = value["checks"]
        .as_array()
        .expect("checks")
        .iter()
        .map(|c| c["id"].as_str().expect("id"))
        .collect();
    assert_eq!(ids, IDS);
    for c in value["checks"].as_array().expect("checks") {
        assert!(c["ok"].as_bool().expect("ok"), "{c}");
        assert!(!c["detail"].as_str().expect("detail").is_empty(), "{c}");
        assert!(["ok", "warn"].contains(&c["status"].as_str().expect("status")));
    }
    assert!(value["advice"].is_array(), "{value}");
    // The reactor really is the platform reactor in the binary.
    let reactor = check(&value, "reactor");
    assert_eq!(reactor["status"], "ok", "{reactor}");
}

#[test]
fn text_output_is_one_line_per_check_id_first() {
    let world = World::new();
    world.init();
    let out = world.doctor(&[]);
    assert_eq!(code(&out), 0, "{}{}", stdout(&out), stderr(&out));
    let text = stdout(&out);
    let lines: Vec<&str> = text.lines().collect();
    for id in IDS {
        assert!(
            lines.iter().any(|l| l.starts_with(&format!("{id} "))),
            "no line for {id}:\n{text}"
        );
    }
    assert!(lines.len() >= IDS.len(), "{text}");
}

#[test]
fn a_failed_check_exits_3_and_still_prints_every_result() {
    let world = World::new();
    world.init();
    fs::write(
        world.project().join(".teapot/config.toml"),
        "[proxy]\nworkers = 0\n",
    )
    .expect("config");
    let out = world.doctor(&["--json"]);
    assert_eq!(code(&out), 3, "{}{}", stdout(&out), stderr(&out));
    let value = json(&out);
    assert_eq!(value["checks"].as_array().map(Vec::len), Some(IDS.len()));
    let config = check(&value, "config");
    assert_eq!(config["status"], "fail");
    assert_eq!(config["ok"], false);
    assert!(
        config["detail"]
            .as_str()
            .expect("detail")
            .contains("workers"),
        "{config}"
    );
    assert!(config["fix"].as_str().is_some(), "{config}");
    let advice = value["advice"].as_array().expect("advice");
    assert!(
        advice.iter().any(|a| a["type"] == "gate-failed"),
        "{advice:?}"
    );

    let text = world.doctor(&[]);
    assert_eq!(code(&text), 3);
    assert!(
        stdout(&text)
            .lines()
            .any(|l| l.starts_with("config ") && l.contains("fail")),
        "{}",
        stdout(&text)
    );
}

#[test]
fn a_pass_that_does_not_load_fails_the_run() {
    let world = World::new();
    world.init();
    let pass = world.home().join("bad-pass.toml");
    fs::write(&pass, "format = 1\n").expect("pass");
    fs::set_permissions(&pass, fs::Permissions::from_mode(0o600)).expect("chmod");
    let project = world.project();
    let out = Command::new(env!("CARGO_BIN_EXE_teapot"))
        .args(["doctor", "--json", "--project"])
        .arg(&project)
        .env("HOME", world.home())
        .env("PATH", world.home().join("bin"))
        .env("TEAPOT_PASS", &pass)
        .env_remove("XDG_DATA_HOME")
        .env_remove("XDG_STATE_HOME")
        .env_remove("XDG_RUNTIME_DIR")
        .env_remove("TEAPOT_FORMAT")
        .env_remove("FORMAT")
        .stdin(Stdio::null())
        .output()
        .expect("runs");
    assert_eq!(code(&out), 3, "{}{}", stdout(&out), stderr(&out));
    assert_eq!(check(&json(&out), "pass")["status"], "fail");
}

#[test]
fn playpen_on_path_is_reported_with_its_version() {
    let world = World::new();
    world.init();
    let exe = world.home().join("bin/playpen");
    fs::write(&exe, "#!/bin/sh\necho 'playpen 9.9.9'\n").expect("script");
    fs::set_permissions(&exe, fs::Permissions::from_mode(0o755)).expect("chmod");
    let out = world.doctor(&["--json"]);
    assert_eq!(code(&out), 0, "{}{}", stdout(&out), stderr(&out));
    let playpen = check(&json(&out), "playpen").clone();
    assert_eq!(playpen["status"], "ok", "{playpen}");
    assert!(
        playpen["detail"]
            .as_str()
            .expect("detail")
            .contains("9.9.9")
    );
}

/// Path, kind, mode, size and modification time of everything under `root`.
fn listing(root: &Path) -> BTreeMap<PathBuf, (bool, u32, u64, u128)> {
    let mut out = BTreeMap::new();
    let mut stack = vec![root.to_owned()];
    while let Some(dir) = stack.pop() {
        for entry in fs::read_dir(&dir).expect("read_dir").flatten() {
            let path = entry.path();
            let meta = fs::symlink_metadata(&path).expect("meta");
            let mtime = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map_or(0, |d| d.as_nanos());
            out.insert(
                path.clone(),
                (
                    meta.is_dir(),
                    meta.permissions().mode() & 0o7777,
                    meta.len(),
                    mtime,
                ),
            );
            if meta.is_dir() {
                stack.push(path);
            }
        }
    }
    out
}

#[test]
fn doctor_changes_nothing_on_disk() {
    let world = World::new();
    world.init();
    // A CA, so the CA check has something to read.
    let out = world.run(&["ca", "regenerate", "--yes", "--json"]);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    // Findings that a repairing tool would touch: a loose data directory and
    // a failing config.
    let data = world.home().join(".local/share/teapot");
    fs::set_permissions(&data, fs::Permissions::from_mode(0o755)).expect("chmod");
    fs::write(
        world.project().join(".teapot/config.toml"),
        "[proxy]\nworkers = 0\n",
    )
    .expect("config");

    let before = listing(world.home());
    for extra in [&["--json"][..], &[]] {
        let out = world.doctor(extra);
        assert_eq!(code(&out), 3, "{}{}", stdout(&out), stderr(&out));
    }
    assert_eq!(before, listing(world.home()), "doctor must change nothing");
}

#[test]
fn without_a_project_it_works_and_creates_nothing() {
    let world = World::new();
    let before = listing(world.home());
    let out = world.run(&["doctor", "--json"]);
    assert_eq!(code(&out), 0, "{}{}", stdout(&out), stderr(&out));
    assert_eq!(check(&json(&out), "database")["status"], "ok");
    assert_eq!(before, listing(world.home()));
}

#[test]
fn a_long_runtime_directory_fails_the_socket_path_check_and_text_fits_100_columns() {
    let world = World::new();
    world.init();
    let project = world.project();
    // Over 107 bytes once teapot/<id>/control.sock is added; need not exist.
    let long = world.home().join("r".repeat(110));
    let run = |extra: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_teapot"))
            .arg("doctor")
            .args(extra)
            .arg("--project")
            .arg(&project)
            .env("HOME", world.home())
            .env("PATH", world.home().join("bin"))
            .env("TMPDIR", world.home().join("tmp"))
            .env("XDG_RUNTIME_DIR", &long)
            .env_remove("XDG_DATA_HOME")
            .env_remove("XDG_STATE_HOME")
            .env_remove("TEAPOT_PASS")
            .env_remove("TEAPOT_FORMAT")
            .env_remove("FORMAT")
            .stdin(Stdio::null())
            .output()
            .expect("runs")
    };
    let out = run(&["--json"]);
    assert_eq!(code(&out), 3, "{}{}", stdout(&out), stderr(&out));
    let value = json(&out);
    let dirs = check(&value, "directories");
    assert_eq!(dirs["status"], "fail", "{dirs}");
    assert!(dirs["detail"].as_str().expect("detail").contains("107"));
    assert!(
        dirs["fix"]
            .as_str()
            .expect("fix")
            .contains("XDG_RUNTIME_DIR")
    );

    for format in ["text", "pretty"] {
        let out = run(&["--format", format]);
        assert_eq!(code(&out), 3, "{}{}", stdout(&out), stderr(&out));
        let text = stdout(&out);
        for line in text.lines() {
            assert!(line.chars().count() <= 100, "{format}: {line}");
        }
        assert!(text.contains("XDG_RUNTIME_DIR"), "{text}");
        for id in IDS {
            assert!(
                text.lines().any(|l| l.starts_with(&format!("{id} "))),
                "{id}"
            );
        }
    }
}

/// bn-9lrq: the `--version` helper runs in a group of its own, so the
/// terminal's SIGINT does not reach it. Offline doctor must stop and reap it.
#[test]
fn sigint_stops_a_hung_version_helper_and_its_children() {
    let world = World::new();
    world.init();
    let ids = world.home().join("ids");
    let script = format!(
        "#!/bin/sh\n/bin/sleep 600 &\necho \"$$ $!\" > '{}'\nwait\n",
        ids.display()
    );
    let exe = world.home().join("bin/chromium");
    fs::write(&exe, script).expect("script");
    fs::set_permissions(&exe, fs::Permissions::from_mode(0o755)).expect("chmod");
    let project = world.project();
    let mut child = Command::new(env!("CARGO_BIN_EXE_teapot"))
        .args(["doctor", "--project", project.to_str().expect("utf-8")])
        .env("HOME", world.home())
        .env("PATH", world.home().join("bin"))
        .env("TMPDIR", world.home().join("tmp"))
        .env_remove("XDG_DATA_HOME")
        .env_remove("XDG_STATE_HOME")
        .env_remove("XDG_RUNTIME_DIR")
        .env_remove("XDG_CACHE_HOME")
        .env_remove("TEAPOT_PASS")
        .env("TERM", "xterm")
        .current_dir(world.home())
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("teapot runs");
    let started = std::time::Instant::now();
    while !fs::read_to_string(&ids).is_ok_and(|text| text.split_whitespace().count() == 2) {
        assert!(
            started.elapsed() < std::time::Duration::from_secs(30),
            "no helper started"
        );
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    let pids = fs::read_to_string(&ids).expect("pids");
    let kill = Command::new("kill")
        .args(["-INT", &child.id().to_string()])
        .status()
        .expect("kill");
    assert!(kill.success());
    let sent = std::time::Instant::now();
    let status = loop {
        if let Some(status) = child.try_wait().expect("wait") {
            break status;
        }
        assert!(
            sent.elapsed() < std::time::Duration::from_secs(5),
            "teapot did not stop on SIGINT"
        );
        std::thread::sleep(std::time::Duration::from_millis(20));
    };
    assert_eq!(status.signal(), Some(2), "ends as SIGINT does: {status:?}");
    for pid in pids.split_whitespace() {
        let gone = (0..250).any(|_| {
            let alive = Path::new("/proc").join(pid).exists();
            if alive {
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            !alive
        });
        assert!(gone, "pid {pid} outlived the interrupted doctor");
    }
}
