//! CLI tests of bn-1s43 (M3, notes/m3-layout.md).
//!
//! Scripts trust, untrust and --follow; level 3 off a terminal; the locked
//! engine.
//!
//! bn-2o5i (the first form of `scripts trust|untrust|approvals` and trust by
//! digest): the built binary over projects in a temporary directory with
//! private XDG directories (the approval store is in this test's state
//! directory, never the real home). A project script's top level writes a
//! marker file: nothing of an untrusted script may run, not even that. A
//! user script's top level writes another marker, which shows that the
//! engine loaded its scripts; the engine is then stopped before the project
//! marker is looked for. A person's typed confirmation is given through a
//! pseudo-terminal (`script` from util-linux; skipped where it is missing).
//! Every wait has a hang guard of at least 30 s; nothing asserts a
//! wall-clock duration.

use std::fs;
use std::io::Write as _;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

use serde_json::Value;

use crate::exit_codes::{code, stderr, stdout};

/// Hang guard for one wait.
const GUARD: Duration = Duration::from_secs(45);

struct World {
    tmp: tempfile::TempDir,
    /// The project directory, under `tmp`.
    project: PathBuf,
}

impl World {
    fn new() -> Self {
        let tmp = tempfile::tempdir().expect("tempdir");
        for dir in ["bin", "run", "p", "config/teapot/scripts"] {
            fs::create_dir_all(tmp.path().join(dir)).expect("dir");
        }
        fs::set_permissions(tmp.path().join("run"), fs::Permissions::from_mode(0o700))
            .expect("chmod");
        let project = tmp.path().join("p");
        let w = Self { tmp, project };
        let out = w.run(&["projects", "init"]);
        assert_eq!(code(&out), 0, "{}", stderr(&out));
        fs::create_dir_all(w.scripts()).expect("scripts");
        w
    }

    fn root(&self) -> &Path {
        self.tmp.path()
    }

    fn scripts(&self) -> PathBuf {
        self.project.join(".teapot/scripts")
    }

    fn user_scripts(&self) -> PathBuf {
        self.root().join("config/teapot/scripts")
    }

    fn marker(&self, name: &str) -> PathBuf {
        self.root().join(format!("{name}.ran"))
    }

    fn env(&self, cmd: &mut Command) {
        cmd.env("HOME", self.root())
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
            .env("TERM", "xterm")
            .env("NO_COLOR", "1")
            .current_dir(self.root());
    }

    /// `teapot <args> --project <project>` as this test's user.
    fn command_in(&self, project: &Path, args: &[&str]) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_teapot"));
        cmd.args(args).arg("--project").arg(project);
        self.env(&mut cmd);
        cmd.stdin(Stdio::null());
        cmd
    }

    fn command(&self, args: &[&str]) -> Command {
        self.command_in(&self.project, args)
    }

    fn run(&self, args: &[&str]) -> Output {
        self.command(args).output().expect("teapot runs")
    }

    /// `args --json`, which must exit `want`: the envelope.
    fn json(&self, args: &[&str], want: i32) -> Value {
        self.json_in(&self.project, args, want)
    }

    /// As [`Self::json`], in the project at `project`.
    fn json_in(&self, project: &Path, args: &[&str], want: i32) -> Value {
        let mut all = args.to_vec();
        all.push("--json");
        let out = self
            .command_in(project, &all)
            .output()
            .expect("teapot runs");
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
        let last = text
            .lines()
            .rev()
            .find(|l| l.starts_with('{'))
            .unwrap_or("null");
        serde_json::from_str(last).unwrap_or_else(|e| panic!("{args:?}: not JSON ({e}): {text}"))
    }

    /// A person at a terminal runs `teapot <args>` and types `answer` at its
    /// prompt. `None` where no `script` program gives a pseudo-terminal.
    fn at_terminal(&self, args: &[&str], answer: &str) -> Option<Output> {
        let script = ["/usr/bin/script", "/bin/script"]
            .into_iter()
            .find(|p| Path::new(p).exists())?;
        let mut line = shell_word(env!("CARGO_BIN_EXE_teapot"));
        for a in args.iter().copied().chain(["--project"]) {
            line.push(' ');
            line.push_str(&shell_word(a));
        }
        line.push(' ');
        line.push_str(&shell_word(&self.project.to_string_lossy()));
        let mut cmd = Command::new(script);
        cmd.args(["-qec", &line, "/dev/null"]);
        self.env(&mut cmd);
        let mut child = cmd
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .ok()?;
        child
            .stdin
            .take()
            .expect("stdin")
            .write_all(format!("{answer}\n").as_bytes())
            .expect("answer");
        Some(child.wait_with_output().expect("script ran"))
    }

    fn start(&self) {
        self.start_in(&self.project);
    }

    fn start_in(&self, project: &Path) {
        self.json_in(
            project,
            &["proxy", "start", "--detach", "--listen", "127.0.0.1:0"],
            0,
        );
    }

    fn stop(&self) {
        self.json(&["proxy", "stop"], 0);
    }

    /// Waits until the engine log holds `needle` (hang guard only).
    fn wait_for_log(&self, needle: &str) -> String {
        let logs = self.root().join("state/teapot/logs");
        let began = Instant::now();
        loop {
            let text: String = fs::read_dir(&logs)
                .into_iter()
                .flatten()
                .flatten()
                .filter_map(|e| fs::read_to_string(e.path()).ok())
                .collect();
            if text.contains(needle) {
                return text;
            }
            assert!(
                began.elapsed() < GUARD,
                "the log never said {needle:?}:\n{text}"
            );
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}

impl Drop for World {
    fn drop(&mut self) {
        let _ = self.command(&["proxy", "stop", "--timeout", "10"]).output();
        let copy = self.root().join("copy");
        if copy.exists() {
            let _ = self
                .command_in(&copy, &["proxy", "stop", "--timeout", "10"])
                .output();
        }
    }
}

/// Waits until `path` exists (hang guard only).
fn wait_for(path: &Path) {
    let began = Instant::now();
    while !path.exists() {
        assert!(began.elapsed() < GUARD, "{} never appeared", path.display());
        std::thread::sleep(Duration::from_millis(25));
    }
}

fn shell_word(word: &str) -> String {
    format!("'{}'", word.replace('\'', r"'\''"))
}

/// A script whose top level writes `marker`.
fn marking(marker: &Path) -> String {
    format!(
        "local f = assert(io.open([[{}]], 'w'))\nf:write('ran')\nf:close()\nlocal t = require('teapot')\nt.on('request', function() end)\n",
        marker.display()
    )
}

/// A user script that marks the load: the engine loaded its scripts.
fn mark_loaded(w: &World, name: &str) -> PathBuf {
    let marker = w.marker(name);
    fs::write(
        w.user_scripts().join(format!("{name}.lua")),
        marking(&marker),
    )
    .expect("write");
    marker
}

fn write_project_script(w: &World, name: &str, marker: &Path) {
    fs::write(w.scripts().join(format!("{name}.lua")), marking(marker)).expect("write");
}

#[test]
fn off_a_terminal_trust_is_refused_and_records_nothing_and_dry_run_shows_the_file() {
    let w = World::new();
    write_project_script(&w, "hook", &w.marker("hook"));
    let refused = w.json(&["scripts", "trust", "hook"], 4);
    assert_eq!(
        refused["error"]["reason"], "human-confirmation-required",
        "{refused}"
    );
    // `--yes` does not skip a level 3 command.
    w.json(&["scripts", "trust", "hook", "--yes"], 4);
    let listed = w.json(&["scripts", "approvals"], 0);
    assert_eq!(listed["approvals"], serde_json::json!([]), "{listed}");

    let dry = w.json(&["scripts", "trust", "hook", "--dry-run"], 0);
    let row = &dry["scripts"][0];
    assert_eq!(row["change"], "would-trust", "{dry}");
    assert_eq!(row["state"], "untrusted");
    let digest = row["digest"].as_str().expect("digest");
    assert_eq!(digest.len(), 64);
    assert!(
        row["path"]
            .as_str()
            .is_some_and(|p| p.ends_with("/p/.teapot/scripts/hook.lua")),
        "{row}"
    );
    assert!(
        row["first_lines"][0]
            .as_str()
            .is_some_and(|l| l.starts_with("local f = assert(io.open(")),
        "{row}"
    );
    let next = dry["advice"]
        .as_array()
        .and_then(|a| a.iter().find(|x| x["type"] == "next"))
        .and_then(|x| x["command"].as_str())
        .expect("next");
    assert_eq!(next, format!("teapot scripts trust hook --digest {digest}"));
    // Nothing ran while it was looked at.
    assert!(!w.marker("hook").exists());

    // Unknown and badly named scripts are usage errors.
    w.json(&["scripts", "trust", "nope", "--dry-run"], 1);
    w.json(&["scripts", "trust", "../x", "--dry-run"], 1);
}

#[test]
fn a_copied_project_with_a_hook_starts_an_engine_and_runs_nothing_of_it() {
    let w = World::new();
    let project_marker = w.marker("hook");
    write_project_script(&w, "hook", &project_marker);
    let loaded = mark_loaded(&w, "user-loaded");

    // As cloned: never trusted. The engine loads its scripts (the user's
    // marker appears) and nothing of the project's runs.
    w.start();
    wait_for(&loaded);
    w.stop();
    assert!(!project_marker.exists(), "an untrusted top level ran");

    // A person trusts it at a terminal; the engine then runs it (control:
    // the test can see a project script run).
    let digest = w.json(&["scripts", "trust", "hook", "--dry-run"], 0)["scripts"][0]["digest"]
        .as_str()
        .expect("digest")
        .to_owned();
    let Some(out) = w.at_terminal(
        &["scripts", "trust", "hook", "--digest", &digest],
        "scripts trust",
    ) else {
        eprintln!("skipped: no `script` program for a pseudo-terminal");
        return;
    };
    assert_eq!(code(&out), 0, "{}{}", stdout(&out), stderr(&out));
    let listed = w.json(&["scripts", "approvals"], 0);
    assert_eq!(listed["approvals"][0]["state"], "current", "{listed}");
    assert_eq!(listed["approvals"][0]["digest"], digest.as_str());
    fs::remove_file(&loaded).expect("rm");
    w.start();
    wait_for(&project_marker);
    w.stop();

    // The same project copied to another path, same ID and same bytes:
    // approval does not travel.
    fs::remove_file(&project_marker).expect("rm");
    fs::remove_file(&loaded).expect("rm");
    let copy = w.root().join("copy");
    let status = Command::new("cp")
        .args(["-a"])
        .arg(&w.project)
        .arg(&copy)
        .status()
        .expect("cp");
    assert!(status.success());
    let _ = fs::remove_dir_all(copy.join(".teapot/run"));
    w.start_in(&copy);
    wait_for(&loaded);
    w.json_in(&copy, &["proxy", "stop"], 0);
    assert!(
        !project_marker.exists(),
        "a copy at another path ran untrusted"
    );
    let listed = w.json_in(&copy, &["scripts", "approvals"], 0);
    assert_eq!(listed["approvals"], serde_json::json!([]), "{listed}");
}

#[test]
fn a_one_byte_change_disables_a_running_script_and_untrust_works_while_running() {
    let w = World::new();
    let marker = w.marker("sign");
    write_project_script(&w, "sign", &marker);
    let Some(out) = w.at_terminal(&["scripts", "trust", "sign"], "scripts trust") else {
        eprintln!("skipped: no `script` program for a pseudo-terminal");
        return;
    };
    assert_eq!(code(&out), 0, "{}{}", stdout(&out), stderr(&out));
    w.start();
    wait_for(&marker);
    // One byte changes on disk: the running engine disables it within the
    // watch interval and says so in its log.
    let path = w.scripts().join("sign.lua");
    let text = fs::read_to_string(&path).expect("read");
    fs::write(&path, text.replacen("ran", "RAN", 1)).expect("write");
    let log = w.wait_for_log("a running project script was disabled");
    assert!(log.contains("changed since it was trusted"), "{log}");
    assert!(log.contains("teapot scripts trust sign"), "{log}");
    // The trust no longer matches: the approval is old.
    let listed = w.json(&["scripts", "approvals"], 0);
    assert_eq!(listed["approvals"][0]["state"], "old", "{listed}");
    // Untrust over the socket (it only narrows): nothing left.
    let untrusted = w.json(&["scripts", "untrust", "sign"], 0);
    assert_eq!(
        untrusted["scripts"][0]["change"], "untrusted",
        "{untrusted}"
    );
    let listed = w.json(&["scripts", "approvals"], 0);
    assert_eq!(listed["approvals"], serde_json::json!([]), "{listed}");
    w.stop();
}

#[test]
fn a_locked_engine_refuses_trust_and_allows_untrust() {
    let w = World::new();
    write_project_script(&w, "hook", &w.marker("hook"));
    w.json(
        &[
            "proxy",
            "start",
            "--detach",
            "--listen",
            "127.0.0.1:0",
            "--lock-policy",
        ],
        0,
    );
    let refused = w.json(&["scripts", "trust", "hook", "--dry-run"], 4);
    assert_eq!(refused["error"]["reason"], "policy-locked", "{refused}");
    let untrusted = w.json(&["scripts", "untrust", "hook"], 0);
    assert_eq!(
        untrusted["scripts"][0]["change"], "not-trusted",
        "{untrusted}"
    );
    w.stop();
    assert!(!w.marker("hook").exists());
}

#[test]
fn scripts_run_runs_a_trusted_project_script_and_refuses_it_once_changed() {
    let w = World::new();
    let path = w.scripts().join("sum.lua");
    fs::write(&path, "return 40 + 2\n").expect("write");
    // A user script of the same name: the untrusted project one does not
    // override it, and the list says it would.
    fs::write(
        w.user_scripts().join("sum.lua"),
        "local t = require('teapot')\nt.on('request', function() end)\n",
    )
    .expect("write");
    w.start();
    let listed = w.json(&["scripts", "list"], 0);
    let row = |v: &Value, source: &str| {
        v["scripts"]
            .as_array()
            .expect("rows")
            .iter()
            .find(|r| r["name"] == "sum" && r["source"] == source)
            .cloned()
            .unwrap_or_else(|| panic!("no {source} sum row: {v:#}"))
    };
    let project = row(&listed, "project");
    assert_eq!(project["state"], "untrusted", "{listed:#}");
    assert!(
        project["note"]
            .as_str()
            .is_some_and(|n| n.contains("would override user once trusted")),
        "{listed:#}"
    );
    assert_eq!(project["fix"], "teapot scripts trust sum", "{listed:#}");
    assert_eq!(row(&listed, "user")["state"], "running", "{listed:#}");
    let file = path.to_str().expect("utf-8");
    let refused = w.json(&["scripts", "run", file], 4);
    assert_eq!(
        refused["error"]["reason"], "script-not-trusted",
        "{refused}"
    );

    let Some(out) = w.at_terminal(&["scripts", "trust", "sum"], "scripts trust") else {
        eprintln!("skipped: no `script` program for a pseudo-terminal");
        return;
    };
    assert_eq!(code(&out), 0, "{}{}", stdout(&out), stderr(&out));
    let ran = w.json(&["scripts", "run", file], 0);
    assert_eq!(ran["run"]["result"], 42, "{ran}");

    // One byte changes: the run is refused with the exact fix, and the
    // list says it changed since it was trusted.
    fs::write(&path, "return 40 - 2\n").expect("write");
    let refused = w.json(&["scripts", "run", file], 4);
    assert_eq!(
        refused["error"]["reason"], "script-not-trusted",
        "{refused}"
    );
    assert_eq!(
        refused["error"]["fix"], "teapot scripts trust sum",
        "{refused}"
    );
    assert!(
        refused["error"]["message"]
            .as_str()
            .is_some_and(|m| m.contains("changed since it was trusted")),
        "{refused}"
    );
    w.json(&["scripts", "reload"], 0);
    let listed = w.json(&["scripts", "list"], 0);
    let project = row(&listed, "project");
    assert_eq!(project["state"], "untrusted", "{listed:#}");
    assert!(
        project["note"]
            .as_str()
            .is_some_and(|n| n.starts_with("changed since trusted")),
        "{listed:#}"
    );
    assert_eq!(project["fix"], "teapot scripts trust sum", "{listed:#}");
    w.stop();
}
