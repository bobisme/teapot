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
use teapot_test_support::pipe::{DRAIN_BOUND, join_within};

use serde_json::Value;

use crate::exit_codes::{code, stderr, stdout};

/// Hang guard for one wait.
pub const GUARD: Duration = Duration::from_secs(45);

pub struct World {
    tmp: tempfile::TempDir,
    /// The project directory, under `tmp`.
    pub project: PathBuf,
}

impl World {
    pub fn new() -> Self {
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

    pub fn root(&self) -> &Path {
        self.tmp.path()
    }

    pub fn scripts(&self) -> PathBuf {
        self.project.join(".teapot/scripts")
    }

    /// bn-20av: `command` as a result prints it here: the working directory
    /// does not lead to the project, so it carries `--project`.
    pub fn printed(&self, command: &str) -> String {
        format!(
            "{command} --project {}",
            crate::test_support::canonical_path(&self.project).display()
        )
    }

    pub fn user_scripts(&self) -> PathBuf {
        self.root().join("config/teapot/scripts")
    }

    pub fn marker(&self, name: &str) -> PathBuf {
        self.root().join(format!("{name}.ran"))
    }

    pub fn env(&self, cmd: &mut Command) {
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
    pub fn command_in(&self, project: &Path, args: &[&str]) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_teapot"));
        cmd.args(args).arg("--project").arg(project);
        self.env(&mut cmd);
        cmd.stdin(Stdio::null());
        cmd
    }

    pub fn command(&self, args: &[&str]) -> Command {
        self.command_in(&self.project, args)
    }

    pub fn run(&self, args: &[&str]) -> Output {
        self.command(args).output().expect("teapot runs")
    }

    /// `args --json`, which must exit `want`: the envelope.
    pub fn json(&self, args: &[&str], want: i32) -> Value {
        self.json_in(&self.project, args, want)
    }

    /// As [`Self::json`], in the project at `project`.
    pub fn json_in(&self, project: &Path, args: &[&str], want: i32) -> Value {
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
    pub fn at_terminal(&self, args: &[&str], answer: &str) -> Option<Output> {
        let script = ["/usr/bin/script", "/bin/script"]
            .into_iter()
            .find(|p| Path::new(p).exists())?;
        let mut line = teapot_api::shell::word(env!("CARGO_BIN_EXE_teapot"));
        for a in args.iter().copied().chain(["--project"]) {
            line.push(' ');
            line.push_str(&teapot_api::shell::word(a));
        }
        line.push(' ');
        line.push_str(&teapot_api::shell::word(&self.project.to_string_lossy()));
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

    /// bn-1s43: as [`Self::at_terminal`], but waits until the terminal
    /// shows `shown` (hang guard only), runs `between`, and only then
    /// types `answer`. Returns everything the terminal showed and the exit
    /// status; `None` without a `script` program.
    pub fn at_terminal_after(
        &self,
        args: &[&str],
        shown: &str,
        between: impl FnOnce(),
        answer: &str,
    ) -> Option<(String, std::process::ExitStatus)> {
        use std::io::Read as _;
        use std::sync::{Arc, Mutex};
        let script = ["/usr/bin/script", "/bin/script"]
            .into_iter()
            .find(|p| Path::new(p).exists())?;
        let mut line = teapot_api::shell::word(env!("CARGO_BIN_EXE_teapot"));
        for a in args.iter().copied().chain(["--project"]) {
            line.push(' ');
            line.push_str(&teapot_api::shell::word(a));
        }
        line.push(' ');
        line.push_str(&teapot_api::shell::word(&self.project.to_string_lossy()));
        let mut cmd = Command::new(script);
        cmd.args(["-qec", &line, "/dev/null"]);
        self.env(&mut cmd);
        let mut child = cmd
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .ok()?;
        let seen = Arc::new(Mutex::new(String::new()));
        let mut out = child.stdout.take().expect("stdout");
        let reader = {
            let seen = Arc::clone(&seen);
            std::thread::spawn(move || {
                let mut buf = [0u8; 4096];
                while let Ok(n) = out.read(&mut buf) {
                    if n == 0 {
                        break;
                    }
                    seen.lock()
                        .expect("lock")
                        .push_str(&String::from_utf8_lossy(&buf[..n]));
                }
            })
        };
        let began = Instant::now();
        while !seen.lock().expect("lock").contains(shown) {
            assert!(
                began.elapsed() < GUARD,
                "the terminal never showed {shown:?}: {}",
                seen.lock().expect("lock")
            );
            std::thread::sleep(Duration::from_millis(25));
        }
        between();
        let mut stdin = child.stdin.take().expect("stdin");
        stdin
            .write_all(format!("{answer}\n").as_bytes())
            .expect("answer");
        drop(stdin);
        let status = child.wait().expect("script ran");
        join_within(reader, DRAIN_BOUND, "the pty reader");
        let text = seen.lock().expect("lock").clone();
        Some((text, status))
    }

    pub fn start(&self) {
        self.start_in(&self.project);
    }

    pub fn start_in(&self, project: &Path) {
        self.json_in(
            project,
            &["proxy", "start", "--detach", "--listen", "127.0.0.1:0"],
            0,
        );
    }

    pub fn stop(&self) {
        self.json(&["proxy", "stop"], 0);
    }

    /// Waits until the engine log holds `needle` (hang guard only).
    pub fn wait_for_log(&self, needle: &str) -> String {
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
pub fn wait_for(path: &Path) {
    let began = Instant::now();
    while !path.exists() {
        assert!(began.elapsed() < GUARD, "{} never appeared", path.display());
        std::thread::sleep(Duration::from_millis(25));
    }
}

/// The advice of `kind` in an envelope.
pub fn advice<'a>(envelope: &'a Value, kind: &str) -> Option<&'a Value> {
    envelope["advice"]
        .as_array()
        .and_then(|a| a.iter().find(|x| x["code"] == kind || x["type"] == kind))
}

/// The `next` command of an envelope.
pub fn next(envelope: &Value) -> String {
    envelope["advice"]
        .as_array()
        .and_then(|a| a.iter().find(|x| x["type"] == "next"))
        .and_then(|x| x["command"].as_str())
        .unwrap_or_default()
        .to_owned()
}

/// One audit row: client, client id, confirmation, reason, arguments.
pub type AuditRow = (String, Option<String>, String, Option<String>, String);

/// The `scripts.trust` rows of the project's audit log: client, client
/// id, confirmation, reason and arguments.
pub fn trust_audit(project: &Path) -> Vec<AuditRow> {
    let dir = teapot_store::project::ProjectDir::new(project);
    let conn = teapot_store::open::open_read(&dir).expect("reader");
    conn.prepare(
        "SELECT client, client_id, confirmation, reason, args FROM events WHERE command = 'scripts.trust' ORDER BY id",
    )
    .expect("prepare")
    .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)))
    .expect("query")
    .collect::<Result<_, _>>()
    .expect("rows")
}

/// A script whose top level writes `marker`.
pub fn marking(marker: &Path) -> String {
    format!(
        "local f = assert(io.open([[{}]], 'w'))\nf:write('ran')\nf:close()\nlocal t = require('teapot')\nt.on('request', function() end)\n",
        marker.display()
    )
}

/// A user script that marks the load: the engine loaded its scripts.
pub fn mark_loaded(w: &World, name: &str) -> PathBuf {
    let marker = w.marker(name);
    fs::write(
        w.user_scripts().join(format!("{name}.lua")),
        marking(&marker),
    )
    .expect("write");
    marker
}

pub fn write_project_script(w: &World, name: &str, marker: &Path) {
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
    assert_eq!(
        next,
        w.printed(&format!("teapot scripts trust hook --digest {digest}"))
    );
    // bn-339l: the digest is not the file's sha256sum, and the preview says so.
    let preview = row["preview"].as_array().expect("preview");
    assert!(
        preview.iter().filter_map(Value::as_str).any(|l| l.contains(
            "covers the script and every module it can require, so it is not the sha256sum of the file"
        )),
        "{row}"
    );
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
fn a_locked_engine_refuses_trust_and_follow_and_allows_untrust_and_a_dry_run() {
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
    // bn-1s43: a dry run records nothing, so a locked engine answers it,
    // says the policy is locked, and suggests no trust.
    let dry = w.json(&["scripts", "trust", "hook", "--dry-run"], 0);
    assert_eq!(dry["scripts"][0]["change"], "would-trust", "{dry}");
    assert!(
        advice(&dry, "policy-locked").is_some(),
        "the dry run says the policy is locked: {dry}"
    );
    assert_eq!(next(&dry), w.printed("teapot proxy stop"), "{dry}");
    let digest = dry["scripts"][0]["digest"]
        .as_str()
        .expect("digest")
        .to_owned();
    // Every form that records or follows is refused over the socket, exit 4.
    for args in [
        vec!["scripts", "trust", "hook"],
        vec!["scripts", "trust", "hook", "--yes"],
        vec!["scripts", "trust", "hook", "--digest", &digest],
        vec![
            "scripts",
            "trust",
            "hook",
            "--changed",
            "--digest",
            &digest,
            "--yes",
        ],
        vec!["scripts", "trust", "hook", "--follow"],
        vec!["scripts", "trust", "hook", "--follow", "--yes"],
    ] {
        let refused = w.json(&args, 4);
        assert_eq!(
            refused["error"]["reason"], "policy-locked",
            "{args:?}: {refused}"
        );
    }
    let untrusted = w.json(&["scripts", "untrust", "hook"], 0);
    assert_eq!(
        untrusted["scripts"][0]["change"], "not-trusted",
        "{untrusted}"
    );
    let status = w.json(&["proxy", "status"], 0);
    assert_eq!(
        status["proxy"]["health"]["scripts_following"],
        serde_json::json!([]),
        "{status}"
    );
    w.stop();
    assert!(!w.marker("hook").exists());
    let listed = w.json(&["scripts", "approvals"], 0);
    assert_eq!(listed["approvals"], serde_json::json!([]), "{listed}");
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
    assert_eq!(
        project["fix"],
        w.printed("teapot scripts trust sum"),
        "{listed:#}"
    );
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
        refused["error"]["fix"],
        w.printed("teapot scripts trust sum"),
        "{refused}"
    );
    assert!(
        refused["error"]["message"]
            .as_str()
            .is_some_and(|m| m.contains("changed since it was trusted")),
        "{refused}"
    );
    // bn-1vri: the engine's trust watcher also sees the changed file, within
    // its watch interval, and disables the running script; a load runs while
    // it does, and `scripts reload` then answers `reload-busy` (the right
    // answer: try again). Which of the two gets there first depends on the
    // machine's load, so wait for the watcher's own log line (hang guard
    // only) and reload after it; the watcher always acts, as the script is
    // running.
    w.wait_for_log("a running project script was disabled");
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
    assert_eq!(
        project["fix"],
        w.printed("teapot scripts trust sum"),
        "{listed:#}"
    );
    w.stop();
}

// ---- bn-1s43: re-trust at level 2, the diff, --follow ------------------------------

/// A script that registers a hook and a command; `tag` changes one line.
pub fn tagged(tag: &str) -> String {
    format!(
        "local t = require('teapot')\nt.on('request', function(flow)\n  flow.request.headers:set('X-Tag', '{tag}')\nend)\nt.command('hook.ping', function() return 1 end)\n"
    )
}

#[test]
fn a_changed_script_is_re_trusted_at_level_two_only_with_its_whole_diff_pinned() {
    let w = World::new();
    let path = w.scripts().join("hook.lua");
    fs::write(&path, tagged("one")).expect("write");
    let digest = first_trust_needs_a_person(&w);

    // A person trusts it once, at a terminal.
    let Some(out) = w.at_terminal(&["scripts", "trust", "hook"], "scripts trust") else {
        eprintln!("skipped: no `script` program for a pseudo-terminal");
        return;
    };
    assert_eq!(code(&out), 0, "{}{}", stdout(&out), stderr(&out));

    // One line changes: the dry run shows the diff of exactly these bytes
    // and the level-2 command pinned to them.
    fs::write(&path, tagged("two")).expect("write");
    let dry = w.json(&["scripts", "trust", "hook", "--dry-run"], 0);
    let row = &dry["scripts"][0];
    assert_eq!(row["state"], "changed", "{dry}");
    assert_eq!(row["level"], 2, "{dry}");
    let diff = &row["diff"];
    assert_eq!(
        (diff["added"].as_u64(), diff["removed"].as_u64()),
        (Some(1), Some(1)),
        "{dry}"
    );
    assert_eq!(diff["complete"], true, "{dry}");
    assert_eq!(
        diff["lines"],
        serde_json::json!([
            "- hook.lua:3:   flow.request.headers:set('X-Tag', 'one')",
            "+ hook.lua:3:   flow.request.headers:set('X-Tag', 'two')",
        ]),
        "{dry}"
    );
    let new_digest = row["digest"].as_str().expect("digest").to_owned();
    assert_eq!(
        next(&dry),
        w.printed(&format!(
            "teapot scripts trust hook --changed --digest {new_digest}"
        ))
    );
    // Off a terminal --changed needs --yes, a pin, and the pin must match.
    let r = w.json(
        &[
            "scripts",
            "trust",
            "hook",
            "--changed",
            "--digest",
            &new_digest,
        ],
        1,
    );
    assert_eq!(r["error"]["reason"], "confirmation-required", "{r}");
    let r = w.json(&["scripts", "trust", "hook", "--changed", "--yes"], 1);
    assert_eq!(r["error"]["reason"], "digest-required", "{r}");
    let r = w.json(
        &[
            "scripts",
            "trust",
            "hook",
            "--changed",
            "--digest",
            &digest,
            "--yes",
        ],
        1,
    );
    assert_eq!(r["error"]["reason"], "digest-changed", "{r}");
    // The plain form stays level 3: --yes does not skip it.
    let r = w.json(&["scripts", "trust", "hook", "--yes"], 4);
    assert_eq!(r["error"]["reason"], "human-confirmation-required", "{r}");
    // The level-2 re-trust an agent can do.
    let done = w.json(
        &[
            "scripts",
            "trust",
            "hook",
            "--changed",
            "--digest",
            &new_digest,
            "--yes",
        ],
        0,
    );
    assert_eq!(done["scripts"][0]["change"], "trusted", "{done}");
    let listed = w.json(&["scripts", "approvals"], 0);
    assert!(
        listed["approvals"]
            .as_array()
            .expect("rows")
            .iter()
            .any(|a| a["digest"] == new_digest.as_str() && a["state"] == "current"),
        "{listed}"
    );

    hostile_or_unkept_changes_need_a_person(&w, &path);

    // Audit: the refusals and the trusts are rows, with the confirmation given.
    let rows = trust_audit(&w.project);
    assert!(
        rows.iter()
            .any(|(_, _, conf, reason, _)| conf == "yes" && reason.is_none()),
        "the level-2 re-trust is audited: {rows:?}"
    );
    assert!(
        rows.iter()
            .any(|(_, _, _, reason, _)| reason.as_deref() == Some("first-trust-needs-a-person")),
        "{rows:?}"
    );
}

/// A never-trusted script: level 3, what it registers is read (not run),
/// and `--changed` refuses it. Returns its digest.
fn first_trust_needs_a_person(w: &World) -> String {
    // Never trusted: level 3, and what it registers is read, not run.
    let dry = w.json(&["scripts", "trust", "hook", "--dry-run"], 0);
    let row = &dry["scripts"][0];
    assert_eq!(row["level"], 3, "{dry}");
    assert_eq!(row["diff"], Value::Null, "{dry}");
    assert_eq!(
        row["registers"],
        serde_json::json!(["line 2: on request", "line 5: command hook.ping"]),
        "{dry}"
    );
    // --changed cannot do a first trust, even pinned and with --yes.
    let digest = row["digest"].as_str().expect("digest").to_owned();
    let refused = w.json(
        &[
            "scripts",
            "trust",
            "hook",
            "--changed",
            "--digest",
            &digest,
            "--yes",
        ],
        4,
    );
    assert_eq!(
        refused["error"]["reason"], "first-trust-needs-a-person",
        "{refused}"
    );
    assert_eq!(
        w.json(&["scripts", "approvals"], 0)["approvals"],
        serde_json::json!([])
    );

    digest
}

/// After a level-2 re-trust: a change that does not show as it is, or one
/// with no kept text of the revision before, needs the level-3 form.
fn hostile_or_unkept_changes_need_a_person(w: &World, path: &Path) {
    // A change with a right-to-left override: escaped, not complete, so
    // level 3 and --changed refused.
    fs::write(path, format!("{}-- \u{202e}evil\n", tagged("two"))).expect("write");
    let dry = w.json(&["scripts", "trust", "hook", "--dry-run"], 0);
    let row = &dry["scripts"][0];
    assert_eq!(row["level"], 3, "{dry}");
    assert_eq!(row["diff"]["complete"], false, "{dry}");
    let shown = row["diff"]["lines"].to_string();
    assert!(
        !shown.contains('\u{202e}') && shown.contains("202e"),
        "{shown}"
    );
    let hostile = row["digest"].as_str().expect("digest").to_owned();
    let r = w.json(
        &[
            "scripts",
            "trust",
            "hook",
            "--changed",
            "--digest",
            &hostile,
            "--yes",
        ],
        4,
    );
    assert_eq!(r["error"]["reason"], "re-trust-needs-a-person", "{r}");

    // With the kept text gone there is no diff: level 3 again.
    fs::write(path, tagged("three")).expect("write");
    fs::remove_dir_all(w.root().join("state/teapot/trusted-texts"))
        .or_else(|_| fs::remove_dir_all(w.root().join("state/trusted-texts")))
        .expect("the kept texts are in the user's state directory");
    let dry = w.json(&["scripts", "trust", "hook", "--dry-run"], 0);
    assert_eq!(dry["scripts"][0]["level"], 3, "{dry}");
    assert_eq!(dry["scripts"][0]["diff"], Value::Null, "{dry}");
    assert!(
        !w.project
            .join(".teapot")
            .read_dir()
            .expect("ls")
            .flatten()
            .any(|e| { e.file_name().to_string_lossy().contains("trusted") }),
        "nothing of the trust is kept in the project"
    );
}

#[test]
fn follow_loads_each_saved_change_until_the_engine_stops_and_only_by_a_person() {
    let w = World::new();
    let path = w.scripts().join("hook.lua");
    let first = w.marker("first");
    let second = w.marker("second");
    fs::write(&path, marking(&first)).expect("write");
    let Some(out) = w.at_terminal(&["scripts", "trust", "hook"], "scripts trust") else {
        eprintln!("skipped: no `script` program for a pseudo-terminal");
        return;
    };
    assert_eq!(code(&out), 0, "{}{}", stdout(&out), stderr(&out));
    let loaded = mark_loaded(&w, "user-loaded");
    w.start();
    wait_for(&first);
    // An agent cannot start following: level 3 off a terminal.
    let refused = w.json(&["scripts", "trust", "hook", "--follow", "--yes"], 4);
    assert_eq!(
        refused["error"]["reason"], "human-confirmation-required",
        "{refused}"
    );
    let Some(out) = w.at_terminal(&["scripts", "trust", "hook", "--follow"], "scripts trust")
    else {
        return;
    };
    assert_eq!(code(&out), 0, "{}{}", stdout(&out), stderr(&out));
    let status = w.json(&["proxy", "status"], 0);
    assert_eq!(
        status["proxy"]["health"]["scripts_following"],
        serde_json::json!(["hook"]),
        "{status}"
    );

    // A saved change is loaded within the watch interval (the new top
    // level runs) and the script is listed as followed.
    fs::write(&path, marking(&second)).expect("write");
    wait_for(&second);
    let listed = w.json(&["scripts", "list"], 0);
    let row = listed["scripts"]
        .as_array()
        .expect("rows")
        .iter()
        .find(|r| r["name"] == "hook" && r["source"] == "project")
        .cloned()
        .expect("hook row");
    assert_eq!(row["state"], "running", "{listed:#}");
    assert!(
        row["note"].as_str().is_some_and(|n| n.contains("followed")),
        "{listed:#}"
    );
    // Nothing was stored: the approval of the saved revision is not there.
    let approvals = w.json(&["scripts", "approvals"], 0);
    assert_eq!(approvals["approvals"][0]["state"], "old", "{approvals}");
    w.stop();

    // After a restart the changed file is untrusted again.
    fs::remove_file(&second).expect("rm");
    fs::remove_file(&loaded).expect("rm");
    w.start();
    wait_for(&loaded);
    let listed = w.json(&["scripts", "list"], 0);
    let row = listed["scripts"]
        .as_array()
        .expect("rows")
        .iter()
        .find(|r| r["name"] == "hook" && r["source"] == "project")
        .cloned()
        .expect("hook row");
    assert_eq!(row["state"], "untrusted", "{listed:#}");
    assert!(
        row["note"]
            .as_str()
            .is_some_and(|n| n.starts_with("changed since trusted")),
        "{listed:#}"
    );
    let status = w.json(&["proxy", "status"], 0);
    assert_eq!(
        status["proxy"]["health"]["scripts_following"],
        serde_json::json!([]),
        "{status}"
    );
    w.stop();
    assert!(
        !second.exists(),
        "the followed revision ran after the restart"
    );

    // Audit: the person's --follow (typed), and the engine's load of the
    // saved change with its digest.
    let rows = trust_audit(&w.project);
    assert!(
        rows.iter().any(|(client, _, conf, _, args)| client == "cli"
            && conf == "typed"
            && args.contains("\"follow\":true")),
        "{rows:?}"
    );
    assert!(
        rows.iter()
            .any(|(client, id, _, reason, args)| client == "engine"
                && id.as_deref() == Some("follow")
                && reason.as_deref() == Some("followed-change")
                && args.contains("hook")),
        "{rows:?}"
    );
}

#[test]
fn follow_needs_a_running_engine() {
    let w = World::new();
    write_project_script(&w, "hook", &w.marker("hook"));
    let Some(out) = w.at_terminal(&["scripts", "trust", "hook", "--follow"], "scripts trust")
    else {
        eprintln!("skipped: no `script` program for a pseudo-terminal");
        return;
    };
    assert_eq!(code(&out), 2, "{}{}", stdout(&out), stderr(&out));
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("engine-not-running")
            || stderr(&out).contains("engine")
            || stdout(&out).contains("engine"),
        "{}{}",
        stdout(&out),
        stderr(&out)
    );
    let listed = w.json(&["scripts", "approvals"], 0);
    assert_eq!(listed["approvals"], serde_json::json!([]), "{listed}");
}

/// The prompt of a level-3 `scripts trust`.
pub const PHRASE: &str = "Type 'scripts trust' to confirm";

#[test]
fn at_a_terminal_the_look_comes_before_the_phrase_and_pins_what_it_showed() {
    let w = World::new();
    let path = w.scripts().join("hook.lua");
    fs::write(&path, tagged("one")).expect("write");
    let Some((text, status)) = w.at_terminal_after(
        &["scripts", "trust", "hook"],
        PHRASE,
        || {},
        "scripts trust",
    ) else {
        eprintln!("skipped: no `script` program for a pseudo-terminal");
        return;
    };
    assert!(status.success(), "{text}");
    let prompt_at = text.find(PHRASE).expect("prompt");
    let digest = w.json(&["scripts", "trust", "hook", "--dry-run"], 0)["scripts"][0]["digest"]
        .as_str()
        .expect("digest")
        .to_owned();
    for shown in [
        "project script hook: ",
        digest.as_str(),
        "registers (read from the source, not run): line 2: on request; line 5: command hook.ping",
        "never trusted here. First lines:",
        "flow.request.headers:set('X-Tag', 'one')",
    ] {
        let at = text
            .find(shown)
            .unwrap_or_else(|| panic!("{shown:?} not shown: {text}"));
        assert!(at < prompt_at, "{shown:?} came after the prompt: {text}");
    }
    let listed = w.json(&["scripts", "approvals"], 0);
    assert_eq!(
        listed["approvals"][0]["digest"],
        digest.as_str(),
        "{listed}"
    );

    // A re-trust at a terminal shows the diff first.
    fs::write(&path, tagged("two")).expect("write");
    let (text, status) = w
        .at_terminal_after(
            &["scripts", "trust", "hook"],
            PHRASE,
            || {},
            "scripts trust",
        )
        .expect("script");
    assert!(status.success(), "{text}");
    let diff_at = text
        .find("+ hook.lua:3:   flow.request.headers:set('X-Tag', 'two')")
        .unwrap_or_else(|| panic!("no diff: {text}"));
    assert!(diff_at < text.find(PHRASE).expect("prompt"), "{text}");
}

#[test]
fn a_file_swapped_after_the_look_and_before_the_phrase_is_refused() {
    let w = World::new();
    let path = w.scripts().join("hook.lua");
    fs::write(&path, tagged("seen")).expect("write");
    let swap = || fs::write(&path, tagged("swapped")).expect("swap");
    let Some((text, status)) =
        w.at_terminal_after(&["scripts", "trust", "hook"], PHRASE, swap, "scripts trust")
    else {
        eprintln!("skipped: no `script` program for a pseudo-terminal");
        return;
    };
    assert!(!status.success(), "{text}");
    assert!(
        text.contains("X-Tag', 'seen'"),
        "the look showed the first bytes: {text}"
    );
    assert!(text.contains("changed since you looked"), "{text}");
    let listed = w.json(&["scripts", "approvals"], 0);
    assert_eq!(listed["approvals"], serde_json::json!([]), "{listed}");

    // The same for --follow on a running engine: it shows what will be
    // followed and for how long, then refuses a swapped file.
    let loaded = mark_loaded(&w, "user-loaded");
    w.start();
    wait_for(&loaded);
    let swap_back = || fs::write(&path, tagged("again")).expect("swap");
    let (text, status) = w
        .at_terminal_after(
            &["scripts", "trust", "hook", "--follow"],
            PHRASE,
            swap_back,
            "scripts trust",
        )
        .expect("script");
    assert!(!status.success(), "{text}");
    let follow_at = text
        .find("will be trusted and loaded by the running engine until it stops")
        .unwrap_or_else(|| panic!("follow not explained: {text}"));
    assert!(follow_at < text.find(PHRASE).expect("prompt"), "{text}");
    let status = w.json(&["proxy", "status"], 0);
    assert_eq!(
        status["proxy"]["health"]["scripts_following"],
        serde_json::json!([]),
        "nothing is followed: {status}"
    );
    w.stop();
}
