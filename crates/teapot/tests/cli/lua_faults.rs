//! CLI tests of bn-2f2m (M3, notes/m3-layout.md): the Lua fault cases that
//! need a real process.
//!
//! - bn-3j1u: a `scripts run` job is cancelled when its client goes, by
//!   Ctrl-C (SIGINT to the CLI) or by dying (SIGKILL): the job's loop stops.
//! - bn-1gbx: `t.store` and a SIGKILL of the engine: a value whose write
//!   reached the project's `script_store` table is there after the restart;
//!   one written just before the kill may be lost (documented in
//!   `engine/lua/access.rs`); a clean stop keeps every value.
//!
//! Each test runs its own engine (`proxy start --detach`) with `--project`
//! in a temporary directory and private `HOME` and XDG directories, binds
//! loopback only, and kills only the processes it started. Every wait has
//! a hang guard; nothing asserts a duration.
//!
//! Owner: bn-2f2m.

use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

use serde_json::Value;
use teapot_store::project::ProjectDir;

use crate::exit_codes::{code, stderr, stdout};

const GUARD: Duration = Duration::from_secs(45);

fn wait_for(what: &str, mut done: impl FnMut() -> bool) {
    let began = Instant::now();
    while !done() {
        assert!(began.elapsed() < GUARD, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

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

    fn work(&self, name: &str) -> PathBuf {
        self.root().join("work").join(name)
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_teapot"));
        cmd.arg("--project")
            .arg(self.root().join("p"))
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

    fn json(&self, args: &[&str]) -> (i32, Value) {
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

    /// Starts a detached engine; its pid.
    fn start(&self) -> u32 {
        let (exit, value) = self.json(&["proxy", "start", "--detach", "--listen", "127.0.0.1:0"]);
        assert_eq!(exit, 0, "{value:#}");
        let pid = value["proxy"]["engine"]["pid"].as_u64().expect("pid");
        u32::try_from(pid).expect("pid")
    }

    fn stop(&self) {
        let out = self.run(&["proxy", "stop", "--timeout", "10"]);
        assert_eq!(code(&out), 0, "{}", stderr(&out));
    }

    /// `scripts run <file> -- <args>`'s result.
    fn script(&self, file: &str, args: &[&str]) -> Value {
        let mut all = vec!["scripts", "run", file, "--"];
        all.extend_from_slice(args);
        let (exit, value) = self.json(&all);
        assert_eq!(exit, 0, "{value:#}");
        value["run"]["result"].clone()
    }

    /// What the project's `script_store` table holds for `script`/`key`.
    fn on_disk(&self, script: &str, key: &str) -> Option<String> {
        let conn = teapot_store::open::open_read(&ProjectDir::new(self.root().join("p"))).ok()?;
        teapot_store::script_store::load(&conn)
            .ok()?
            .into_iter()
            .find(|r| r.script == script && r.key == key)
            .map(|r| r.value)
    }
}

impl Drop for World {
    fn drop(&mut self) {
        let _ = self.command(&["proxy", "stop", "--timeout", "10"]).output();
    }
}

fn signal(pid: u32, name: &str) {
    let status = Command::new("kill")
        .args([format!("-{name}"), pid.to_string()])
        .status()
        .expect("kill runs");
    assert!(status.success(), "kill -{name} {pid}");
}

/// Whether this process ignores SIGINT (signal 2: bit 1 of `SigIgn`), as a
/// background job of a shell without job control does. A spawned client
/// inherits that, so a test that sends it SIGINT would wait for nothing.
fn sigint_is_ignored() -> bool {
    fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|status| {
            status
                .lines()
                .find_map(|line| line.strip_prefix("SigIgn:"))
                .and_then(|mask| u64::from_str_radix(mask.trim(), 16).ok())
        })
        .is_some_and(|mask| mask & 0b10 != 0)
}

fn gone(pid: u32) -> bool {
    !Path::new(&format!("/proc/{pid}")).exists()
}

/// A job that never ends on its own: each turn waits on an operation (so
/// no instruction budget ends it) and writes its turn count to `...`.
const SPIN: &str = "local t = require('teapot')
local path = ...
local n = 0
while true do
  pcall(t.flows.list, '')
  n = n + 1
  local f = assert(io.open(path, 'w'))
  f:write(tostring(n))
  f:close()
end
";

fn turns(path: &Path) -> u64 {
    fs::read_to_string(path)
        .ok()
        .and_then(|s| s.trim().parse().ok())
        .unwrap_or(0)
}

/// Waits until the job behind `path` has stopped turning: two reads with a
/// whole `lua eval` round trip through the same check thread between them
/// see the same count (a running job turns many times in that time).
fn wait_stopped(w: &World, path: &Path) -> u64 {
    let mut stable = 0;
    let mut last = turns(path);
    wait_for("the job to stop turning", || {
        let out = w.run(&["lua", "eval", "return 1", "--yes"]);
        assert_eq!(code(&out), 0, "{}", stderr(&out));
        let now = turns(path);
        stable = if now == last { stable + 1 } else { 0 };
        last = now;
        stable >= 3
    });
    last
}

fn spin(w: &World, path: &Path) -> Child {
    let child = w
        .command(&[
            "scripts",
            "run",
            "spin.lua",
            "--",
            path.to_str().expect("utf-8"),
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn scripts run");
    wait_for("the job to turn", || turns(path) >= 5);
    child
}

fn wait_exit(child: &mut Child) -> std::process::ExitStatus {
    let mut status = None;
    wait_for("the client to exit", || {
        status = child.try_wait().expect("try_wait");
        status.is_some()
    });
    status.expect("exited")
}

/// bn-3j1u: `scripts run` cancelled by Ctrl-C, and by its client dying:
/// either way the engine cancels the job (its loop stops turning), and the
/// check thread goes on serving other jobs.
#[test]
fn a_scripts_run_job_ends_when_its_client_is_interrupted_or_killed() {
    let w = World::new();
    fs::write(w.work("spin.lua"), SPIN).expect("write");
    let engine = w.start();

    for (signal_name, file) in [("INT", "turns-int"), ("KILL", "turns-kill")] {
        if signal_name == "INT" && sigint_is_ignored() {
            // A shell gives its background jobs an ignored SIGINT and a
            // child inherits it: the client would never see the signal.
            eprintln!("skipped the SIGINT half: SIGINT is ignored in this process");
            continue;
        }
        let path = w.work(file);
        let mut child = spin(&w, &path);
        // Still running: the job did not end on its own.
        assert!(
            child.try_wait().expect("try_wait").is_none(),
            "{signal_name}"
        );
        signal(child.id(), signal_name);
        let status = wait_exit(&mut child);
        assert!(!status.success(), "{signal_name}: {status:?}");
        let at = wait_stopped(&w, &path);
        assert!(at >= 5, "{signal_name}: {at}");
        // Still stopped after more work on the same thread.
        for _ in 0..3 {
            let out = w.run(&["lua", "eval", "return 2", "--yes"]);
            assert_eq!(code(&out), 0, "{}", stderr(&out));
        }
        assert_eq!(turns(&path), at, "{signal_name}: the job turned again");
    }
    assert!(!gone(engine), "the engine is still running");
    w.stop();
}

/// Sets `v` in its store when given a value; returns what the store holds.
const KV: &str = "local t = require('teapot')
local v = ...
if v then t.store.set('v', v) end
return t.store.get('v')
";

/// bn-1gbx: what `t.store` promises across a SIGKILL of the engine (see
/// `engine/lua/access.rs`): a value is durable once its write reached the
/// `script_store` table (the flusher writes it off the hot path, normally
/// within one store-writer batch); a value set just before the kill may be
/// lost, and then the last written one is what comes back. A clean stop
/// writes everything.
#[test]
fn t_store_keeps_every_written_value_across_a_sigkill_and_every_value_across_a_clean_stop() {
    let w = World::new();
    fs::write(w.work("kv.lua"), KV).expect("write");
    let engine = w.start();
    assert_eq!(w.script("kv.lua", &["one"]), Value::from("one"));
    wait_for("the write to reach the table", || {
        w.on_disk("kv", "v").as_deref() == Some("\"one\"")
    });
    // Set another, then kill at once: it may or may not be written.
    assert_eq!(w.script("kv.lua", &["two"]), Value::from("two"));
    signal(engine, "KILL");
    wait_for("the engine to die", || gone(engine));
    let at_kill = w.on_disk("kv", "v");
    assert!(
        matches!(at_kill.as_deref(), Some("\"one\"" | "\"two\"")),
        "{at_kill:?}"
    );

    // After the restart: exactly what was written.
    let _again = w.start();
    let back = w.script("kv.lua", &[]);
    assert_eq!(
        Some(back.to_string()),
        at_kill,
        "the restarted engine reads what was written before the kill"
    );

    // A clean stop writes what is left.
    assert_eq!(w.script("kv.lua", &["three"]), Value::from("three"));
    w.stop();
    let _third = w.start();
    assert_eq!(w.script("kv.lua", &[]), Value::from("three"));
    w.stop();
}
