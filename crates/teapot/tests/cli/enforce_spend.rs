//! The request allocator from outside (bn-ppz): remaining units in `pass
//! show` and `proxy status --json`, and a real `hallpass::spend` inside
//! playpen.
//!
//! # Remaining units
//!
//! [`remaining_units_are_in_pass_show_and_proxy_status`] runs the built
//! binary with a real engine on loopback and a private HOME and XDG
//! directories; an earlier run's spend is in the ledger before the engine
//! starts. No real playpen.
//!
//! # A real spend inside playpen
//!
//! [`real_playpen_spend_writes_the_ledger_and_the_witness`] is `#[ignore]`d,
//! so an ordinary run reports it as skipped. It needs Linux, unprivileged
//! user and network namespaces (`unshare -Urn`), `ip`, and playpen
//! (`TEAPOT_PLAYPEN` or `PATH`), and fails when any is missing.
//! `just enforce-tests` runs it against the pinned playpen (bn-2g72):
//!
//! ```text
//! host (this test)
//!  └ unshare -Urn --kill-child sh lab.sh        the lab namespace of bn-wzw
//!     │                                          (dummy d0, d1, default route)
//!     └ unshare -U --map-user=UID launcher role  `enforce::launcher`, as
//!        │                                       `teapot proxy start --enforce`
//!        └ playpen run --pass ... -- spend role  inside the sandbox: the
//!                                                engine's production allocator
//!                                                (`hallpass::spend` on the
//!                                                spend thread) reserves 1 unit
//! ```
//!
//! The roles are this binary run again with [`ROLE_ENV`] set and an
//! `--exact` filter for an `#[ignore]`d entry point that does nothing unless
//! the variable names it. `XDG_STATE_HOME` is the run's own `state`
//! directory, inherited through playpen, so the witness lands there and not
//! in the user's own state directory. The test then reads the ledger beside
//! the pass and the witness from outside.

use std::ffi::OsString;
use std::fmt::Write as _;
use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use teapot_api::registry::Failure as _;
use teapot_core::dirs::Env;
use teapot_engine::allocator::spender::{Charge, SpendRequest, StateDir};
use teapot_engine::allocator::{
    Allocator, COUNTER, ChargeLog, Dedicated, DedicatedCharge, Draw, Spender as _, StateDirSpender,
};
use teapot_engine::clock::{SharedClock, SystemClock};
use teapot_engine::enforce::launcher::{self, Choice, Decision, Launch, LaunchSpec, SystemProbe};
use teapot_engine::enforce::shutdown::{ENFORCED_ENV, Enforced};
use teapot_engine::gate::{GateSettings, RelayPolicy};
use teapot_engine::runtime::{self, RuntimeSettings};
use teapot_engine::stop::StopController;
use teapot_store::config::hosts::Hosts;
use teapot_store::project::ProjectDir;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use crate::exit_codes::{code, stderr, stdout};

/// Hang guard for one wait: far above what any step takes.
const GUARD: Duration = Duration::from_secs(60);
/// Set to `lab` in every process a lab run starts.
const ROLE_ENV: &str = "TEAPOT_ENFORCE_SPEND_ROLE";
/// The scratch directory of one lab run.
const DIR_ENV: &str = "TEAPOT_ENFORCE_SPEND_DIR";
/// The pass id of every pass here.
const PASS_ID: &str = "teapot-enforce-spend";

fn stamp(at: OffsetDateTime) -> String {
    at.replace_nanosecond(0)
        .expect("ns")
        .format(&Rfc3339)
        .expect("format")
}

/// A pass valid for the next day with a `requests` ceiling of `total`.
fn write_pass(path: &Path, total: u64) {
    let now = OffsetDateTime::now_utc();
    let text = format!(
        "format = 1\nid = \"{PASS_ID}\"\nname = \"teapot allocator tests\"\n\n[approval]\n\
         owner = \"teapot tests (loopback and lab namespace only)\"\nreference = \"bn-ppz\"\n\
         operator = \"teapot tests\"\nvalid_from = {}\nvalid_until = {}\nrevoked = false\n\n\
         [[destination]]\nlabel = \"origin\"\naddress = \"10.99.1.1\"\nprotocol = \"tcp\"\nports = 8080\n\n\
         [ceilings]\n{COUNTER} = {total}\n",
        stamp(now - time::Duration::hours(1)),
        stamp(now + time::Duration::days(1)),
    );
    fs::write(path, text).expect("pass");
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).expect("chmod");
}

/// The ledger's `requests` tally, read from outside: the sum of `n` over
/// its entries for the counter (one JSON object per line after the header).
fn ledger(pass: &Path) -> Option<u64> {
    let mut name = pass.file_name()?.to_os_string();
    name.push(".ledger");
    let text = fs::read_to_string(pass.with_file_name(name)).ok()?;
    Some(
        text.lines()
            .filter_map(|l| serde_json::from_str::<Value>(l).ok())
            .filter(|e| e["counter"] == COUNTER)
            .filter_map(|e| e["n"].as_u64())
            .sum(),
    )
}

// ---------------------------------------------------- remaining units in status

/// Processes whose command line names `dir`, other than this one.
fn processes_mentioning(dir: &Path) -> Vec<(u32, String)> {
    let needle = dir.to_string_lossy().into_owned();
    let mut found = Vec::new();
    let Ok(entries) = fs::read_dir("/proc") else {
        return found;
    };
    for entry in entries.flatten() {
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|s| s.parse::<u32>().ok())
        else {
            continue;
        };
        if pid == std::process::id() {
            continue;
        }
        let Ok(raw) = fs::read(entry.path().join("cmdline")) else {
            continue;
        };
        let line = String::from_utf8_lossy(&raw).replace('\0', " ");
        if line.contains(&needle) {
            found.push((pid, line));
        }
    }
    found
}

fn kill_processes_mentioning(dir: &Path) {
    for (pid, _) in processes_mentioning(dir) {
        let _ = Command::new("kill")
            .args(["-KILL", &pid.to_string()])
            .status();
    }
}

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

    fn pass(&self) -> PathBuf {
        self.root().join("engagement.pass.toml")
    }

    fn run(&self, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_teapot"))
            .args(args)
            .arg("--project")
            .arg(self.root().join("p"))
            .env("HOME", self.root())
            .env("PATH", self.root().join("bin"))
            .env("XDG_RUNTIME_DIR", self.root().join("run"))
            .env("XDG_DATA_HOME", self.root().join("data"))
            .env("XDG_STATE_HOME", self.root().join("state"))
            .env_remove("XDG_CACHE_HOME")
            .env_remove("TEAPOT_PASS")
            .env_remove("TEAPOT_FORMAT")
            .env_remove("TEAPOT_PLAYPEN")
            .env_remove("TEAPOT_ENFORCED")
            .env_remove("TEAPOT_DETACHED")
            .current_dir(self.root())
            .stdin(Stdio::null())
            .output()
            .expect("teapot runs")
    }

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

    fn requests_ceiling(&self) -> Value {
        let (exit, value) = self.json(&["pass", "show"]);
        assert_eq!(exit, 0, "{value:#}");
        value["pass"]["ceilings"]
            .as_array()
            .and_then(|c| c.iter().find(|c| c["counter"] == COUNTER))
            .cloned()
            .unwrap_or_else(|| panic!("no requests ceiling: {value:#}"))
    }
}

impl Drop for World {
    fn drop(&mut self) {
        let _ = self.run(&["proxy", "stop", "--timeout", "10"]);
        kill_processes_mentioning(self.root());
    }
}

/// Remaining units: the ledger's remainder under the total, before and
/// while an engine runs (which has drawn nothing yet: no command originates
/// requests before bn-2gv).
#[test]
fn remaining_units_are_in_pass_show_and_proxy_status() {
    let w = World::new();
    write_pass(&w.pass(), 50);
    // An earlier run spent 8, with the witness where the engine will look.
    let outcome = StateDirSpender(StateDir::new(w.root().join("state").join("hallpass")))
        .spend(
            &w.pass(),
            &SpendRequest::new(Charge::new(COUNTER, 8)).note("an earlier run"),
            OffsetDateTime::now_utc(),
        )
        .expect("spend");
    assert!(outcome.refusal.is_none(), "{outcome:?}");

    let pass = w.pass().to_string_lossy().into_owned();
    let p = w.root().join("p").to_string_lossy().into_owned();
    let (exit, value) = w.json(&["projects", "init", &p]);
    assert_eq!(exit, 0, "{value:#}");
    let (exit, value) = w.json(&["pass", "attach", &pass]);
    assert_eq!(exit, 0, "{value:#}");
    // Offline: total less spent.
    let ceiling = w.requests_ceiling();
    assert_eq!(ceiling["total"], 50, "{ceiling:#}");
    assert_eq!(ceiling["spent"], 8, "{ceiling:#}");
    assert_eq!(ceiling["left"], 42, "{ceiling:#}");

    let (exit, value) = w.json(&["proxy", "start", "--detach", "--listen", "127.0.0.1:0"]);
    assert_eq!(exit, 0, "{value:#}");
    let (exit, status) = w.json(&["proxy", "status"]);
    assert_eq!(exit, 0, "{status:#}");
    let requests = &status["proxy"]["health"]["requests"];
    assert_eq!(requests["counter"], COUNTER, "{status:#}");
    assert_eq!(requests["total_at_start"], 50, "{requests:#}");
    assert_eq!(requests["spent"], 8, "{requests:#}");
    assert_eq!(requests["in_hand"], 0, "{requests:#}");
    assert_eq!(requests["left"], 42, "{requests:#}");
    // The engine's own answer.
    let ceiling = w.requests_ceiling();
    assert_eq!(ceiling["left"], 42, "{ceiling:#}");
    let (exit, value) = w.json(&["proxy", "stop"]);
    assert_eq!(exit, 0, "{value:#}");
    assert_eq!(ledger(&w.pass()), Some(8), "the engine spent nothing");

    let began = Instant::now();
    while !processes_mentioning(w.root()).is_empty() {
        assert!(
            began.elapsed() < GUARD,
            "{:?}",
            processes_mentioning(w.root())
        );
        std::thread::sleep(Duration::from_millis(25));
    }
}

// ------------------------------------------------- a real spend inside playpen

/// The scratch directory when this process is a role of a lab run.
fn role() -> Option<PathBuf> {
    let dir = (std::env::var_os(ROLE_ENV)? == "lab")
        .then(|| std::env::var_os(DIR_ENV).map(PathBuf::from))
        .flatten()?;
    // A role must not outlive the test that started it (bn-3dwx, bn-2sce).
    teapot_test_support::exit_with_parent();
    Some(dir)
}

/// Writes `text` to `dir/name` through a temporary file.
fn publish(dir: &Path, name: &str, text: &str) {
    let tmp = dir.join(format!(".{name}.tmp"));
    fs::write(&tmp, text).expect("write");
    fs::rename(&tmp, dir.join(name)).expect("rename");
}

fn process_env() -> Env {
    std::env::vars_os().fold(Env::new(), |env, (k, v)| env.with(k, v))
}

fn role_command(exe: &Path, entry: &str, dir: &Path) -> Vec<OsString> {
    vec![
        exe.into(),
        "--exact".into(),
        format!("enforce_spend::{entry}").into(),
        "--ignored".into(),
        "--nocapture".into(),
        "--test-threads=1".into(),
        dir.into(),
    ]
}

/// The launcher, in the lab namespace as the caller's uid: runs the spend
/// role under playpen as `teapot proxy start --enforce` would run the
/// engine, then writes what came of it to `launch.json`.
#[test]
#[ignore = "a role of the enforce spend lab test, run by it"]
fn role_spend_launcher() {
    let Some(dir) = role() else {
        return;
    };
    let env = process_env();
    let probe = SystemProbe::new(env.clone());
    let enforce = Choice {
        flag: Some(true),
        config: None,
    };
    let result = match launcher::decide(enforce, true, &env, &probe) {
        Ok(Decision::Enforce(playpen)) => {
            let project = ProjectDir::new(dir.join("project"));
            let pass = dir.join("pass/lab.pass.toml");
            let exe = std::env::current_exe().expect("exe");
            let command = role_command(&exe, "role_spend", &dir);
            let spec = LaunchSpec {
                project: &project,
                pass: &pass,
                only: &[],
                hosts: &Hosts::default(),
                display: false,
                command: &command,
                env: &env,
            };
            match Launch::prepare(&playpen, &spec).and_then(Launch::run) {
                Ok(f) => json!({"exit": f.exit.code(), "lines": f.lines}),
                Err(e) => json!({"error": e.to_string(), "reason": e.reason()}),
            }
        }
        Ok(other) => json!({"error": format!("not enforced: {other:?}")}),
        Err(e) => json!({"error": e.to_string(), "reason": e.reason()}),
    };
    publish(&dir, "launch.json", &result.to_string());
}

struct RecordCharges(std::sync::Arc<std::sync::Mutex<Vec<DedicatedCharge>>>);

impl ChargeLog for RecordCharges {
    fn charged<'a>(
        &'a self,
        _cx: &'a asupersync::Cx,
        charge: DedicatedCharge,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), String>> + Send + 'a>> {
        self.0.lock().expect("charges").push(charge);
        Box::pin(std::future::ready(Ok(())))
    }
}

/// Inside Playpen, draw one shared block and commit a two-unit batch
/// through the engine's production allocator.
#[test]
#[ignore = "a role of the enforce spend lab test, run by it"]
fn role_spend() {
    let Some(dir) = role() else {
        return;
    };
    let clock: SharedClock = SystemClock::shared();
    let gate = Enforced::inside(&process_env(), Some(&dir.join("pass/lab.pass.toml")))
        .expect("broker")
        .expect("enforced")
        .pass_gate(
            GateSettings {
                relay: RelayPolicy::Block,
                required: false,
            },
            clock.clone(),
        )
        .expect("broker pass");
    let stop = StopController::new(gate.clone(), clock.clone());
    let allocator = Allocator::start(&gate, &stop, &clock);
    let rt = runtime::build(RuntimeSettings::new(1)).expect("runtime");
    let reserved = {
        let allocator = allocator.clone();
        rt.runtime.block_on(async move {
            let cx = asupersync::Cx::current().expect("cx");
            allocator
                .reserve(&cx, Draw::one())
                .await
                .map(|mut units| units.use_one().is_ok())
        })
    };
    let charges = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let batch = rt.runtime.block_on({
        let allocator = allocator.clone();
        let dedicated = Dedicated::new(
            "test-project",
            "real-broker-batch",
            Box::new(RecordCharges(charges.clone())),
        );
        async move {
            let cx = asupersync::Cx::current().expect("cx");
            allocator
                .dedicated_batch(&cx, &dedicated, &[None, None])
                .await
                .map(|mut units| units.use_one().is_ok() && units.use_one().is_ok())
        }
    });
    let result = match (reserved, batch) {
        (Ok(used), Ok(batch)) => json!({
            "ok": used && batch, "status": allocator.status(),
            "batch_sequences": charges.lock().expect("charges").iter().map(|charge| charge.seq).collect::<Vec<_>>(),
        }),
        (Err(error), _) | (_, Err(error)) => {
            json!({"error": error.to_string(), "reason": error.reason()})
        }
    };
    publish(&dir, "spend.json", &result.to_string());
}

fn id_of(flag: &str) -> String {
    let out = Command::new("id").arg(flag).output().expect("id");
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}

fn wait_child(child: &mut Child, dir: &Path) {
    let began = Instant::now();
    while child.try_wait().ok().flatten().is_none() {
        if began.elapsed() > GUARD {
            let _ = child.kill();
            let _ = child.wait();
            kill_processes_mentioning(dir);
            panic!("the lab run did not end\n{}", logs(dir));
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn logs(dir: &Path) -> String {
    let mut out = String::new();
    for name in ["lab.out", "lab.err", "launch.json", "spend.json"] {
        let text = fs::read_to_string(dir.join(name)).unwrap_or_default();
        let _ = writeln!(out, "--- {name}\n{text}");
    }
    out
}

/// A real `hallpass::spend` inside playpen, in the lab namespace of bn-wzw:
/// the ledger beside the pass records the block and the witness under
/// `$XDG_STATE_HOME/hallpass` is written. `just enforce-tests` runs it.
#[test]
#[ignore = "needs a real playpen and user namespaces; run by just enforce-tests"]
fn real_playpen_spend_writes_the_ledger_and_the_witness() {
    let tmp = tempfile::Builder::new()
        .prefix("teapot-spend-")
        .tempdir()
        .expect("tempdir");
    let dir = tmp.path().to_owned();
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).expect("chmod");
    let pass = dir.join("pass/lab.pass.toml");
    fs::create_dir_all(pass.parent().expect("pass directory")).expect("pass directory");
    write_pass(&pass, 50);
    let state = dir.join("state");
    let runtime = dir.join("run");
    fs::create_dir(&runtime).expect("runtime directory");
    fs::set_permissions(&runtime, fs::Permissions::from_mode(0o700)).expect("chmod runtime");
    let exe = std::env::current_exe().expect("exe");
    let launcher = role_command(&exe, "role_spend_launcher", &dir)
        .iter()
        .map(|a| format!("'{}'", a.to_string_lossy().replace('\'', "'\\''")))
        .collect::<Vec<_>>()
        .join(" ");
    let script = format!(
        "set -eu\n\
         ip link set lo up\n\
         ip link add d0 type dummy\nip addr add 10.99.0.1/24 dev d0\nip link set d0 up\n\
         ip link add d1 type dummy\nip addr add 10.99.1.1/32 dev d1\nip link set d1 up\n\
         ip route add default via 10.99.0.254 dev d0 onlink\n\
         {}={} unshare -U --map-user={} --map-group={} {launcher}\n",
        teapot_test_support::PARENT_ENV,
        teapot_test_support::binding("enforce_spend::role_spend_launcher"),
        id_of("-u"),
        id_of("-g"),
    );
    fs::write(dir.join("lab.sh"), script).expect("script");
    let mut child = Command::new("unshare")
        .current_dir(&dir)
        .args(["-Urn", "--kill-child", "sh"])
        .arg(dir.join("lab.sh"))
        .env(ROLE_ENV, "lab")
        .env(DIR_ENV, &dir)
        .env_remove(ENFORCED_ENV)
        // lab.sh binds the role to this test; nothing ambient.
        .env_remove(teapot_test_support::PARENT_ENV)
        .env("XDG_RUNTIME_DIR", &runtime)
        .env("XDG_DATA_HOME", dir.join("data"))
        .env("XDG_STATE_HOME", &state)
        .env("XDG_CONFIG_HOME", dir.join("config"))
        .stdin(Stdio::null())
        .stdout(fs::File::create(dir.join("lab.out")).expect("log"))
        .stderr(fs::File::create(dir.join("lab.err")).expect("log"))
        .spawn()
        .expect("unshare");
    wait_child(&mut child, &dir);
    let read = |name: &str| -> Value {
        fs::read_to_string(dir.join(name))
            .ok()
            .and_then(|t| serde_json::from_str(&t).ok())
            .unwrap_or_else(|| panic!("no {name}\n{}", logs(&dir)))
    };
    let launch = read("launch.json");
    assert!(launch["error"].is_null(), "{launch:#}\n{}", logs(&dir));
    assert_eq!(launch["exit"], 0, "{launch:#}\n{}", logs(&dir));
    let spend = read("spend.json");
    assert_eq!(spend["ok"], true, "{spend:#}\n{}", logs(&dir));
    // One unit asked for; the block is a tenth of 50.
    assert_eq!(spend["status"]["drawn"], 5, "{spend:#}");
    assert_eq!(spend["batch_sequences"], json!([2, 3]), "{spend:#}");
    assert_eq!(spend["status"]["ledger"], 7, "{spend:#}");
    assert_eq!(
        ledger(&pass),
        Some(5),
        "the scalar block in the host ledger"
    );
    let batch = fs::read_to_string(pass.with_file_name("lab.pass.toml.ledger"))
        .expect("host ledger")
        .lines()
        .last()
        .and_then(|line| serde_json::from_str::<Value>(line).ok())
        .expect("last accounting record");
    assert_eq!(batch["event"], "debit-batch", "{batch:#}");
    assert_eq!(
        batch["units"].as_array().expect("batch units").len(),
        2,
        "{batch:#}"
    );
    // hallpass 0.2.0 keeps the witness in one `<pass id>.state`.
    let witness = state.join("hallpass").join(format!("{PASS_ID}.state"));
    assert!(witness.is_file(), "no state file at {}", witness.display());
    let began = Instant::now();
    while !processes_mentioning(&dir).is_empty() {
        assert!(began.elapsed() < GUARD, "{:?}", processes_mentioning(&dir));
        std::thread::sleep(Duration::from_millis(25));
    }
    drop(tmp);
}
