//! `--enforce` integration in an unprivileged lab namespace (bn-wzw), against
//! a real playpen. `#[ignore]`d; `just enforce-tests` runs them (bn-2g72).
//!
//! Each test runs one enforced engine for real, as spike 5 did
//! (`spikes/s5/lab.sh`, `lab-inner.sh`), and reaches nothing outside the
//! machine:
//!
//! ```text
//! host (this test)
//!  └ unshare -Urn --kill-child sh lab.sh       a private network namespace:
//!     │                                        dummy d0 10.99.0.1/24 (default
//!     │                                        route), dummy d1 10.99.1.1/32
//!     ├ origin role (10.99.1.1:8080)           the destination, on the second
//!     │                                        interface: pasta copies every
//!     │                                        address of d0 into the sandbox
//!     └ unshare -U --map-user=UID launcher role   uid UID again (playpen
//!        │                                        refuses root)
//!        └ playpen run --pass ... --expose ... -- engine role
//!                                              teapot's engine inside the sandbox
//! ```
//!
//! The roles are this test binary run again with [`ROLE_ENV`] set and an
//! `--exact` filter for an `#[ignore]`d entry point, which does nothing
//! unless the variable names it. The launcher role uses
//! `teapot_engine::enforce::launcher` as `teapot proxy start` does; the
//! engine role runs `teapot_engine::engine::run` with `Enforced::inside`.
//! The roles keep the real playpen's `--only` and drop-list checks here;
//! `teapot proxy start` itself, under a fake playpen, is tested in
//! `tests/cli/proxy.rs`.
//!
//! The pass lists two destinations, `origin` (10.99.1.1:8080) and `stray`
//! (10.99.1.2:8080); playpen is started with `--only origin`, so the stray
//! test's connect is one teapot's gate would allow and the sandbox refuses:
//! the case `egress-blocked` exists for.
//!
//! The tests are named `real_playpen_*` and ignored, so an ordinary run
//! (`just check`, CI) reports them as skipped, never as passed. Run on
//! purpose, a test FAILS when the lab cannot run here: not Linux, no
//! `XDG_RUNTIME_DIR`, no `unshare` or `ip`, unprivileged user namespaces
//! refused, playpen not found (`TEAPOT_PLAYPEN` or `PATH`), too old, or
//! `playpen doctor` failing. bn-2g72: they used to print a skip and pass, so a
//! machine without playpen reported green having tested nothing.
//!
//! Every wait has a hang guard of at least 30 s; no test asserts a wall-clock
//! duration. Each test ends by checking that no process it started is left.

use std::ffi::OsString;
use std::fmt::Write as _;
use std::io::{Read as _, Write as _};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::unix::fs::{FileTypeExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use teapot_api::registry::{ClientKind, CollectItems, Confirmation, Exit, Failure as _};
use teapot_api::socket::dir::{ProjectKey, SocketPaths};
use teapot_api::socket::discovery::{Discovered, DiscoveryConfig, LockHolder, discover};
use teapot_core::dirs::Env;
use teapot_engine::enforce::launcher::{
    self, Choice, Decision, Launch, LaunchSpec, Playpen, SystemProbe,
};
use teapot_engine::enforce::report;
use teapot_engine::enforce::shutdown::{ENFORCED_ENV, Enforced, window_end_exit};
use teapot_engine::engine::{self, EngineOptions};
use teapot_engine::upstream::egress::{EGRESS_BLOCKED, Egress, classify_io};
use teapot_store::config::hosts::Hosts;
use teapot_store::lock::EngineLock;
use teapot_store::project::ProjectDir;
use teapot_store::verify::{VerifyOptions, verify};
use teapot_test_support::procs;
use teapot_test_support::sock::{bounded, bounded_within};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

/// Set to `lab` in every process a lab run starts.
const ROLE_ENV: &str = "TEAPOT_ENFORCE_TEST_ROLE";
/// The scratch directory of one lab run.
const DIR_ENV: &str = "TEAPOT_ENFORCE_TEST_DIR";
/// What the engine role does once started.
const SCENARIO_ENV: &str = "TEAPOT_ENFORCE_TEST_SCENARIO";

const ORIGIN: &str = "10.99.1.1:8080";
const STRAY: &str = "10.99.1.2:8080";

/// Hang guard for one lab run (start, scenario, stop): far above the few
/// seconds it takes, so a slow machine never trips it.
const RUN_GUARD: Duration = Duration::from_secs(90);
/// Hang guard for one file to appear.
const STEP_GUARD: Duration = Duration::from_secs(45);

// ---------------------------------------------------------------- the roles

/// The scratch directory when this process is a role of a lab run. The
/// `--exact` filter picks the role; [`ROLE_ENV`] (inherited through playpen,
/// which keeps the environment) only says "a lab run started this".
fn role() -> Option<PathBuf> {
    let dir = (std::env::var_os(ROLE_ENV)? == "lab")
        .then(|| std::env::var_os(DIR_ENV).map(PathBuf::from))
        .flatten()?;
    // A role must not outlive the test that started it (bn-3dwx, bn-2sce).
    teapot_test_support::exit_with_parent();
    Some(dir)
}

/// Writes `text` to `dir/name` through a temporary file, so a reader never
/// sees half of it.
fn publish(dir: &Path, name: &str, text: &str) {
    let tmp = dir.join(format!(".{name}.tmp"));
    std::fs::write(&tmp, text).expect("write");
    std::fs::rename(&tmp, dir.join(name)).expect("rename");
}

/// The destination: a one-line HTTP server on 10.99.1.1:8080 in the lab
/// namespace. Runs until the lab script kills it.
#[test]
#[ignore = "a role of the enforce lab tests, run by them"]
fn role_origin() {
    let Some(dir) = role() else {
        return; // skip-guard: a role: runs only when its test sets its variable
    };
    let listener = TcpListener::bind(ORIGIN).expect("bind the origin");
    publish(&dir, "origin.ready", "");
    for conn in listener.incoming() {
        let Ok(conn) = conn else { continue };
        let mut conn = bounded(conn);
        let mut head = Vec::new();
        let mut buf = [0_u8; 1024];
        while !head.windows(4).any(|w| w == b"\r\n\r\n") && head.len() < 16 * 1024 {
            match conn.read(&mut buf) {
                Ok(0) | Err(_) => break, // skip-guard: the request head is read whole
                Ok(n) => head.extend_from_slice(&buf[..n]),
            }
        }
        let _ = conn
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\nConnection: close\r\n\r\norigin");
    }
}

/// The launcher, in the lab namespace as the caller's uid: prepares and runs
/// the enforced engine through `enforce::launcher`, then writes what came of
/// it to `result.json`.
#[test]
#[ignore = "a role of the enforce lab tests, run by them"]
fn role_launcher() {
    let Some(dir) = role() else {
        return; // skip-guard: a role: runs only when its test sets its variable
    };
    publish(&dir, "launcher.pid", &std::process::id().to_string());
    let env = process_env();
    let probe = SystemProbe::new(env.clone());
    let result = match launcher::decide(
        Choice {
            flag: Some(true),
            config: None,
        },
        true,
        &env,
        &probe,
    ) {
        Ok(Decision::Enforce(playpen)) => launch(&dir, &env, &playpen),
        Ok(other) => json!({"error": format!("not enforced: {other:?}")}),
        Err(e) => json!({"error": e.to_string(), "reason": e.reason()}),
    };
    publish(&dir, "result.json", &result.to_string());
}

fn launch(dir: &Path, env: &Env, playpen: &Playpen) -> Value {
    let project = ProjectDir::new(dir.join("project"));
    let pass = dir.join("pass/lab.pass.toml");
    let hosts = Hosts::try_from_pins([("origin.lab.test", vec!["10.99.1.1".parse().expect("ip")])])
        .expect("hosts");
    let exe = std::env::current_exe().expect("exe");
    let command = role_command(&exe, "role_engine", dir);
    let only = ["origin".to_owned()];
    let spec = LaunchSpec {
        project: &project,
        pass: &pass,
        only: &only,
        hosts: &hosts,
        display: false,
        command: &command,
        env,
    };
    let launch = match Launch::prepare(playpen, &spec) {
        Ok(l) => l,
        Err(e) => return json!({"error": e.to_string(), "reason": e.reason()}),
    };
    let socket_dir = launch.socket_dir().to_owned();
    match launch.run() {
        Ok(f) => json!({
            "exit": f.exit.code(),
            "reason": f.reason,
            "stop_reason": f.stop_reason,
            "lines": f.lines,
            "drops": f.report.drops(),
            "stopped_by_pass": f.report.stopped_by_pass,
            "stopped_by_until": f.report.stopped_by_until,
            "exit_code": f.report.exit_code,
            "signal": f.report.signal,
            "socket_dir": socket_dir,
        }),
        Err(e) => json!({
            "error": e.to_string(),
            "reason": e.reason(),
            "exit": e.class().exit().code(),
            "socket_dir": socket_dir,
        }),
    }
}

/// The engine, inside playpen.
#[test]
#[ignore = "a role of the enforce lab tests, run by them"]
fn role_engine() {
    let Some(dir) = role() else {
        return; // skip-guard: a role: runs only when its test sets its variable
    };
    let scenario = std::env::var(SCENARIO_ENV).unwrap_or_default();
    let env = process_env();
    let pass = dir.join("pass/lab.pass.toml");
    let enforced = Enforced::inside(&env, Some(&pass))
        .expect("enforced")
        .expect("marker set");
    let mut options = EngineOptions::new(ProjectDir::new(dir.join("project")), env);
    options.log = None;
    options.enforced = Some(enforced);
    options.policy.pass = Some(pass);
    options.policy.enforce = true;
    let probe_dir = dir.clone();
    let stopped = engine::run(options, move |started| {
        publish(
            &probe_dir,
            "engine.ready",
            &json!({
                "socket": started.control_socket,
                "listener": started.listener,
                "pid": std::process::id(),
            })
            .to_string(),
        );
        let listener = started.listener;
        let dir = probe_dir.clone();
        std::thread::spawn(move || probe(&dir, &scenario, listener));
    });
    let (text, exit) = match stopped {
        Ok(s) => (
            json!({"self_stop": s.self_stop, "capture_error": s.capture_error}),
            if s.store_gone.is_some() {
                Exit::System
            } else {
                window_end_exit(s.self_stop.as_ref()).unwrap_or(Exit::Success)
            },
        ),
        Err(e) => (json!({"error": e.to_string()}), Exit::System),
    };
    publish(&dir, "engine.stopped", &text.to_string());
    // As `proxy start` will: 4 after the window-end self-stop.
    std::process::exit(i32::from(exit.code())); // skip-guard: the role's exit status is its result
}

/// What the engine role does from inside once its engine runs.
fn probe(dir: &Path, scenario: &str, listener: SocketAddr) {
    match scenario {
        // A request through teapot's own listener to the listed origin.
        "clean" => {
            let answer = (|| -> std::io::Result<String> {
                let mut conn = bounded_within(TcpStream::connect(listener)?, STEP_GUARD);
                write!(
                    conn,
                    "GET http://{ORIGIN}/ HTTP/1.1\r\nHost: {ORIGIN}\r\nConnection: close\r\n\r\n"
                )?;
                let mut out = String::new();
                conn.read_to_string(&mut out)?;
                Ok(out)
            })()
            .unwrap_or_else(|e| format!("error: {e}"));
            publish(dir, "probe.txt", &answer);
        }
        // A connect the pass allows and the sandbox (`--only origin`) does
        // not, classified by teapot's own rule.
        "stray" => {
            let addr: SocketAddr = STRAY.parse().expect("addr");
            let text = match TcpStream::connect_timeout(&addr, STEP_GUARD) {
                Ok(_) => "connected".to_owned(),
                Err(e) => match classify_io(&e, true) {
                    Egress::Blocked => format!("{EGRESS_BLOCKED}: {e}"),
                    other => format!("{other:?}: {e}"),
                },
            };
            publish(dir, "probe.txt", &text);
        }
        // The engine dies without its shutdown.
        "crash" => std::process::abort(),
        _ => {}
    }
}

/// This process's environment as the engine's [`Env`].
fn process_env() -> Env {
    std::env::vars_os().fold(Env::new(), |env, (k, v)| env.with(k, v))
}

/// The command line that runs `entry` of this binary in `dir`'s run. The
/// trailing `dir` is a second test filter that matches nothing; it puts the
/// scratch path in the command line so the leak check finds the process.
fn role_command(exe: &Path, entry: &str, dir: &Path) -> Vec<OsString> {
    vec![
        exe.into(),
        "--exact".into(),
        format!("enforce::{entry}").into(),
        "--ignored".into(),
        "--nocapture".into(),
        "--test-threads=1".into(),
        dir.into(),
    ]
}

// ------------------------------------------------------------- the harness

/// Why the lab cannot run here, or `None` when it can.
fn unavailable() -> Option<&'static str> {
    static WHY: OnceLock<Option<String>> = OnceLock::new();
    WHY.get_or_init(|| {
        if !cfg!(target_os = "linux") {
            return Some("not Linux".to_owned());
        }
        // skip-guard: the enforce lab fails, never skips, without it (require_lab)
        if std::env::var_os("XDG_RUNTIME_DIR").is_none_or(|d| !Path::new(&d).is_dir()) {
            return Some("XDG_RUNTIME_DIR is not set to a directory".to_owned());
        }
        for tool in ["unshare", "ip", "sh"] {
            if launcher::find_program(tool.as_ref(), std::env::var_os("PATH").as_deref()).is_none()
            {
                return Some(format!("{tool} is not in PATH"));
            }
        }
        let userns = Command::new("unshare")
            .args(["-Urn", "true"])
            .stderr(Stdio::null())
            .status();
        if !userns.is_ok_and(|s| s.success()) {
            return Some(
                "unprivileged user and network namespaces are refused (unshare -Urn)".to_owned(),
            );
        }
        let env = process_env();
        let enforce = Choice {
            flag: Some(true),
            config: None,
        };
        match launcher::decide(enforce, true, &env, &SystemProbe::new(env.clone())) {
            Ok(Decision::Enforce(p)) => {
                eprintln!(
                    "enforce lab: playpen {} at {}",
                    p.version,
                    p.program.display()
                );
                None
            }
            Ok(other) => Some(format!("{other:?}")),
            Err(e) => Some(format!(
                "{e} (fix: {})",
                e.fix().map_or_else(String::new, |f| f.to_string())
            )),
        }
    })
    .as_deref()
}

/// Fails the test when the lab cannot run here (bn-2g72): these tests are
/// ignored, so reaching one means it was asked for, and a run that tested
/// nothing must not pass.
fn require_lab() {
    if let Some(why) = unavailable() {
        panic!(
            "the enforce lab cannot run here: {why}. `just enforce-tests` builds the pinned \
             playpen and checks the machine first (docs/limits.md)"
        );
    }
}

/// One lab run's scratch directory and processes.
struct Lab {
    dir: PathBuf,
    child: Child,
}

fn stamp(at: OffsetDateTime) -> String {
    at.replace_nanosecond(0)
        .expect("ns")
        .format(&Rfc3339)
        .expect("format")
}

fn write_pass(dir: &Path, valid_until: OffsetDateTime, revoked: bool) {
    let now = OffsetDateTime::now_utc();
    let mut text = format!(
        "format = 1\nid = \"teapot-enforce-lab\"\nname = \"teapot enforce lab\"\n\n[approval]\n\
         owner = \"teapot tests (lab namespace only)\"\nreference = \"bn-wzw\"\n\
         operator = \"teapot tests\"\nvalid_from = {}\nvalid_until = {}\nrevoked = {revoked}\n",
        stamp(now - time::Duration::hours(1)),
        stamp(valid_until),
    );
    if revoked {
        text.push_str("revoked_reason = \"bn-wzw revocation test\"\n");
    }
    text.push_str(
        "\n[[destination]]\nlabel = \"origin\"\naddress = \"10.99.1.1\"\nprotocol = \"tcp\"\nports = 8080\n\
         \n[[destination]]\nlabel = \"stray\"\naddress = \"10.99.1.2\"\nprotocol = \"tcp\"\nports = 8080\n",
    );
    let path = dir.join("pass/lab.pass.toml");
    // Edited in place, as an owner would: same inode, mode kept.
    std::fs::create_dir_all(path.parent().expect("pass directory")).expect("pass directory");
    std::fs::write(&path, text).expect("write pass");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).expect("chmod");
}

fn id_of(flag: &str) -> String {
    let out = Command::new("id").arg(flag).output().expect("id");
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}

impl Lab {
    /// Starts one lab run of `scenario` with a pass valid until
    /// `valid_until`.
    fn start(name: &str, scenario: &str, valid_until: OffsetDateTime) -> Self {
        let dir = tempfile::Builder::new()
            .prefix(&format!("teapot-{name}-"))
            .tempdir()
            .expect("tempdir")
            .keep();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).expect("chmod");
        let runtime = dir.join("run");
        std::fs::create_dir(&runtime).expect("runtime directory");
        std::fs::set_permissions(&runtime, std::fs::Permissions::from_mode(0o700))
            .expect("chmod runtime");
        write_pass(&dir, valid_until, false);
        let exe = std::env::current_exe().expect("exe");
        let quote = |args: Vec<OsString>| {
            args.iter()
                .map(|a| teapot_api::shell::word(&a.to_string_lossy()))
                .collect::<Vec<_>>()
                .join(" ")
        };
        let origin = quote(role_command(&exe, "role_origin", &dir));
        let launcher = quote(role_command(&exe, "role_launcher", &dir));
        let (uid, gid) = (id_of("-u"), id_of("-g"));
        let script = format!(
            "set -eu\n\
             ip link set lo up\n\
             ip link add d0 type dummy\nip addr add 10.99.0.1/24 dev d0\nip link set d0 up\n\
             ip link add d1 type dummy\nip addr add 10.99.1.1/32 dev d1\nip link set d1 up\n\
             ip route add default via 10.99.0.254 dev d0 onlink\n\
             {PARENT_ENV}={origin_parent} {origin} > '{d}/origin.log' 2>&1 &\n\
             opid=$!\n\
             trap 'kill $opid 2>/dev/null; wait $opid 2>/dev/null || true' EXIT\n\
             i=0; while [ ! -e '{d}/origin.ready' ] && [ $i -lt 450 ]; do sleep 0.1; i=$((i+1)); done\n\
             {PARENT_ENV}={launcher_parent} unshare -U --map-user={uid} --map-group={gid} {launcher}\n",
            d = dir.display(),
            // Each role is bound to this test (no pid namespace here).
            PARENT_ENV = teapot_test_support::PARENT_ENV,
            origin_parent = teapot_test_support::binding("enforce::role_origin"),
            launcher_parent = teapot_test_support::binding("enforce::role_launcher"),
        );
        std::fs::write(dir.join("lab.sh"), script).expect("script");
        let child = Command::new("unshare")
            .current_dir(&dir)
            .args(["-Urn", "--kill-child", "sh"])
            .arg(dir.join("lab.sh"))
            .env(ROLE_ENV, "lab")
            .env(DIR_ENV, &dir)
            .env(SCENARIO_ENV, scenario)
            .env_remove(ENFORCED_ENV)
            // lab.sh binds each role to this test; nothing ambient.
            .env_remove(teapot_test_support::PARENT_ENV)
            .env("XDG_RUNTIME_DIR", &runtime)
            .env("XDG_DATA_HOME", dir.join("data"))
            .env("XDG_STATE_HOME", dir.join("state"))
            .env("XDG_CONFIG_HOME", dir.join("config"))
            .stdin(Stdio::null())
            .stdout(std::fs::File::create(dir.join("lab.out")).expect("log"))
            .stderr(std::fs::File::create(dir.join("lab.err")).expect("log"))
            .spawn()
            .expect("unshare");
        Self { dir, child }
    }

    fn project(&self) -> ProjectDir {
        ProjectDir::new(self.dir.join("project"))
    }

    /// Waits for `name` to appear; panics with the logs after the guard.
    fn wait_for(&mut self, name: &str) -> String {
        let deadline = Instant::now() + STEP_GUARD;
        loop {
            if let Ok(text) = std::fs::read_to_string(self.dir.join(name)) {
                return text;
            }
            if Instant::now() > deadline || self.child.try_wait().ok().flatten().is_some() {
                // One last look: the run may have just written it.
                if let Ok(text) = std::fs::read_to_string(self.dir.join(name)) {
                    return text;
                }
                self.fail(&format!("{name} did not appear"));
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    fn launcher_pid(&mut self) -> String {
        self.wait_for("launcher.pid")
    }

    fn sigterm_launcher(&mut self) {
        let pid = self.launcher_pid();
        let status = Command::new("kill")
            .args(["-TERM", &pid])
            .status()
            .expect("kill");
        assert!(status.success(), "kill -TERM {pid}");
    }

    /// Waits for the whole run to end, returns the launcher's result, and
    /// checks that nothing of it is left: no process, no socket directory,
    /// no held lock, and a project that passes verify.
    fn finish(mut self) -> Value {
        let deadline = Instant::now() + RUN_GUARD;
        while self.child.try_wait().ok().flatten().is_none() {
            if Instant::now() > deadline {
                self.fail("the lab run did not end");
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        let text = std::fs::read_to_string(self.dir.join("result.json"))
            .unwrap_or_else(|_| self.fail("the launcher wrote no result"));
        let result: Value = serde_json::from_str(&text).expect("result JSON");
        eprintln!("{}: {result:#}", self.dir.display());
        self.assert_nothing_left(&result);
        result
    }

    fn assert_nothing_left(&mut self, result: &Value) {
        // Processes: everything this run started has the scratch path in its
        // command line. playpen's teardown is quick; the guard is generous.
        if let Err(left) = procs::wait_none_left(&self.dir, STEP_GUARD) {
            self.fail(&format!("processes left: {left}"));
        }
        if let Some(dir) = result["socket_dir"].as_str() {
            assert!(
                !Path::new(dir).exists(),
                "socket directory {dir} left behind"
            );
        }
        let project = self.project();
        assert_eq!(
            EngineLock::holder(&project.lock_path()).expect("lock"),
            None,
            "the engine lock is still held"
        );
        if project.exists() {
            let report = verify(&project, &VerifyOptions::default(), &mut |_| {}).expect("verify");
            assert!(report.is_clean(), "verify: {report:?}");
        }
    }

    fn fail(&mut self, what: &str) -> ! {
        let _ = self.child.kill();
        let _ = self.child.wait();
        procs::kill_mentioning(&self.dir);
        let mut logs = String::new();
        for name in [
            "lab.out",
            "lab.err",
            "origin.log",
            "result.json",
            "engine.stopped",
        ] {
            let text = std::fs::read_to_string(self.dir.join(name)).unwrap_or_default();
            let _ = writeln!(logs, "--- {name}\n{text}");
        }
        panic!("{what} ({})\n{logs}", self.dir.display());
    }
}

fn hour() -> OffsetDateTime {
    OffsetDateTime::now_utc() + time::Duration::hours(1)
}

fn lines(result: &Value) -> String {
    result["lines"].as_array().map_or_else(String::new, |l| {
        l.iter()
            .filter_map(Value::as_str)
            .collect::<Vec<_>>()
            .join("\n")
    })
}

// ----------------------------------------------------------------- the tests

/// A clean run: zero drops; a client outside attaches through the exposed
/// socket; the directory is 0700 and holds only the 0600 socket; SIGTERM to
/// the launcher reaches the engine through playpen and leaves a project that
/// passes verify.
/// bn-1nb: the TUI's own attach code, from outside the sandbox (plan 9.5):
/// it registers and is in the engine's client list.
fn attach_tui_from_outside(
    lab: &mut Lab,
    socket: &Path,
    project: ProjectKey,
    instance: String,
) -> (
    teapot_tui::bridge::Bridge,
    teapot_tui::app::attach::Attachment,
) {
    use teapot_tui::app::client::CommandClient as _;
    let (view, feed) = teapot_tui::bridge::Bridge::new(100);
    let endpoint = teapot_tui::app::attach::Endpoint {
        socket: socket.to_owned(),
        project,
        instance,
        via: None,
    };
    let tui = teapot_tui::app::attach::Attachment::start(endpoint, feed)
        .unwrap_or_else(|e| lab.fail(&format!("TUI attach from outside: {e}")));
    let clients = tui
        .command_client()
        .call(&teapot_tui::app::client::Call::new(
            "clients.list",
            json!({}),
        ))
        .unwrap_or_else(|e| lab.fail(&format!("clients list: {e}")));
    assert_eq!(
        clients.value[0]["client"],
        tui.client(),
        "{:?}",
        clients.value
    );
    (view, tui)
}

/// bn-1nb: waits for the outside TUI's view to hold a flow made inside.
fn wait_for_a_flow(lab: &mut Lab, view: &mut teapot_tui::bridge::Bridge) {
    let deadline = Instant::now() + STEP_GUARD;
    while {
        view.on_dirty();
        view.rows().is_empty()
    } {
        if Instant::now() > deadline {
            lab.fail("the outside TUI's view never got the probe's flow");
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

#[test]
#[ignore = "needs a real playpen and user namespaces; run by just enforce-tests"]
fn real_playpen_clean_run_outside_client_socket_modes_and_sigterm() {
    require_lab();
    let mut lab = Lab::start("clean", "clean", hour());
    let ready: Value = serde_json::from_str(&lab.wait_for("engine.ready")).expect("ready");
    let socket = PathBuf::from(ready["socket"].as_str().expect("socket"));
    let dir = socket.parent().expect("dir").to_owned();
    let mode = |p: &Path| {
        std::fs::symlink_metadata(p)
            .expect("meta")
            .permissions()
            .mode()
            & 0o7777
    };
    assert_eq!(mode(&dir), 0o700, "socket directory mode");
    assert_eq!(mode(&socket), 0o600, "socket mode");
    assert!(
        std::fs::symlink_metadata(&socket)
            .expect("meta")
            .file_type()
            .is_socket()
    );
    let entries: Vec<String> = std::fs::read_dir(&dir)
        .expect("ls")
        .map(|e| e.expect("entry").file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(
        entries,
        ["control.sock"],
        "the exposed directory holds only the socket"
    );

    // The outside client: discovery by project ID, as the CLI does.
    let project = lab.project();
    let holder = EngineLock::holder(&project.lock_path())
        .expect("lock")
        .unwrap_or_else(|| lab.fail("no engine holds the lock"));
    let name = dir
        .file_name()
        .expect("name")
        .to_string_lossy()
        .into_owned();
    let key = ProjectKey::parse(&name).expect("key");
    let runtime = dir.parent().expect("runtime").to_owned();
    let paths = SocketPaths::new(&runtime, &key).expect("paths");
    let lock = project.lock_path();
    let probe = || {
        EngineLock::holder(&lock).map(|h| {
            h.map(|h| LockHolder {
                pid: h.pid,
                instance: h.instance,
            })
        })
    };
    let found = discover(
        &paths,
        &key,
        ClientKind::Cli,
        probe,
        &DiscoveryConfig::default(),
    )
    .unwrap_or_else(|e| lab.fail(&format!("discovery: {e}")));
    let Discovered::Running(mut conn) = found else {
        lab.fail("discovery says no engine runs");
    };
    assert_eq!(conn.welcome().instance, holder.instance);
    let envelope = conn
        .call(
            "ca.show",
            &json!({}),
            Confirmation::None,
            &mut CollectItems::default(),
        )
        .unwrap_or_else(|e| lab.fail(&format!("ca.show over the socket: {e}")));
    assert_eq!(envelope.exit, Exit::Success);
    drop(conn);

    // bn-1nb: a TUI attaches from outside through the exposed socket.
    let (mut view, tui) = attach_tui_from_outside(&mut lab, paths.socket(), key, holder.instance);
    // Traffic through the engine to the listed origin.
    let answer = lab.wait_for("probe.txt");
    assert!(
        answer.starts_with("HTTP/1.1 200") && answer.ends_with("origin"),
        "{answer}"
    );
    wait_for_a_flow(&mut lab, &mut view);
    drop(tui);

    lab.sigterm_launcher();
    let result = lab.finish();
    assert_eq!(result["exit"], 0, "{result}");
    assert_eq!(result["drops"], 0, "a clean run drops nothing: {result}");
    assert_eq!(
        result["exit_code"], 0,
        "the engine exited by itself, before any SIGKILL"
    );
    assert!(lines(&result).contains("no packets"), "{result}");
}

/// A connect teapot's gate allows (the pass lists 10.99.1.2) and the sandbox
/// refuses (`--only origin`): teapot classifies it `egress-blocked`, and the
/// drop list names it.
#[test]
#[ignore = "needs a real playpen and user namespaces; run by just enforce-tests"]
fn real_playpen_stray_connect_is_egress_blocked_and_in_the_drop_list() {
    require_lab();
    let mut lab = Lab::start("stray", "stray", hour());
    let project = lab.project();
    let probe = lab.wait_for("probe.txt");
    assert!(probe.starts_with(EGRESS_BLOCKED), "{probe}");
    assert!(
        probe.contains("os error 113"),
        "EHOSTUNREACH expected: {probe}"
    );
    lab.sigterm_launcher();
    let result = lab.finish();
    assert_eq!(result["exit"], 0, "{result}");
    assert!(result["drops"].as_u64().is_some_and(|d| d > 0), "{result}");
    assert!(
        lines(&result).contains("10.99.1.2 tcp port 8080"),
        "{result}"
    );
    // Kept for `pass show` and the next engine's health snapshot.
    assert!(report::last_drops(&project).is_some_and(|d| d > 0));
}

/// The owner revokes the pass while the engine runs: playpen's SIGTERM
/// stops the engine cleanly (no SIGKILL), the reason is printed, teapot
/// exits 4, and the project passes verify.
#[test]
#[ignore = "needs a real playpen and user namespaces; run by just enforce-tests"]
fn real_playpen_revocation_stops_the_engine_with_the_reason() {
    require_lab();
    let mut lab = Lab::start("revoke", "wait", hour());
    lab.wait_for("engine.ready");
    write_pass(&lab.dir, hour(), true);
    let result = lab.finish();
    assert_eq!(result["exit"], 4, "{result}");
    assert_eq!(result["stopped_by_pass"], true, "{result}");
    assert_eq!(result["reason"], "pass-stopped-run", "{result}");
    let reason = result["stop_reason"].as_str().unwrap_or_default();
    assert!(reason.contains("revoked"), "{result}");
    assert!(
        lines(&result).contains("stopped by the owner's pass"),
        "{result}"
    );
    assert_eq!(
        result["exit_code"], 0,
        "the SIGTERM path finished before SIGKILL: {result}"
    );
}

/// The window ends while the engine runs: teapot stops itself 2 s early,
/// before playpen's SIGTERM, says why, exits 4 with `pass-window-ended`, and
/// the project passes verify.
#[test]
#[ignore = "needs a real playpen and user namespaces; run by just enforce-tests"]
fn real_playpen_window_end_teapot_stops_itself_first() {
    require_lab();
    // The owner shortens the pass once the engine runs, so no start-up races
    // the window (bn-2w81z). The engine reads the edit within a few seconds,
    // well before its self-stop at -2 s.
    let mut lab = Lab::start("window", "wait", hour());
    let dir = lab.dir.clone();
    lab.wait_for("engine.ready");
    let until = OffsetDateTime::now_utc() + time::Duration::seconds(12);
    write_pass(&lab.dir, until, false);
    let result = lab.finish();
    let stopped: Value = serde_json::from_str(
        &std::fs::read_to_string(dir.join("engine.stopped")).expect("engine.stopped"),
    )
    .expect("JSON");
    let reason = stopped["self_stop"].as_str().unwrap_or_default();
    assert!(reason.contains("stops itself 2 s early"), "{stopped}");
    let err = std::fs::read_to_string(dir.join("lab.err")).unwrap_or_default();
    assert!(
        err.contains(&format!("teapot: {reason}")),
        "the reason is printed: {err}"
    );
    assert_eq!(
        result["stopped_by_until"], false,
        "playpen's timer never fired: {result}"
    );
    assert_eq!(
        result["exit_code"], 4,
        "the engine's exit after its self-stop: {result}"
    );
    assert_eq!(result["exit"], 4, "{result}");
    assert_eq!(result["reason"], "pass-window-ended", "{result}");
    assert!(
        lines(&result).contains("stopped by the owner's pass"),
        "{result}"
    );
}

/// The engine crashes: playpen reports the signal, teapot exits 2 and
/// removes the socket the dead engine left, and the project passes verify.
#[test]
#[ignore = "needs a real playpen and user namespaces; run by just enforce-tests"]
fn real_playpen_a_crashed_engine_leaves_no_socket_and_no_lock() {
    require_lab();
    let lab = Lab::start("crash", "crash", hour());
    let result = lab.finish();
    assert_eq!(result["exit"], 2, "{result}");
    assert_eq!(result["signal"], 6, "{result}");
    assert!(lines(&result).contains("killed by signal 6"), "{result}");
}

/// bn-3n727: with the lock file gone, the `teapot` command outside still finds
/// and stops the engine inside. Only the directory identity in the engine's
/// welcome ties it to the project then, so the device and inode it sees
/// through playpen's mounts must be those seen from outside.
#[test]
#[ignore = "needs a real playpen and user namespaces; run by just enforce-tests"]
fn real_playpen_an_engine_without_its_lock_file_is_found_from_outside() {
    require_lab();
    let mut lab = Lab::start("nolock", "wait", hour());
    lab.wait_for("engine.ready");
    let project = lab.project();
    let holder = EngineLock::holder(&project.lock_path())
        .expect("lock")
        .unwrap_or_else(|| lab.fail("no engine holds the lock"));
    std::fs::remove_file(project.lock_path()).expect("the lock file");

    let dir = lab.dir.clone();
    let mut teapot = |args: &[&str]| -> Value {
        let out = Command::new(env!("CARGO_BIN_EXE_teapot"))
            .args(args)
            .args(["--json", "--project"])
            .arg(project.root())
            .current_dir(&dir)
            .env("HOME", &dir)
            .env("XDG_RUNTIME_DIR", dir.join("run"))
            .env("XDG_DATA_HOME", dir.join("data"))
            .env("XDG_STATE_HOME", dir.join("state"))
            .env("XDG_CONFIG_HOME", dir.join("config"))
            .env_remove(ENFORCED_ENV)
            .stdin(Stdio::null())
            .output()
            .expect("teapot runs");
        let (text, error) = (
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr),
        );
        eprintln!("teapot {args:?}: {}\n{text}{error}", out.status);
        if !out.status.success() {
            lab.fail(&format!("teapot {args:?}: {error}"));
        }
        serde_json::from_str(&text).expect("JSON")
    };
    let status = teapot(&["proxy", "status"]);
    let engine = &status["proxy"]["engine"];
    assert_eq!(engine["instance"], holder.instance, "{status:#}");
    assert_eq!(engine["enforced"], true, "{status:#}");
    assert_eq!(teapot(&["stop"])["stop"]["running"], true);
    let stopped = teapot(&["proxy", "stop"]);
    assert_eq!(stopped["proxy"]["was_running"], true, "{stopped:#}");
    assert_eq!(stopped["proxy"]["instance"], holder.instance, "{stopped:#}");
    assert!(!project.root_held().expect("root lock"), "still held");

    let result = lab.finish();
    assert_eq!(result["exit_code"], 0, "{result}");
}

/// bn-2025i: under playpen's mounts the engine finds its store in place while
/// it is (it runs well past two looks) and ends itself when another store
/// takes its place. The launcher outside says why, though the result file went
/// with the old store, and neither writes to the new one.
#[test]
#[ignore = "needs a real playpen and user namespaces; run by just enforce-tests"]
fn real_playpen_an_engine_whose_store_is_replaced_ends_itself() {
    require_lab();
    let mut lab = Lab::start("nostore", "wait", hour());
    lab.wait_for("engine.ready");
    std::thread::sleep(Duration::from_secs(4));
    let project = lab.project();
    assert!(project.root_held().expect("root lock"), "it ended early");
    let other = ProjectDir::new(lab.dir.join("other"));
    drop(other.acquire("other").expect("another project"));
    let before = files_under(other.store());
    std::fs::rename(project.store(), lab.dir.join("moved")).expect("rename");
    std::fs::rename(other.store(), project.store()).expect("replace");
    let deadline = Instant::now() + RUN_GUARD;
    while lab.child.try_wait().expect("wait").is_none() {
        if Instant::now() > deadline {
            lab.fail("the engine did not end itself");
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    // Before `finish`, whose verify opens the database.
    let after = files_under(project.store());
    assert!(after == before, "written to: {:?}", after.keys());
    let result = lab.finish();
    assert_eq!(result["exit"], 2, "{result}");
    assert_eq!(result["reason"], "store-gone", "{result}");
}

/// Every entry under `dir`, by its path there, with a file's contents.
fn files_under(dir: &Path) -> std::collections::BTreeMap<PathBuf, Vec<u8>> {
    let mut all = std::collections::BTreeMap::new();
    let mut dirs = vec![dir.to_owned()];
    while let Some(next) = dirs.pop() {
        for entry in std::fs::read_dir(&next).expect("list") {
            let path = entry.expect("entry").path();
            let name = path.strip_prefix(dir).expect("under it").to_owned();
            all.insert(name, std::fs::read(&path).unwrap_or_default());
            if path.is_dir() {
                dirs.push(path);
            }
        }
    }
    all
}
