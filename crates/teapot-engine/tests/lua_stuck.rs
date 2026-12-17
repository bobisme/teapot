//! bn-240q on a real engine and real loopback sockets: a Lua state stuck
//! where no limit reaches (a `__close` handler blocked in a native call, set on the
//! metatable after `setmetatable`, the one route the refusal does not
//! close) is found by the watchdog, abandoned and replaced without the
//! script that was running; after three replacements Lua is off; the proxy
//! relays every flow throughout, and engine stop ends with the abandoned
//! threads still blocked. A script health disabled before stays disabled
//! across a replacement, and both read the same (state `disabled`, reason,
//! fix). A check-state job in a long native call (no limit trips) is stuck
//! after `lua.check-stuck-after-ms`.
//!
//! A stuck thread cannot be ended, so every case runs in a child process of
//! its own (this binary re-run with `--exact <name> --ignored`), which
//! exits with the threads. Upstream and proxy bind 127.0.0.1. The hook test
//! samples the watchdog on a manual clock after each FIFO hand-off. The
//! queued-job case uses a manual watchdog and a queue admission fence; the
//! native-check case keeps the real watchdog. Wall-time waits have a 30 s
//! hang guard (WORKER rule 11).

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::mpsc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use rustix::fd::OwnedFd;
use serde_json::{Value, json};
use teapot_api::registry::{ClientKind, CommandError, Confirmation, Envelope, NoItems};
use teapot_api::socket::client::{ClientConfig, Connection};
use teapot_api::socket::protocol::Hello;
use teapot_core::dirs::Env;
use teapot_engine::engine::{self, EngineError, EngineOptions, Started, Stopped};
use teapot_engine::lua::watchdog::{CHECK_BOUND, hook_bound};
use teapot_lab::clock::{DEFAULT_BASE, ManualClock};
use teapot_lua::watchdog::TICK;
use teapot_store::project::ProjectDir;
use teapot_test_support::sock::{bounded, bounded_within};

const CHILD_VAR: &str = "TEAPOT_LUA_STUCK_CHILD";

/// Only a hang guard (WORKER rule 11).
const HANG_GUARD: Duration = Duration::from_secs(30);

/// What the upstream answers, byte for byte.
const BODY: &str = "upstream body, unedited";

struct Scratch {
    dir: PathBuf,
}

impl Scratch {
    fn at(dir: &Path) -> Self {
        Self::with_lua(dir, "")
    }

    /// With `lua` (lines of the `[lua]` section) in the config.
    fn with_lua(dir: &Path, lua: &str) -> Self {
        std::fs::create_dir_all(dir.join("p/.teapot")).expect("project dir");
        std::fs::create_dir_all(dir.join("run")).expect("runtime dir");
        std::fs::create_dir_all(dir.join("config/teapot/scripts")).expect("scripts dir");
        std::fs::write(
            dir.join("p/.teapot/config.toml"),
            format!("[proxy]\nport = 0\n\n[lua]\n{lua}"),
        )
        .expect("config");
        Self {
            dir: dir.to_owned(),
        }
    }

    /// A user script: user scripts need no trust (bn-2o5i).
    fn script(&self, name: &str, text: &str) {
        std::fs::write(
            self.dir.join(format!("config/teapot/scripts/{name}.lua")),
            text,
        )
        .expect("script");
    }

    fn options(&self) -> EngineOptions {
        let env = Env::new()
            .with("XDG_RUNTIME_DIR", self.dir.join("run"))
            .with("XDG_DATA_HOME", self.dir.join("data"))
            .with("XDG_STATE_HOME", self.dir.join("state"))
            .with("XDG_CONFIG_HOME", self.dir.join("config"))
            .with("HOME", self.dir.join("home"));
        let mut options = EngineOptions::new(ProjectDir::new(self.dir.join("p")), env);
        options.handle_signals = false;
        options
    }
}

struct Running {
    started: Started,
    thread: JoinHandle<Result<Stopped, EngineError>>,
}

impl Running {
    fn start(options: EngineOptions) -> Self {
        let (tx, rx) = mpsc::channel();
        let thread = std::thread::spawn(move || {
            engine::run(options, |started| {
                tx.send(started.clone()).expect("send started");
            })
        });
        let Ok(started) = rx.recv_timeout(HANG_GUARD) else {
            panic!("the engine did not start: {:?}", thread.join());
        };
        Self { started, thread }
    }

    /// Stops the engine and waits for `engine::run` to return, at most the
    /// hang guard: it must not wait on an abandoned Lua thread.
    fn stop(self) -> Stopped {
        self.started.shutdown.request();
        let (tx, rx) = mpsc::channel();
        let thread = self.thread;
        std::thread::spawn(move || {
            let _ = tx.send(thread.join());
        });
        rx.recv_timeout(HANG_GUARD)
            .expect("engine stop returned (it waited on an abandoned thread otherwise)")
            .expect("engine thread")
            .expect("engine stopped cleanly")
    }
}

/// An upstream on loopback that answers every request with [`BODY`].
fn upstream() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind upstream");
    let addr = listener.local_addr().expect("addr");
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(stream) = stream else { return };
            let mut stream = bounded(stream);
            let mut head = Vec::new();
            let mut buf = [0_u8; 1024];
            while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                match stream.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => head.extend_from_slice(&buf[..n]),
                }
            }
            let _ = write!(
                stream,
                "HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{BODY}",
                BODY.len()
            );
        }
    });
    addr
}

/// `GET <path>` through the proxy; the whole reply as text.
fn get(proxy: SocketAddr, up: SocketAddr, path: &str) -> String {
    let mut stream = bounded_within(TcpStream::connect(proxy).expect("connect"), HANG_GUARD);
    write!(
        stream,
        "GET http://{up}{path} HTTP/1.1\r\nhost: {up}\r\nconnection: close\r\n\r\n"
    )
    .expect("write");
    let mut got = Vec::new();
    let _ = stream.read_to_end(&mut got);
    String::from_utf8_lossy(&got).into_owned()
}

/// The reply was relayed with the upstream's body; whether the marking
/// script's response header is on it.
fn relayed(reply: &str) -> bool {
    assert!(reply.starts_with("HTTP/1.1 200 OK\r\n"), "{reply}");
    assert!(reply.ends_with(BODY), "{reply}");
    reply.to_ascii_lowercase().contains("\r\nx-mark: a\r\n")
}

fn call(started: &Started, command: &str, args: &Value) -> Result<Envelope, CommandError> {
    let mut conn = Connection::connect(
        &started.control_socket,
        &Hello::new(ClientKind::Cli, Some(started.project_id.to_string())),
        &ClientConfig::default(),
    )
    .expect("control socket");
    conn.call(command, args, Confirmation::None, &mut NoItems)
}

fn scripts_list(started: &Started) -> Envelope {
    call(started, "scripts.list", &json!({})).expect("scripts list")
}

fn row<'a>(list: &'a Envelope, name: &str) -> &'a Value {
    list.value
        .as_array()
        .and_then(|rows| rows.iter().find(|r| r["name"] == name))
        .unwrap_or_else(|| panic!("no row {name}: {:#}", list.value))
}

/// Waits until `scripts list` shows `name` disabled by the watchdog (its
/// reason names the replacement); its row.
fn wait_disabled(started: &Started, name: &str) -> Value {
    let deadline = Instant::now() + HANG_GUARD;
    loop {
        let list = scripts_list(started);
        let r = row(&list, name).clone();
        if r["state"] == "disabled"
            && r["note"]
                .as_str()
                .is_some_and(|n| n.contains("state replaced"))
        {
            return r;
        }
        assert!(Instant::now() < deadline, "{name} never disabled: {r:#}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn wait_for(what: &str, mut f: impl FnMut() -> bool) {
    let deadline = Instant::now() + HANG_GUARD;
    while !f() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// `proxy status`'s `health.scripts`.
fn health_scripts(started: &Started) -> Value {
    let status = call(started, "proxy.status", &json!({})).expect("proxy status");
    status.value["health"]["scripts"].clone()
}

/// Once Lua is off, each of `names` is `disabled`, says why, and is fixed by
/// a restart.
fn every_row_says_lua_is_off(started: &Started, names: &[&str]) {
    let list = scripts_list(started);
    for name in names {
        let r = row(&list, name);
        assert_eq!(r["state"], "disabled", "{r:#}");
        assert!(
            r["note"]
                .as_str()
                .unwrap_or_default()
                .contains("Lua is off"),
            "{r:#}"
        );
        assert_eq!(
            r["fix"], "teapot proxy stop, then teapot proxy start",
            "{r:#}"
        );
    }
}

/// The `engine` check of `doctor` run inside the engine.
fn doctor_engine(started: &Started) -> Value {
    let done = call(started, "doctor", &json!({})).expect("doctor");
    done.value
        .as_array()
        .and_then(|c| c.iter().find(|c| c["id"] == "engine"))
        .cloned()
        .unwrap_or_else(|| panic!("no engine check: {:#}", done.value))
}

fn hook_threads() -> usize {
    std::fs::read_dir("/proc/self/task")
        .expect("tasks")
        .filter_map(|e| std::fs::read_to_string(e.ok()?.path().join("comm")).ok())
        .filter(|n| n.trim() == teapot_lua::hook::THREAD_NAME)
        .count()
}

/// Marks every response it sees: proof that the hooks run.
const MARK: &str = r#"local t = require("teapot")
t.on("response", function(flow)
  flow.response.headers:set("x-mark", "a")
end)
"#;

/// Fails every request on `/h`: health disables it at the third failure
/// in a row (`disable-after-failures = 3`).
const FAILS: &str = r#"local t = require("teapot")
t.on("request", { filter = "path:/h" }, function(flow)
  error("h fails on purpose")
end)
"#;

/// A request hook that gets stuck on `path`: its loop runs past the
/// instruction budget, the limit's error closes `x`, and the `__close`
/// handler (set after `setmetatable`, which refuses one in the table)
/// blocks reading from a FIFO with the hook off. The driver opens a writer
/// to confirm the hook reached its native call, then holds it unwritten.
fn sticky(path: &str, fifo: &Path) -> String {
    let fifo = serde_json::to_string(&fifo.to_string_lossy()).expect("FIFO path");
    format!(
        r#"local t = require("teapot")
t.on("request", {{ filter = "path:{path}" }}, function(flow)
  local mt = {{}}
  local o = setmetatable({{}}, mt)
  mt.__close = function() local f = io.open({fifo}, "r"); if f then f:read(1); f:close() end end
  local x <close> = o
  while true do end
end)
"#
    )
}

fn install_stuck_hooks(scratch: &Scratch) -> [PathBuf; 4] {
    std::array::from_fn(|index| {
        let i = index + 1;
        let fifo = scratch.dir.join(format!("blocked-hook-{i}.fifo"));
        rustix::fs::mkfifoat(
            rustix::fs::CWD,
            &fifo,
            rustix::fs::Mode::RUSR | rustix::fs::Mode::WUSR,
        )
        .expect("create blocked-hook FIFO");
        scratch.script(&format!("s{i}"), &sticky(&format!("/s{i}"), &fifo));
        fifo
    })
}

fn hold_hook(fifo: &Path) -> OwnedFd {
    let path = fifo.to_owned();
    let (opened, ready) = mpsc::channel();
    // The kernel completes this open when the hook opens the read end.
    std::thread::spawn(move || {
        let _ = opened.send(rustix::fs::open(
            path,
            rustix::fs::OFlags::WRONLY,
            rustix::fs::Mode::empty(),
        ));
    });
    ready
        .recv_timeout(HANG_GUARD)
        .unwrap_or_else(|error| panic!("no reader on {}: {error}", fifo.display()))
        .unwrap_or_else(|error| panic!("open {}: {error}", fifo.display()))
}

fn sample_stuck_hook(started: &Started, clock: &ManualClock) {
    let lua = &started.engine.lua;
    let bound = hook_bound(lua.limits());
    assert_eq!(lua.sample_watchdog(), Some(0), "first observation");
    assert_eq!(lua.sample_watchdog(), Some(0), "the clock did not advance");
    let mut elapsed = Duration::ZERO;
    while elapsed < bound {
        clock.advance(TICK);
        elapsed += TICK;
        assert_eq!(
            lua.sample_watchdog(),
            Some(usize::from(elapsed >= bound)),
            "{elapsed:?} since first observation (bound {bound:?})"
        );
    }
}

/// The directory a child role was given; `None` when this process is not
/// one. A role must not outlive the test that started it (bn-2sce).
fn child_dir() -> Option<PathBuf> {
    let dir = std::env::var_os(CHILD_VAR).map(PathBuf::from)?;
    teapot_test_support::exit_with_parent();
    Some(dir)
}

#[test]
#[ignore = "run in a child process by a_stuck_hook_state_is_replaced_three_times_then_lua_is_off"]
fn child_stuck_hooks() {
    let Some(dir) = child_dir() else { return }; // skip-guard: a role: runs only when its test sets its variable
    let scratch = Scratch::with_lua(&dir, "disable-after-failures = 3\n");
    scratch.script("a-mark", MARK);
    scratch.script("h-fail", FAILS);
    let fifos = install_stuck_hooks(&scratch);
    let clock = ManualClock::new(DEFAULT_BASE);
    let mut options = scratch.options();
    options.lua_watchdog_clock = Some(clock.shared());
    let running = Running::start(options);
    let started = running.started.clone();
    let up = upstream();
    let proxy = started.listener;
    assert!(relayed(&get(proxy, up, "/")), "the marking hook runs");
    // Health disables h-fail (lead item 1: it must stay disabled across a
    // replacement, with its reason).
    for _ in 0..3 {
        let _ = relayed(&get(proxy, up, "/h"));
    }
    let h = row(&scripts_list(&started), "h-fail").clone();
    assert_eq!(h["state"], "disabled", "{h:#}");
    let h_note = h["note"].as_str().unwrap_or_default().to_owned();
    assert!(h_note.contains("3 failures in a row"), "{h:#}");

    let mut blocked = Vec::new();
    for (index, fifo) in fifos.iter().take(3).enumerate() {
        let i = index + 1;
        let name = format!("s{i}");
        // The flow that sticks the state is relayed all the same, unedited.
        assert!(!relayed(&get(proxy, up, &format!("/{name}"))));
        blocked.push(hold_hook(fifo));
        sample_stuck_hook(&started, &clock);
        let r = wait_disabled(&started, &name);
        // It reads exactly like a script health disabled.
        assert_eq!(r["state"], "disabled", "{r:#}");
        assert_eq!(r["fix"], "teapot scripts reload", "{r:#}");
        assert_eq!(r["error_kind"], "stuck", "{r:#}");
        let note = r["note"].as_str().unwrap_or_default();
        assert!(
            note.contains(&format!(
                "held the hook thread past its limits; state replaced ({i} of 3)"
            )),
            "{r:#}"
        );
        assert!(
            r["error"]
                .as_str()
                .unwrap_or_default()
                .contains("where the instruction limit cannot stop it"),
            "{r:#}"
        );
        // The other scripts' hooks run again on the fresh state.
        wait_for("the marking hook on the fresh state", || {
            relayed(&get(proxy, up, "/"))
        });
        let list = scripts_list(&started);
        assert_eq!(row(&list, "a-mark")["state"], "running");
        // h-fail is still disabled, with the same reason, and left out.
        let h = row(&list, "h-fail");
        assert_eq!(h["state"], "disabled", "{h:#}");
        assert_eq!(h["note"].as_str(), Some(h_note.as_str()), "{h:#}");
        assert_eq!(h["fix"], "teapot scripts reload", "{h:#}");
        // One record for both kinds of disabled: proxy status counts them.
        let health = health_scripts(&started);
        assert_eq!(health["disabled"], json!(1 + i), "{health:#}");
        let text = health.to_string();
        assert!(
            text.contains("held the hook thread past its limits"),
            "{health:#}"
        );
        assert!(text.contains("3 failures in a row"), "{health:#}");
        assert!(health["host"].is_string(), "{health:#}");
        let advice = format!("{:?}", list.advice);
        assert!(advice.contains("lua-host"), "{advice}");
        assert!(
            advice.contains(&format!("replaced {i} time(s) of 3 after script `{name}`")),
            "{advice}"
        );
        let check = doctor_engine(&started);
        assert_eq!(check["status"], "warn", "{check:#}");
    }
    // The abandoned threads remain blocked, detached.
    assert!(hook_threads() >= 4, "{} lua-hook threads", hook_threads());

    // The fourth: Lua is off. The proxy keeps relaying, unedited.
    assert!(!relayed(&get(proxy, up, "/s4")));
    blocked.push(hold_hook(&fifos[3]));
    sample_stuck_hook(&started, &clock);
    wait_for("Lua off in scripts list", || {
        format!("{:?}", scripts_list(&started).advice).contains("Lua is off")
    });
    for _ in 0..3 {
        assert!(!relayed(&get(proxy, up, "/")), "hooks are off");
    }
    // Every script row says so; the fix is a restart.
    every_row_says_lua_is_off(&started, &["a-mark", "h-fail", "s1"]);
    let health = health_scripts(&started);
    assert!(health["lua_off"].is_string(), "{health:#}");
    let check = doctor_engine(&started);
    assert_eq!(check["status"], "warn", "{check:#}");
    assert!(check.to_string().contains("Lua is off"), "{check:#}");

    // Stop does not wait on the four stuck threads.
    let stopped = running.stop();
    assert!(stopped.proxy.quiescent);
    assert_eq!(started.engine.lua.sample_watchdog(), None);
    assert!(
        hook_threads() >= 4,
        "{} lua-hook threads after stop",
        hook_threads()
    );
    drop(blocked);
    println!("CHILD DONE");
}

#[test]
fn a_stuck_hook_state_is_replaced_three_times_then_lua_is_off() {
    let tmp = tempfile::tempdir().expect("tempdir");
    in_child("child_stuck_hooks", tmp.path());
}

/// Two commands: one that answers, and one whose job gets stuck the same
/// way.
const COMMANDS: &str = r#"local t = require("teapot")
t.command("ok.ping", { help = "Answers", mutates = false, level = 1 }, function()
  return "pong"
end)
"#;

/// In a coroutine the limiter first suspends the job (past its `__close`),
/// so the stuck frame is one that cannot yield: `table.sort`'s comparator.
const SPIN: &str = r#"local t = require("teapot")
t.command("spin.close", { help = "Gets stuck", mutates = false, level = 1 }, function()
  local mt = {}
  local o = setmetatable({}, mt)
  mt.__close = function() while true do end end
  table.sort({ 3, 1, 2 }, function(a, b)
    local x <close> = o
    while true do end
  end)
end)
"#;

#[test]
#[ignore = "run in a child process by a_stuck_check_job_ends_queued_jobs_and_the_state_is_replaced"]
fn child_stuck_job() {
    let Some(dir) = child_dir() else { return }; // skip-guard: a role: runs only when its test sets its variable
    let scratch = Scratch::at(&dir);
    scratch.script("commands", COMMANDS);
    let fifo = dir.join("blocked-check.fifo");
    rustix::fs::mkfifoat(
        rustix::fs::CWD,
        &fifo,
        rustix::fs::Mode::RUSR | rustix::fs::Mode::WUSR,
    )
    .expect("create blocked-check FIFO");
    let path = serde_json::to_string(&fifo.to_string_lossy()).expect("FIFO path");
    let close = format!(
        "mt.__close = function() local f = io.open({path}, 'r'); if f then f:read(1); f:close() end end"
    );
    scratch.script(
        "spin",
        &SPIN.replace("mt.__close = function() while true do end end", &close),
    );
    let clock = ManualClock::new(DEFAULT_BASE);
    let mut options = scratch.options();
    options.lua_watchdog_clock = Some(clock.shared());
    let running = Running::start(options);
    let started = running.started.clone();
    let ping = |started: &Started| call(started, "ok.ping", &json!({}));
    assert_eq!(ping(&started).expect("ping").value, json!("pong"));

    let spinner = {
        let started = started.clone();
        std::thread::spawn(move || call(&started, "spin.close", &json!({})))
    };
    // The FIFO open confirms the budget-tripped close handler is blocked.
    // Hold its writer open and wait for the second job to enter the queue.
    let _blocked = hold_hook(&fifo);
    let lua = &started.engine.lua;
    assert_eq!(lua.sample_watchdog(), Some(0), "first observation");
    let before = lua.check_jobs_sent_for_test().expect("check state");
    let queued = {
        let started = started.clone();
        std::thread::spawn(move || ping(&started))
    };
    wait_for("the second check job to be queued", || {
        lua.check_jobs_sent_for_test().is_some_and(|n| n > before)
    });
    let mut elapsed = Duration::ZERO;
    while elapsed < CHECK_BOUND {
        clock.advance(TICK);
        elapsed += TICK;
        assert_eq!(
            lua.sample_watchdog(),
            Some(usize::from(elapsed >= CHECK_BOUND)),
            "{elapsed:?} since first observation"
        );
    }
    let stuck = spinner.join().expect("spinner").expect_err("stuck job");
    assert!(stuck.to_string().contains("got stuck"), "{stuck}");
    assert!(
        stuck
            .to_string()
            .contains("past its instruction limit or a stop"),
        "{stuck}"
    );
    let queued = queued.join().expect("queued").expect_err("queued job");
    assert!(
        queued.to_string().contains("was ended before it finished"),
        "{queued}"
    );
    let r = wait_disabled(&started, "spin");
    assert!(
        r["note"]
            .as_str()
            .unwrap_or_default()
            .contains("held the check thread past its limits; state replaced (1 of 3)"),
        "{r:#}"
    );
    assert_eq!(r["fix"], "teapot scripts reload", "{r:#}");
    let health = health_scripts(&started);
    assert_eq!(health["disabled"], json!(1), "{health:#}");
    // The fresh state runs the other script's command; the stuck one's is
    // gone with its script.
    wait_for("ping on the fresh state", || {
        ping(&started).is_ok_and(|done| done.value == json!("pong"))
    });
    assert!(call(&started, "spin.close", &json!({})).is_err());
    let stopped = running.stop();
    assert!(stopped.proxy.quiescent);
    println!("CHILD DONE");
}

#[test]
fn a_stuck_check_job_ends_queued_jobs_and_the_state_is_replaced() {
    let tmp = tempfile::tempdir().expect("tempdir");
    in_child("child_stuck_job", tmp.path());
}

/// A command in a long native call: a pattern that backtracks on a large
/// string. No instruction runs while `string.find` works, so no limit
/// trips; the fixed bound (`check-stuck-after-ms`, at its least, 1 s) finds it.
const NATIVE: &str = r#"local t = require("teapot")
t.command("spin.native", { help = "A long native call", mutates = false, level = 1 }, function()
  local s = string.rep("a", 20000)
  return string.find(s, string.rep("a-", 12) .. "b")
end)
"#;

#[test]
#[ignore = "run in a child process by a_long_native_call_in_a_check_job_is_stuck_after_the_fixed_bound"]
fn child_native_job() {
    let Some(dir) = child_dir() else { return }; // skip-guard: a role: runs only when its test sets its variable
    let scratch = Scratch::with_lua(&dir, "check-stuck-after-ms = 1000\n");
    scratch.script("commands", COMMANDS);
    scratch.script("native", NATIVE);
    let running = Running::start(scratch.options());
    let started = running.started.clone();
    let ping = |started: &Started| call(started, "ok.ping", &json!({}));
    assert_eq!(ping(&started).expect("ping").value, json!("pong"));
    let stuck = call(&started, "spin.native", &json!({})).expect_err("stuck job");
    let text = stuck.to_string();
    assert!(
        text.contains("ran longer than 1000 ms in one resume or compile (lua.check-stuck-after-ms"),
        "{text}"
    );
    let r = wait_disabled(&started, "native");
    assert!(
        r["note"]
            .as_str()
            .unwrap_or_default()
            .contains("held the check thread past its limits; state replaced (1 of 3)"),
        "{r:#}"
    );
    wait_for("ping on the fresh state", || {
        ping(&started).is_ok_and(|done| done.value == json!("pong"))
    });
    let stopped = running.stop();
    assert!(stopped.proxy.quiescent);
    println!("CHILD DONE");
}

#[test]
fn a_long_native_call_in_a_check_job_is_stuck_after_the_fixed_bound() {
    let tmp = tempfile::tempdir().expect("tempdir");
    in_child("child_native_job", tmp.path());
}

/// Runs `name` (an ignored test above) in a child process with `dir` in the
/// environment; fails when it did not pass.
fn in_child(name: &str, dir: &Path) {
    let out = teapot_test_support::role_command(name)
        .args(["--ignored", "--nocapture", "--test-threads=1"])
        .env(CHILD_VAR, dir)
        .stdin(Stdio::null())
        .output()
        .expect("run child");
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        out.status.success(),
        "child {name} failed ({:?}):\n{text}",
        out.status
    );
    assert!(
        text.contains("CHILD DONE"),
        "child {name} did not run:\n{text}"
    );
}
