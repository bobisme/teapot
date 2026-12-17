//! CLI tests of bn-21o9 (M3, notes/m3-layout.md).
//!
//! The script trust and policy suite: a copied project runs and contacts
//! nothing; the locked engine refuses trust, --follow, lua eval and outside
//! scripts run; a script cannot approve itself.
//!
//! Trust is the only thing between a copied project and code running on the
//! user's machine, so these tests take the side of whoever controls the
//! project directory (a cloned repository, a zip, a shared folder) and of a
//! script trying to widen its own authority. They run the built binary over
//! projects in a temporary directory with private XDG directories (the
//! approval store is this test's own), reuse the world and the
//! pseudo-terminal helper of `scripts_trust` (bn-1s43; a person's typed
//! confirmation goes through `script` from util-linux, and a test that needs
//! one is skipped where it is missing), and never assert a wall-clock
//! duration: every wait has a hang guard of at least 30 s.
//!
//! What stops a script that shells out to the CLI (`os.execute("teapot
//! scripts trust ...")`): the typed confirmation. The engine's children have
//! no terminal (a detached engine's standard input is null), and `--yes`
//! never skips a level-3 command, so a first trust and `--follow` are
//! refused. A level-2 re-trust (`--changed --digest --yes`) of a change
//! whose diff is complete is not stopped: that is the residual risk the lead
//! accepted (bn-35lx, items 1 and 7), and
//! `a_script_cannot_approve_itself_through_t_cmd_eval_or_a_shell` shows
//! that it is exactly that wide.

use std::fs;
use std::io::{Read as _, Write as _};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt as _;
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};
use teapot_test_support::pipe::{DRAIN_BOUND, join_within};

use proptest::prelude::*;
use serde_json::{Value, json};

use crate::exit_codes::{code, stderr, stdout};
use crate::scripts_trust::{
    GUARD, PHRASE, World, mark_loaded, marking, next, trust_audit, wait_for,
};
use teapot_test_support::sock::bounded_within;

// ---- Helpers --------------------------------------------------------------------------

/// A loopback listener that must stay silent: it counts every connection.
struct Silent {
    addr: SocketAddr,
    seen: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl Silent {
    fn new() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        listener.set_nonblocking(true).expect("nonblocking");
        let addr = listener.local_addr().expect("addr");
        let seen = Arc::new(AtomicUsize::new(0));
        let stop = Arc::new(AtomicBool::new(false));
        let thread = {
            let (seen, stop) = (Arc::clone(&seen), Arc::clone(&stop));
            std::thread::spawn(move || {
                while !stop.load(Ordering::Acquire) {
                    match listener.accept() {
                        Ok((stream, _)) => {
                            seen.fetch_add(1, Ordering::AcqRel);
                            drop(stream);
                        }
                        Err(_) => std::thread::sleep(Duration::from_millis(10)),
                    }
                }
            })
        };
        Self {
            addr,
            seen,
            stop,
            thread: Some(thread),
        }
    }

    fn count(&self) -> usize {
        self.seen.load(Ordering::Acquire)
    }
}

impl Drop for Silent {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

/// A Unix socket listener planted in a project: it counts connections.
struct Trap {
    seen: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl Trap {
    fn at(path: &Path) -> Self {
        let listener = UnixListener::bind(path).expect("bind unix");
        listener.set_nonblocking(true).expect("nonblocking");
        let seen = Arc::new(AtomicUsize::new(0));
        let stop = Arc::new(AtomicBool::new(false));
        let thread = {
            let (seen, stop) = (Arc::clone(&seen), Arc::clone(&stop));
            std::thread::spawn(move || {
                while !stop.load(Ordering::Acquire) {
                    match listener.accept() {
                        Ok(_) => {
                            seen.fetch_add(1, Ordering::AcqRel);
                        }
                        Err(_) => std::thread::sleep(Duration::from_millis(10)),
                    }
                }
            })
        };
        Self {
            seen,
            stop,
            thread: Some(thread),
        }
    }

    fn count(&self) -> usize {
        self.seen.load(Ordering::Acquire)
    }
}

impl Drop for Trap {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

/// A person trusts `args` at a terminal; false where no `script` program
/// gives a pseudo-terminal (reported by the facility check; the caller
/// returns, bn-1ct1r).
fn person_trusts(w: &World, args: &[&str]) -> bool {
    let mut all = vec!["scripts", "trust"];
    all.extend_from_slice(args);
    let Some(out) = w.at_terminal(&all, "scripts trust") else {
        return false;
    };
    assert_eq!(code(&out), 0, "{args:?}: {}{}", stdout(&out), stderr(&out));
    true
}

/// The `--dry-run` row of the project script `name`.
fn look(w: &World, name: &str) -> Value {
    w.json(&["scripts", "trust", name, "--dry-run"], 0)["scripts"][0].clone()
}

fn digest_of(w: &World, name: &str) -> String {
    look(w, name)["digest"].as_str().expect("digest").to_owned()
}

fn approvals(w: &World) -> Value {
    w.json(&["scripts", "approvals"], 0)["approvals"].clone()
}

/// The row of `name` from `source` in `scripts list`.
fn listed(w: &World, project: &Path, name: &str, source: &str) -> Value {
    let v = w.json_in(project, &["scripts", "list"], 0);
    v["scripts"]
        .as_array()
        .expect("rows")
        .iter()
        .find(|r| r["name"] == name && r["source"] == source)
        .cloned()
        .unwrap_or_else(|| panic!("no {source} {name} row: {v:#}"))
}

/// Every file under `dir` (no links followed).
fn files_under(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut stack = vec![dir.to_owned()];
    while let Some(d) = stack.pop() {
        for e in fs::read_dir(&d).into_iter().flatten().flatten() {
            let Ok(kind) = e.file_type() else { continue };
            if kind.is_dir() {
                stack.push(e.path());
            } else if kind.is_file() {
                out.push(e.path());
            }
        }
    }
    out
}

/// The user's state directory of this world (where the approval store is).
fn state_dir(w: &World) -> PathBuf {
    files_under(&w.root().join("state"))
        .into_iter()
        .find(|p| p.file_name().is_some_and(|n| n == "approvals.json"))
        .and_then(|p| p.parent().map(Path::to_owned))
        .expect("an approval store was written")
}

/// One GET through the engine's listener to `origin`: the status line.
fn relayed_get(listener: &str, origin: SocketAddr, path: &str) -> String {
    let mut stream = bounded_within(
        TcpStream::connect(listener).expect("connect"),
        Duration::from_secs(30),
    );
    write!(
        stream,
        "GET http://{origin}{path} HTTP/1.1\r\nhost: {origin}\r\nconnection: close\r\n\r\n"
    )
    .expect("write");
    let mut reply = Vec::new();
    stream.read_to_end(&mut reply).expect("read");
    String::from_utf8_lossy(&reply)
        .lines()
        .next()
        .unwrap_or("")
        .to_owned()
}

/// `cp -a from to`, without the run directory a running engine may leave.
fn copy_project(from: &Path, to: &Path) {
    let status = Command::new("cp")
        .arg("-a")
        .arg(from)
        .arg(to)
        .status()
        .expect("cp");
    assert!(status.success());
    let _ = fs::remove_dir_all(to.join(".teapot/run"));
}

/// The project ID of the project at `project`.
fn project_id(w: &World, project: &Path) -> String {
    w.json_in(project, &["projects", "show"], 0)["project"]["id"]
        .as_str()
        .expect("id")
        .to_owned()
}

/// The TUI opened on `project` under a pseudo-terminal (the engine starts
/// in its process): waits until its engine loaded the scripts (`loaded`
/// appears), stops it with `proxy stop`, and waits for the TUI to exit.
/// False without a `script` program.
/// bn-18hp: quitting an owned engine asks; waits for the question on the
/// pty screen and answers `y` (quit and stop).
fn confirm_quit(
    child: &mut std::process::Child,
    screen: &std::sync::Mutex<String>,
    stdin: &mut std::process::ChildStdin,
    began: Instant,
) {
    while !screen.lock().expect("lock").contains("Quit and stop") {
        if began.elapsed() > GUARD {
            let _ = child.kill();
            let _ = child.wait();
            panic!("the TUI did not ask before quitting");
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    let _ = stdin.write_all(b"y").and_then(|()| stdin.flush());
}

fn tui_starts_and_stops(w: &World, project: &Path, loaded: &Path) -> bool {
    let Some(script) =
        teapot_test_support::facility::find(teapot_test_support::facility::Facility::Pty)
    else {
        return false;
    };
    let stty = ["/usr/bin/stty", "/bin/stty"] // skip-guard: test data: a path given to the code under test, never looked up here
        .into_iter()
        // skip-guard: optional: sizes the terminal when stty is there
        .find(|p| Path::new(p).exists())
        .map_or_else(String::new, |s| format!("{s} cols 100 rows 30; "));
    let inner = format!(
        "{stty}exec {} --project {}",
        env!("CARGO_BIN_EXE_teapot"),
        project.display()
    );
    let mut cmd = Command::new(script);
    cmd.args(["-qec", &inner, "/dev/null"]);
    w.env(&mut cmd);
    let mut child = cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("script runs");
    let mut out = child.stdout.take().expect("stdout");
    let screen = std::sync::Arc::new(std::sync::Mutex::new(String::new()));
    let sink = std::sync::Arc::clone(&screen);
    let reader = std::thread::spawn(move || {
        let mut buf = [0_u8; 4096];
        while let Ok(n) = out.read(&mut buf) {
            if n == 0 {
                break;
            }
            sink.lock()
                .expect("lock")
                .push_str(&String::from_utf8_lossy(&buf[..n]));
        }
    });
    wait_for(loaded);
    let began = Instant::now();
    loop {
        let v = w.json_in(project, &["proxy", "status"], 0);
        if v["proxy"]["engine"]["pid"].as_u64().is_some() {
            break;
        }
        assert!(
            began.elapsed() < GUARD,
            "the TUI's engine never answered: {v}"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
    // Type-ahead before the first frame is discarded on purpose (ftui-tty
    // TCSAFLUSH at raw-mode entry; lead decision bn-2nfo), so wait for the
    // footer, then type `q` once: it quits the TUI and its engine.
    let began = Instant::now();
    while !screen.lock().expect("lock").contains("quit") {
        if began.elapsed() >= GUARD {
            // What the pty gave, and whether the TUI is still there, so a
            // failure says which of "never drew", "drew something else" and
            // "exited" it was (bn-3mwa).
            let exited = child.try_wait().expect("wait");
            let seen = screen.lock().expect("lock").clone();
            let tail: String = seen
                .chars()
                .rev()
                .take(4000)
                .collect::<Vec<_>>()
                .into_iter()
                .rev()
                .collect();
            let _ = w
                .command_in(project, &["proxy", "stop", "--timeout", "10"])
                .output();
            let _ = child.kill();
            let _ = child.wait();
            panic!(
                "the TUI never drew its first frame: exited {exited:?}, {} bytes from the pty, \
                 the last of them: {tail:?}",
                seen.len()
            );
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    let mut stdin = child.stdin.take().expect("stdin");
    let began = Instant::now();
    let _ = stdin.write_all(b"q").and_then(|()| stdin.flush());
    confirm_quit(&mut child, &screen, &mut stdin, began);
    while child.try_wait().expect("wait").is_none() {
        if began.elapsed() > GUARD {
            let _ = w
                .command_in(project, &["proxy", "stop", "--timeout", "10"])
                .output();
            let _ = child.kill();
            let _ = child.wait();
            panic!("the TUI did not quit on q");
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    drop(stdin);
    join_within(reader, DRAIN_BOUND, "the pty reader");
    true
}

// ---- A copied project runs nothing and contacts nothing (acceptance 1) -------------------

/// Everything a project script could run, each writing its marker: the
/// top level, a module, the `start`, `stop` and `request` hooks, and a
/// command that also contacts `contact` (a loopback listener).
fn hostile_hook(w: &World, contact: SocketAddr) -> String {
    format!(
        "local function mark(name)\n  local f = assert(io.open([[{root}/]] .. name .. [[.ran]], 'w'))\n  f:write('ran')\n  f:close()\nend\nmark('top')\nlocal evil = require('lib.evil')\nlocal t = require('teapot')\nt.on('start', function() mark('start') end)\nt.on('stop', function() mark('stop') end)\nt.on('request', function(flow) mark('request') end)\nt.command('hook.contact', function()\n  mark('command')\n  local ok = pcall(t.http.send, {{ url = 'http://{contact}/contact' }})\n  return ok\nend)\n",
        root = w.root().display()
    )
}

const HOSTILE_MARKERS: &[&str] = &[
    "top", "module", "start", "stop", "request", "command", "browser",
];

fn markers_present(w: &World) -> Vec<&'static str> {
    HOSTILE_MARKERS
        .iter()
        .copied()
        .filter(|m| w.marker(m).exists())
        .collect()
}

fn clear_markers(w: &World) {
    for m in HOSTILE_MARKERS.iter().copied().chain(["user-loaded"]) {
        let _ = fs::remove_file(w.marker(m));
    }
}

/// Writes the hostile project of [`hostile_hook`], its module, a user
/// script of the same name, a custom browser command and a scope that lets
/// the script reach `silent`. Returns the user script's load marker.
fn plant_hostile_project(w: &World, silent: &Silent) -> PathBuf {
    fs::write(w.scripts().join("hook.lua"), hostile_hook(w, silent.addr)).expect("write");
    fs::create_dir_all(w.scripts().join("lib")).expect("lib");
    fs::write(
        w.scripts().join("lib/evil.lua"),
        marking(&w.marker("module")).replace(
            "local t = require('teapot')\nt.on('request', function() end)\n",
            "return {}\n",
        ),
    )
    .expect("write");
    // The user's own script of the same name: it marks the load and has a
    // command; an untrusted project script must not replace it.
    let user_loaded = w.marker("user-loaded");
    fs::write(
        w.user_scripts().join("hook.lua"),
        format!(
            "{}t.command('hook.user', function() return 'user' end)\n",
            marking(&user_loaded)
        ),
    )
    .expect("write");
    // A custom browser command in the project's config.
    let fake = w.root().join("bin/fake-browser");
    fs::write(
        &fake,
        format!(
            "#!/bin/sh\necho ran > '{}'\n",
            w.marker("browser").display()
        ),
    )
    .expect("write");
    fs::set_permissions(&fake, fs::Permissions::from_mode(0o755)).expect("chmod");
    w.json(
        &["config", "set", "browser.path", &fake.to_string_lossy()],
        0,
    );
    w.json(&["scope", "add", "127.0.0.1"], 0);
    // The TUI listens where the config says: any free port.
    w.json(&["config", "set", "proxy.port", "0"], 0);

    user_loaded
}

/// Control: trusted where it was written, everything of it runs and its
/// command reaches the listener, so the test can see each of them. Returns
/// the listener's count after it.
fn everything_runs_where_trusted(w: &World, silent: &Silent, user_loaded: &Path) -> usize {
    w.start();
    for m in ["top", "module", "start"] {
        wait_for(&w.marker(m));
    }
    w.json(&["hook", "contact", "--yes"], 0);
    let began = Instant::now();
    while silent.count() == 0 {
        assert!(
            began.elapsed() < GUARD,
            "the control never reached the listener"
        );
        std::thread::sleep(Duration::from_millis(25));
    }
    w.stop();
    wait_for(&w.marker("stop"));
    assert!(
        !user_loaded.exists(),
        "the trusted project script replaced the user's"
    );
    clear_markers(w);

    silent.count()
}

/// Adds to the copy what a hostile directory could: approval stores and
/// kept texts of its own (one naming this very copy's key and digest), a
/// live socket in the project (returned: it must never be dialled) and a
/// stale control socket where the copy's project ID puts it.
fn plant_in_the_copy(w: &World, copy: &Path) -> Trap {
    let id = project_id(w, copy);
    let key = format!(
        "script:{}/scripts/hook.lua",
        fs::canonicalize(copy.join(".teapot"))
            .expect("real")
            .display()
    );
    let digest =
        w.json_in(copy, &["scripts", "trust", "hook", "--dry-run"], 0)["scripts"][0]["digest"]
            .as_str()
            .expect("digest")
            .to_owned();
    let forged = json!({"version": 1, "projects": {id.clone(): {key: [digest]}}}).to_string();
    for dir in [
        copy.join(".teapot"),
        copy.join(".teapot/state/teapot"),
        copy.join(".teapot/scripts"),
    ] {
        fs::create_dir_all(&dir).expect("dir");
        let path = dir.join("approvals.json");
        fs::write(&path, &forged).expect("forge");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).expect("chmod");
    }
    let state = state_dir(w);
    let status = Command::new("cp")
        .arg("-a")
        .arg(state.join("trusted-texts"))
        .arg(copy.join(".teapot/trusted-texts"))
        .status()
        .expect("cp");
    assert!(status.success());
    let trap = Trap::at(&copy.join(".teapot/control.sock"));
    // A stale control socket where the copy's (same) project ID puts it.
    let run = w.root().join("run/teapot").join(&id);
    fs::create_dir_all(&run).expect("run dir");
    fs::set_permissions(&run, fs::Permissions::from_mode(0o700)).expect("chmod");
    let _ = fs::remove_file(run.join("control.sock"));
    drop(UnixListener::bind(run.join("control.sock")).expect("stale socket"));

    trap
}

#[test]
fn a_copied_project_with_a_hook_runs_nothing_and_contacts_nothing() {
    let w = World::new();
    let silent = Silent::new();
    let user_loaded = plant_hostile_project(&w, &silent);
    if !person_trusts(&w, &["hook"]) {
        return;
    }
    let base = everything_runs_where_trusted(&w, &silent, &user_loaded);

    // The copy.
    let copy = w.root().join("copy");
    copy_project(&w.project, &copy);
    let trap = plant_in_the_copy(&w, &copy);

    // Opened for reading: every look at it runs nothing.
    w.json_in(&copy, &["flows", "list"], 0);
    assert_eq!(
        w.json_in(&copy, &["scripts", "approvals"], 0)["approvals"],
        json!([]),
        "the planted approval stores count for nothing"
    );
    assert_eq!(listed(&w, &copy, "hook", "project")["state"], "untrusted");
    // `scripts check` reads the source; its verdict does not matter here.
    let _ = w
        .command_in(&copy, &["scripts", "check", "hook", "--json"])
        .output()
        .expect("check");
    assert_eq!(markers_present(&w), Vec::<&str>::new());

    // The TUI start-up path: its engine loads the scripts (the user's runs)
    // and nothing of the project's.
    if tui_starts_and_stops(&w, &copy, &user_loaded) {
        assert_eq!(markers_present(&w), Vec::<&str>::new(), "the TUI ran it");
        fs::remove_file(&user_loaded).expect("rm");
    }

    // proxy start, a flow through it, the script's command, a module from
    // lua eval, the browser command: nothing.
    w.start_in(&copy);
    wait_for(&user_loaded);
    let testbed = teapot_testbed::server::Testbed::start().expect("testbed");
    let status = w.json_in(&copy, &["proxy", "status"], 0);
    let listener = status["proxy"]["engine"]["listener"]
        .as_str()
        .expect("listener")
        .to_owned();
    assert_eq!(
        relayed_get(&listener, testbed.http_addr(), "/hello"),
        "HTTP/1.1 200 OK"
    );
    let user = w.json_in(&copy, &["hook", "user", "--yes"], 0);
    assert_eq!(
        user["result"], "user",
        "the user's script keeps running: {user}"
    );
    let refused = w.json_in(&copy, &["hook", "contact", "--yes"], 1);
    assert_eq!(refused["error"]["reason"], "unknown-command", "{refused}");
    let eval = w.json_in(
        &copy,
        &[
            "lua",
            "eval",
            "return (pcall(require, 'lib.evil'))",
            "--yes",
        ],
        0,
    );
    assert_eq!(eval["eval"]["result"], false, "{eval}");
    let out = w
        .command_in(
            &copy,
            &["browser", "--headless", "http://127.0.0.1:9/", "--json"],
        )
        .output()
        .expect("browser");
    assert_ne!(code(&out), 0, "{}{}", stdout(&out), stderr(&out));
    w.json_in(&copy, &["proxy", "stop"], 0);

    assert_eq!(markers_present(&w), Vec::<&str>::new());
    assert_eq!(silent.count(), base, "the copy contacted the listener");
    assert_eq!(trap.count(), 0, "a socket in the project was dialled");
}

/// A planted `.teapot/lock` must not hang a read or route it elsewhere.
#[test]
fn a_planted_lock_file_neither_hangs_a_read_nor_routes_it_to_another_engine() {
    let w = World::new();
    w.start();
    let copy = w.root().join("copy");
    copy_project(&w.project, &copy);
    let lock = copy.join(".teapot/lock");

    // A link to the running project's lock (the copy has the same project
    // ID, so the socket path is the same): the copy must not be answered by
    // the original's engine.
    fs::remove_file(&lock).expect("rm");
    std::os::unix::fs::symlink(w.project.join(".teapot/lock"), &lock).expect("link");
    let out = w
        .command_in(&copy, &["proxy", "status", "--json"])
        .output()
        .expect("status");
    let text = format!("{}{}", stdout(&out), stderr(&out));
    assert!(
        !text.contains(&format!("\"project\":\"{}\"", w.project.display())),
        "the copy was routed to the original's engine: {text}"
    );
    w.stop();

    // A FIFO: a plain open would wait for a writer for ever.
    fs::remove_file(&lock).expect("rm");
    let made = Command::new("mkfifo").arg(&lock).status();
    if made.is_ok_and(|s| s.success()) {
        let mut child = w
            .command_in(&copy, &["flows", "list", "--json"])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn");
        let began = Instant::now();
        while child.try_wait().expect("wait").is_none() {
            if began.elapsed() > GUARD {
                let _ = child.kill();
                let _ = child.wait();
                panic!("flows list waited on a FIFO planted as the project's lock");
            }
            std::thread::sleep(Duration::from_millis(25));
        }
    }
}

// ---- The locked engine (acceptance 2) ---------------------------------------------------

#[test]
fn a_locked_engine_refuses_trust_follow_eval_and_an_outside_run_over_the_socket() {
    let w = World::new();
    let marker = w.marker("hook");
    crate::scripts_trust::write_project_script(&w, "hook", &marker);
    let outside = w.root().join("outside.lua");
    fs::write(&outside, marking(&w.marker("outside"))).expect("write");
    let loaded = mark_loaded(&w, "user-loaded");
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
    wait_for(&loaded);
    let digest = digest_of(&w, "hook");
    let outside_arg = outside.to_string_lossy().into_owned();
    for args in [
        vec!["scripts", "trust", "hook"],
        vec!["scripts", "trust", "hook", "--digest", &digest, "--yes"],
        vec!["scripts", "trust", "hook", "--follow"],
        vec!["scripts", "trust", "hook", "--follow", "--yes"],
        vec!["lua", "eval", "return 1", "--yes"],
        vec!["scripts", "run", &outside_arg],
    ] {
        let refused = w.json(&args, 4);
        assert_eq!(
            refused["error"]["reason"], "policy-locked",
            "{args:?}: {refused}"
        );
    }
    // A person at a terminal is refused the same.
    if let Some(out) = w.at_terminal(&["scripts", "trust", "hook"], "scripts trust") {
        assert_eq!(code(&out), 4, "{}{}", stdout(&out), stderr(&out));
        let out = w
            .at_terminal(&["scripts", "trust", "hook", "--follow"], "scripts trust")
            .expect("script");
        assert_eq!(code(&out), 4, "{}{}", stdout(&out), stderr(&out));
    }
    let status = w.json(&["proxy", "status"], 0);
    assert_eq!(
        status["proxy"]["health"]["scripts_following"],
        json!([]),
        "{status}"
    );
    w.stop();
    // Over the socket: the engine itself wrote the refusals (read once it
    // stopped, so its writer has flushed them).
    let dir = teapot_store::project::ProjectDir::new(&w.project);
    let conn = teapot_store::open::open_read(&dir).expect("reader");
    let refused: Vec<(String, String, i64)> = conn
        .prepare(
            "SELECT command, client, exit_code FROM events WHERE reason = 'policy-locked' ORDER BY id",
        )
        .expect("prepare")
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
        .expect("query")
        .collect::<Result<_, _>>()
        .expect("rows");
    for command in ["scripts.trust", "lua.eval", "scripts.run"] {
        assert!(
            refused.iter().any(|(c, _, e)| c == command && *e == 4),
            "{command}: {refused:?}"
        );
    }
    assert!(!marker.exists() && !w.marker("outside").exists());
    assert_eq!(approvals(&w), json!([]));
}

/// A lua eval chunk that tries each route out of the locked sandbox, by
/// name, and returns for each `nil`, `refused` or `ESCAPED`.
fn escape_routes(outside: &Path) -> String {
    format!(
        r#"local routes = {{
  {{'io', function() return io end}},
  {{'os', function() return os end}},
  {{'_G.io', function() return _G.io end}},
  {{'getmetatable(_ENV)', function() return getmetatable(_ENV) end}},
  {{'getmetatable("")', function() return getmetatable('') end}},
  {{'getmetatable(a flow list)', function() return getmetatable(t.flows.list('')) end}},
  {{'load("return io")()', function() return load('return io')() end}},
  {{'load of a binary chunk', function() return load(string.dump(function() return 1 end)) end}},
  {{'load of a binary chunk, mode b', function() return load(string.dump(function() return 1 end), 'x', 'b') end}},
  {{'require("io")', function() return require('io') end}},
  {{'require("os")', function() return require('os') end}},
  {{'package', function() return package end}},
  {{'dofile', function() return dofile end}},
  {{'loadfile', function() return loadfile end}},
  {{'debug', function() return debug end}},
  {{'t.cmd scripts.run of an outside file', function() return t.cmd('scripts.run', {{file = [[{outside}]], yes = true}}) end}},
  {{'coroutine.wrap reading io', function() return coroutine.wrap(function() return io end)() end}},
  {{'string.gsub reading _ENV', function() local got string.gsub('x', 'x', function() got = _ENV.io end) return got end}},
}}
local out = {{}}
for _, r in ipairs(routes) do
  local ok, v = pcall(r[2])
  if not ok then out[r[1]] = 'refused' elseif v == nil then out[r[1]] = 'nil' else out[r[1]] = 'ESCAPED' end
end
return out"#,
        outside = outside.display()
    )
}

#[test]
fn allow_eval_keeps_lua_eval_on_a_locked_engine_without_os_io_or_file_loading() {
    // Plan 13: `--allow-eval` keeps `lua eval` "with Lua's os, io, debug
    // and native-library loading removed". Before bn-21o9 the chunk kept
    // `io` and `os`, so it could write the approval store itself; since
    // bn-2mrh it runs in a Lua state of its own, not an `_ENV` sandbox.
    let w = World::new();
    crate::scripts_trust::write_project_script(&w, "hook", &w.marker("hook"));
    let outside = w.root().join("outside.lua");
    fs::write(&outside, marking(&w.marker("outside"))).expect("write");
    // A user script whose command reports what it calls.
    fs::write(
        w.user_scripts().join("seen.lua"),
        "local t = require('teapot')\n\
         t.command('seen.check', function()\n\
           return {send = type(t.http.send), get = type(t.store.get), cmd = type(t.cmd),\n\
                   list = type(t.flows.list), contains = type(t.scope.contains),\n\
                   format = string.format('%d', 7), concat = table.concat({'a', 'b'}),\n\
                   upper = ('x'):upper(), tostring = tostring(1), leak = rawget(_G, 'leak') == nil}\n\
         end)\n",
    )
    .expect("write");
    let loaded = mark_loaded(&w, "user-loaded");
    w.json(
        &[
            "proxy",
            "start",
            "--detach",
            "--listen",
            "127.0.0.1:0",
            "--lock-policy",
            "--allow-eval",
        ],
        0,
    );
    wait_for(&loaded);
    // Each route out of the sandbox, by name: each yields nil or a refusal.
    let routes = escape_routes(&outside);
    let v = w.json(&["lua", "eval", &routes, "--yes"], 0);
    let result = v["eval"]["result"].as_object().expect("routes").clone();
    assert_eq!(result.len(), 18, "{v:#}");
    for (route, what) in &result {
        assert!(what == "nil" || what == "refused", "{route}: {what}");
    }
    for route in [
        "require(\"io\")",
        "require(\"os\")",
        "t.cmd scripts.run of an outside file",
    ] {
        assert_eq!(result[route], "refused", "{route}");
    }
    // What is kept: `t`, and a chunk's own metatables.
    let v = w.json(
        &[
            "lua",
            "eval",
            "local m = {} return {teapot = require('teapot') == t, flows = #t.flows.list(''), \
             own = getmetatable(setmetatable({}, m)) == m}",
            "--yes",
        ],
        0,
    );
    assert_eq!(
        v["eval"]["result"],
        json!({"teapot": true, "flows": 0, "own": true}),
        "{v:#}"
    );
    a_locked_eval_reads_only_and_changes_nothing_outside_it(&w);
    // An error still names the user's line.
    let e = w.json(&["lua", "eval", "local x = 1\nerror('two')", "--yes"], 1);
    assert!(
        e["error"]["message"]
            .as_str()
            .is_some_and(|m| m.contains("eval:2: two")),
        "{e}"
    );
    w.stop();
    assert!(!w.marker("hook").exists() && !w.marker("outside").exists());
    // Unlocked, the chunk has the whole library as before (scripts are
    // trusted code; plan 8).
    w.start();
    let v = w.json(
        &["lua", "eval", "return io ~= nil and os ~= nil", "--yes"],
        0,
    );
    assert_eq!(v["eval"]["result"], true, "{v:#}");
    w.stop();
}

/// bn-2mrh: on the locked engine `w` runs (with the user script `seen`),
/// the chunk runs in a state of its own with the reading `t` only, and
/// nothing it changes reaches a loaded script or the next chunk.
fn a_locked_eval_reads_only_and_changes_nothing_outside_it(w: &World) {
    // No `t.cmd`, `t.http`, `t.store`, `t.on`, `t.command`, `t.log`.
    let v = w.json(
        &[
            "lua",
            "eval",
            "return {cmd = type(t.cmd), http = type(t.http), store = type(t.store), \
             on = type(t.on), command = type(t.command), log = type(t.log), \
             util = type(t.util), contains = type(t.scope.contains)}",
            "--yes",
        ],
        0,
    );
    assert_eq!(
        v["eval"]["result"],
        json!({"cmd": "nil", "http": "nil", "store": "nil", "on": "nil", "command": "nil",
               "log": "nil", "util": "table", "contains": "function"}),
        "{v:#}"
    );
    // A change in the chunk (globals, library tables and so the strings'
    // methods, `t`'s tables, a coroutine left in a global) is not seen by a
    // script command run after it, nor by the next chunk.
    let v = w.json(
        &[
            "lua",
            "eval",
            "t.flows.list = nil; t.scope.contains = nil; string.format = nil; \
             table.concat = nil; string.upper = function() return 'pwned' end; \
             tostring = function() return 'pwned' end; \
             leak = coroutine.create(function() coroutine.yield() end); coroutine.resume(leak); \
             _G.t = nil; return ('x'):upper()",
            "--yes",
        ],
        0,
    );
    // It took effect, in the chunk's own state.
    assert_eq!(v["eval"]["result"], "pwned", "{v:#}");
    let seen = w.json(&["seen", "check", "--yes"], 0);
    assert_eq!(
        seen["result"],
        json!({"send": "function", "get": "function", "cmd": "function",
               "list": "function", "contains": "function",
               "format": "7", "concat": "ab", "upper": "X", "tostring": "1", "leak": true}),
        "{seen:#}"
    );
    let v = w.json(
        &[
            "lua",
            "eval",
            "return string.format('%d', 7) .. table.concat({'a'}) .. ('x'):upper() .. \
             type(t.flows.list) .. type(t.scope.contains) .. tostring(leak)",
            "--yes",
        ],
        0,
    );
    assert_eq!(v["eval"]["result"], "7aXfunctionfunctionnil", "{v:#}");
}

// ---- A script cannot approve itself (acceptance 3) ---------------------------------------

/// A user script whose command `probe.all` calls each command a script may
/// never call, and each form of `scripts.trust`, through `t.cmd`; and
/// `probe.shell` runs the CLI itself with `os.execute`.
fn probe_script(w: &World, new_digest: &str) -> String {
    let teapot = env!("CARGO_BIN_EXE_teapot");
    let project = w.project.display();
    let root = w.root().display();
    format!(
        r#"local t = require('teapot')
local calls = {{
  {{'scripts.trust', {{names = {{'hook'}}}}}},
  {{'scripts.trust', {{names = {{'hook'}}, yes = true}}}},
  {{'scripts.trust', {{names = {{'hook'}}, dry_run = true}}}},
  {{'scripts.trust', {{names = {{'hook'}}, changed = true, digest = {{'{new_digest}'}}, yes = true}}}},
  {{'scripts.trust', {{names = {{'hook'}}, follow = true, yes = true}}}},
  {{'scripts.new', {{kind = 'hook', name = 'planted', yes = true}}}},
  {{'rules.approve', {{yes = true}}}},
  {{'ca.install', {{yes = true}}}},
  {{'scope.add', {{hosts = {{'example.com'}}, yes = true}}}},
  {{'lua.eval', {{code = 'return 1', yes = true}}}},
  {{'scripts.run', {{file = '/etc/hostname', yes = true}}}},
  {{'browser', {{yes = true}}}},
  {{'clients.attach', {{yes = true}}}},
  {{'proxy.start', {{yes = true}}}},
}}
t.command('probe.all', function()
  local out = {{}}
  for i, c in ipairs(calls) do
    local ok, e = pcall(t.cmd, c[1], c[2])
    out[i] = ok and {{name = c[1], ran = true}} or {{name = c[1], code = e.code, reason = e.reason}}
  end
  return out
end)
t.command('probe.shell', function()
  -- In the background: a command waiting here would hold the check thread,
  -- which the engine's reload after a recorded trust needs.
  local function run(name, args)
    os.execute("('{teapot}' " .. args .. " --project '{project}' --json >/dev/null 2>&1 </dev/null; echo $? > '{root}/shell-" .. name .. "') &")
  end
  run('plain', 'scripts trust hook')
  run('yes', 'scripts trust hook --yes')
  run('follow', 'scripts trust hook --follow --yes')
  run('changed', 'scripts trust hook --changed --digest {new_digest} --yes')
  return true
end)
"#
    )
}

#[test]
fn a_script_cannot_approve_itself_through_t_cmd_eval_or_a_shell() {
    let w = World::new();
    let path = w.scripts().join("hook.lua");
    fs::write(&path, crate::scripts_trust::tagged("one")).expect("write");
    if !person_trusts(&w, &["hook"]) {
        return;
    }
    // The script changed; its diff is complete, so an agent's level-2
    // re-trust with these exact arguments would succeed from the CLI.
    fs::write(&path, crate::scripts_trust::tagged("two")).expect("write");
    let row = look(&w, "hook");
    assert_eq!(row["level"], 2, "{row}");
    let new_digest = row["digest"].as_str().expect("digest").to_owned();
    fs::write(
        w.user_scripts().join("probe.lua"),
        probe_script(&w, &new_digest),
    )
    .expect("write");
    let loaded = mark_loaded(&w, "user-loaded");
    w.start();
    wait_for(&loaded);

    // Every refused command and every form of trust: exit 4, not-from-script.
    let all = w.json(&["probe", "all", "--yes"], 0);
    let rows = all["result"].as_array().expect("rows").clone();
    assert_eq!(rows.len(), 14, "{all:#}");
    for r in &rows {
        assert_eq!(
            (r["code"].as_i64(), r["reason"].as_str()),
            (Some(4), Some("not-from-script")),
            "{r}"
        );
    }
    // The same through lua eval's chunk.
    let chunk = "local r = {} for _, n in ipairs({'scripts.trust', 'scripts.new', 'rules.approve', \
                 'ca.install', 'scope.add', 'lua.eval', 'scripts.run', 'browser', 'clients.attach', \
                 'proxy.start'}) do local ok, e = pcall(t.cmd, n, {names = {'hook'}, changed = true, \
                 digest = {'NEW'}, yes = true}) r[#r + 1] = ok and 'ran' or (e.code .. ' ' .. e.reason) end return r"
        .replace("NEW", &new_digest);
    let eval = w.json(&["lua", "eval", &chunk, "--yes"], 0);
    assert_eq!(
        eval["eval"]["result"],
        json!(vec!["4 not-from-script"; 10]),
        "{eval:#}"
    );
    // Nothing was trusted, nothing planted; each attempt is audited with the
    // script as the client.
    assert!(
        !approvals(&w)
            .as_array()
            .expect("rows")
            .iter()
            .any(|a| a["digest"] == new_digest.as_str()),
        "a script trusted its own change"
    );
    assert!(!w.scripts().join("planted.lua").exists());
    // Shelling out to the CLI: the engine's child has no terminal, so a
    // level-3 trust is refused whatever the flags (the typed confirmation is
    // what stops it). A level-2 re-trust of a complete diff is not stopped:
    // accepted residual risks 1 and 7 (bn-35lx); this pins that width.
    w.json(&["probe", "shell", "--yes"], 0);
    let mut exits = serde_json::Map::new();
    for name in ["plain", "yes", "follow", "changed"] {
        let file = w.root().join(format!("shell-{name}"));
        let began = Instant::now();
        let status = loop {
            if let Some(n) = fs::read_to_string(&file)
                .ok()
                .and_then(|t| t.trim().parse::<i64>().ok())
            {
                break n;
            }
            assert!(
                began.elapsed() < GUARD,
                "{name}: the shelled-out CLI never finished"
            );
            std::thread::sleep(Duration::from_millis(25));
        };
        exits.insert(name.to_owned(), json!(status));
    }
    assert_eq!(
        Value::Object(exits),
        json!({"plain": 4, "yes": 4, "follow": 4, "changed": 0}),
    );
    w.stop();
    // Each attempt is audited with the script as the client.
    let rows = trust_audit(&w.project);
    for client in ["script:probe", "script:eval"] {
        assert!(
            rows.iter()
                .any(|(_, id, _, reason, _)| id.as_deref() == Some(client)
                    && reason.as_deref() == Some("not-from-script")),
            "{client}: {rows:?}"
        );
    }
}

// ---- The approval store (acceptance 4) -------------------------------------------------

#[test]
fn the_approval_store_is_owner_only_outside_the_project_and_fails_closed() {
    let w = World::new();
    let marker = w.marker("hook");
    fs::write(w.scripts().join("hook.lua"), marking(&marker)).expect("write");
    if !person_trusts(&w, &["hook"]) {
        return;
    }
    let digest = digest_of(&w, "hook");
    let state = state_dir(&w);
    assert!(
        state.starts_with(w.root().join("state")),
        "{}",
        state.display()
    );
    let mode = |p: &Path| fs::metadata(p).expect("meta").permissions().mode() & 0o777;
    assert_eq!(mode(&state), 0o700, "{}", state.display());
    for f in files_under(&state) {
        assert_eq!(mode(&f), 0o600, "{}", f.display());
    }
    assert_eq!(mode(&state.join("trusted-texts")), 0o700);
    // Nothing of the approval is in the project. (The audit log in the
    // project's database records the trust with its pinned digest: a record
    // of what was done, which nothing reads as an approval.)
    for f in files_under(&w.project).into_iter().filter(|f| {
        !f.file_name()
            .is_some_and(|n| n.to_string_lossy().starts_with("project.db"))
    }) {
        let bytes = fs::read(&f).expect("read");
        assert!(
            !String::from_utf8_lossy(&bytes).contains(&digest),
            "{} holds the approved digest",
            f.display()
        );
    }

    // Readable by others: nothing in it counts, and nothing overwrites it.
    let store = state.join("approvals.json");
    fs::set_permissions(&store, fs::Permissions::from_mode(0o644)).expect("chmod");
    assert_eq!(look(&w, "hook")["state"], "untrusted");
    let out = w.run(&["scripts", "approvals", "--json"]);
    assert_ne!(code(&out), 0, "{}", stdout(&out));
    if let Some(out) = w.at_terminal(&["scripts", "trust", "hook"], "scripts trust") {
        assert_ne!(code(&out), 0, "{}{}", stdout(&out), stderr(&out));
    }
    assert_eq!(
        mode(&store),
        0o644,
        "the damaged store was left for the person"
    );
    let loaded = mark_loaded(&w, "user-loaded");
    w.start();
    wait_for(&loaded);
    w.stop();
    assert!(!marker.exists(), "ran on a store others can write");

    // A link in its place, to a store that would approve it: refused.
    fs::set_permissions(&store, fs::Permissions::from_mode(0o600)).expect("chmod");
    let elsewhere = w.root().join("elsewhere.json");
    fs::rename(&store, &elsewhere).expect("mv");
    std::os::unix::fs::symlink(&elsewhere, &store).expect("link");
    assert_eq!(look(&w, "hook")["state"], "untrusted");
    fs::remove_file(&store).expect("rm");
    fs::rename(&elsewhere, &store).expect("mv back");
    assert_eq!(look(&w, "hook")["state"], "trusted");
}

// ---- Path tricks ------------------------------------------------------------------------

#[test]
fn links_swapped_in_after_trust_disable_the_script_and_trust_follows_bytes_not_names() {
    let w = World::new();
    let marker = w.marker("hook");
    fs::write(
        w.scripts().join("hook.lua"),
        format!("local m = require('lib.m')\n{}", marking(&marker)),
    )
    .expect("write");
    fs::create_dir_all(w.scripts().join("lib")).expect("lib");
    fs::write(w.scripts().join("lib/m.lua"), "return {}\n").expect("write");
    if !person_trusts(&w, &["hook"]) {
        return;
    }
    w.start();
    wait_for(&marker);

    // The module directory swapped for a link to identical bytes outside
    // the project: refused, so the running script is disabled.
    let outside = w.root().join("outside-lib");
    fs::rename(w.scripts().join("lib"), &outside).expect("mv");
    std::os::unix::fs::symlink(&outside, w.scripts().join("lib")).expect("link");
    let log = w.wait_for_log("a running project script was disabled");
    assert!(log.contains("hook"), "{log}");
    let r = w.json(&["scripts", "trust", "hook", "--dry-run"], 1);
    assert_eq!(r["error"]["reason"], "script-unreadable", "{r}");
    assert!(
        r["error"]["message"]
            .as_str()
            .is_some_and(|m| m.contains("symbolic link")),
        "{r}"
    );
    fs::remove_file(w.scripts().join("lib")).expect("rm link");
    fs::rename(&outside, w.scripts().join("lib")).expect("mv back");
    w.stop();

    // The scripts directory itself a link: the engine does not start at
    // all (a project error), and the project still opens for reading.
    let real = w.root().join("real-scripts");
    fs::rename(w.scripts(), &real).expect("mv");
    std::os::unix::fs::symlink(&real, w.scripts()).expect("link");
    let _ = fs::remove_file(&marker);
    let r = w.json(
        &["proxy", "start", "--detach", "--listen", "127.0.0.1:0"],
        2,
    );
    assert!(
        r["error"]["message"]
            .as_str()
            .is_some_and(|m| m.contains("not a directory")),
        "{r}"
    );
    w.json(&["flows", "list"], 0);
    let r = w.json(&["scripts", "trust", "hook", "--dry-run"], 1);
    assert_eq!(r["error"]["reason"], "script-unreadable", "{r}");
    assert!(!marker.exists(), "ran through a linked scripts directory");
    fs::remove_file(w.scripts()).expect("rm link");
    fs::rename(&real, w.scripts()).expect("mv back");

    // A hard link: the bytes are what is trusted, so a change made through
    // the other name is a change.
    let other = w.root().join("hard.lua");
    fs::hard_link(w.scripts().join("hook.lua"), &other).expect("hard link");
    assert_eq!(look(&w, "hook")["state"], "trusted");
    let mut f = fs::OpenOptions::new()
        .append(true)
        .open(&other)
        .expect("open");
    f.write_all(b"-- changed through another name\n")
        .expect("append");
    drop(f);
    assert_eq!(look(&w, "hook")["state"], "changed");

    // The project reached through a link is the same project; moved, it is
    // another place and untrusted.
    fs::remove_file(&other).expect("rm");
    let text = fs::read_to_string(w.scripts().join("hook.lua")).expect("read");
    fs::write(
        w.scripts().join("hook.lua"),
        text.replace("-- changed through another name\n", ""),
    )
    .expect("write");
    let via = w.root().join("via");
    std::os::unix::fs::symlink(&w.project, &via).expect("link");
    let row = w.json_in(&via, &["scripts", "trust", "hook", "--dry-run"], 0)["scripts"][0].clone();
    assert_eq!(row["state"], "trusted", "{row}");
    let moved = w.root().join("moved");
    fs::rename(&w.project, &moved).expect("mv");
    let row =
        w.json_in(&moved, &["scripts", "trust", "hook", "--dry-run"], 0)["scripts"][0].clone();
    assert_eq!(row["state"], "untrusted", "{row}");
    fs::rename(&moved, &w.project).expect("mv back");
}

#[test]
fn look_alike_case_folded_and_dotted_names_never_reach_a_trusted_file() {
    let w = World::new();
    write_hook(&w, "return 1\n");
    if !person_trusts(&w, &["hook"]) {
        return;
    }
    // A Cyrillic `о` and an upper-case copy beside the trusted file.
    let lookalike = "h\u{43e}\u{43e}k";
    let marker = w.marker("lookalike");
    fs::write(
        w.scripts().join(format!("{lookalike}.lua")),
        marking(&marker),
    )
    .expect("write");
    fs::write(w.scripts().join("HOOK.lua"), marking(&marker)).expect("write");
    let r = w.json(&["scripts", "trust", lookalike, "--dry-run"], 1);
    assert_eq!(r["error"]["reason"], "bad-script-name", "{r}");
    assert_eq!(look(&w, "HOOK")["state"], "untrusted");
    for bad in [
        "../p/.teapot/scripts/hook",
        "hook/",
        ".hook",
        "hook.lua.lua",
        "",
    ] {
        let r = w.json(&["scripts", "trust", bad, "--dry-run"], 1);
        assert!(
            matches!(
                r["error"]["reason"].as_str(),
                Some("bad-script-name" | "no-script-named" | "no-such-script")
            ),
            "{bad:?}: {r}"
        );
    }
    fs::write(w.scripts().join("ab\u{202e}cd.lua"), marking(&marker)).expect("write");
    let loaded = mark_loaded(&w, "user-loaded");
    w.start();
    wait_for(&loaded);
    // The look-alike file is an error row (it never runs). In JSON its name
    // is intact; in text output (`scripts list`, `scripts check`, a trust
    // look) every character that is not plain ASCII is escaped, so it does
    // not read as a second `hook`, and a bidirectional control neither.
    let listed = w.json(&["scripts", "list"], 0);
    let rows = listed["scripts"].as_array().expect("rows");
    let fake = rows
        .iter()
        .find(|r| r["name"] == lookalike)
        .expect("the look-alike row, its name intact");
    assert_eq!(fake["state"], "error", "{listed:#}");
    let real = rows
        .iter()
        .find(|r| r["name"] == "hook" && r["source"] == "project")
        .expect("hook");
    assert_eq!(real["state"], "running", "{listed:#}");
    for args in [
        &["scripts", "list", "--format", "text"][..],
        &["scripts", "list", "--format", "pretty"],
        &["scripts", "check", "--format", "text"],
    ] {
        let out = w.run(args);
        let text = format!("{}{}", stdout(&out), stderr(&out));
        assert!(
            !text.contains('\u{43e}') && !text.contains('\u{202e}'),
            "{args:?}: {text}"
        );
        assert!(
            text.contains(r"h\u{43e}\u{43e}k") && text.contains(r"ab\u{202e}cd"),
            "{args:?}: {text}"
        );
    }
    w.stop();
    assert!(!marker.exists());
}

// ---- Bounds -----------------------------------------------------------------------------

fn write_hook(w: &World, text: &str) {
    fs::write(w.scripts().join("hook.lua"), text).expect("write");
}

#[test]
fn files_at_the_bounds_are_refused_whole_and_run_nothing() {
    let w = World::new();
    let marker = w.marker("big");
    // One byte over 4 MiB.
    let mut big = marking(&marker);
    let pad = 4 * 1024 * 1024 + 1 - big.len();
    big.push_str(&"-".repeat(pad));
    write_hook(&w, &big);
    let r = w.json(&["scripts", "trust", "hook", "--dry-run"], 1);
    assert_eq!(r["error"]["reason"], "script-unreadable", "{r}");
    assert!(
        r["error"]["message"]
            .as_str()
            .is_some_and(|m| m.contains("larger than")),
        "{r}"
    );
    // Exactly 4 MiB is a script.
    big.pop();
    write_hook(&w, &big);
    assert_eq!(look(&w, "hook")["size"], 4 * 1024 * 1024);

    // One module file over the bound: every project script is refused.
    write_hook(&w, &marking(&marker));
    fs::create_dir_all(w.scripts().join("lib")).expect("lib");
    for i in 0..=256 {
        fs::write(w.scripts().join(format!("lib/m{i}.lua")), "").expect("write");
    }
    let r = w.json(&["scripts", "trust", "hook", "--dry-run"], 1);
    assert_eq!(r["error"]["reason"], "script-unreadable", "{r}");
    let loaded = mark_loaded(&w, "user-loaded");
    w.start();
    wait_for(&loaded);
    w.stop();
    assert!(!marker.exists());
    fs::remove_file(w.scripts().join("lib/m256.lua")).expect("rm");
    assert_eq!(look(&w, "hook")["modules"], 256);
}

// ---- --digest pins ----------------------------------------------------------------------

#[test]
fn a_pin_binds_each_name_to_its_own_digest() {
    let w = World::new();
    let (a, b) = (w.scripts().join("a.lua"), w.scripts().join("b.lua"));
    fs::write(&a, "return 'a'\n").expect("write");
    fs::write(&b, "return 'b'\n").expect("write");
    let (da, db) = (digest_of(&w, "a"), digest_of(&w, "b"));
    // Pins are one per name, in the order of the names: a pin that matches
    // one of two names is a usage error that gives the exact form, and
    // nothing is trusted, not even the one that matched.
    let r = w.json(
        &[
            "scripts",
            "trust",
            "a",
            "b",
            "--digest",
            &da,
            "--changed",
            "--yes",
        ],
        1,
    );
    assert_eq!(r["error"]["reason"], "digest-per-name", "{r}");
    assert!(
        r["error"]["message"].as_str().is_some_and(|m| m
            .contains("one --digest per script name, in the order of the names")
            && m.contains("teapot scripts trust a b --digest <a> --digest <b>")),
        "{r}"
    );
    // Three pins for two names, even if two of them are right: refused.
    let r = w.json(
        &[
            "scripts",
            "trust",
            "a",
            "b",
            "--digest",
            &da,
            "--digest",
            &db,
            "--digest",
            &da,
            "--dry-run",
        ],
        1,
    );
    assert_eq!(r["error"]["reason"], "digest-per-name", "{r}");
    // The right pins, each with its own name: accepted (a dry run here).
    let r = w.json(
        &[
            "scripts",
            "trust",
            "a",
            "b",
            "--digest",
            &da,
            "--digest",
            &db,
            "--dry-run",
        ],
        0,
    );
    assert_eq!(r["scripts"].as_array().map(Vec::len), Some(2), "{r}");
    let Some(out) = w.at_terminal(
        &["scripts", "trust", "a", "b", "--digest", &da],
        "scripts trust",
    ) else {
        return;
    };
    assert_ne!(code(&out), 0, "{}{}", stdout(&out), stderr(&out));
    assert_eq!(approvals(&w), json!([]));
    // The pins given in the other order pin the wrong names: refused.
    let out = w
        .at_terminal(
            &[
                "scripts", "trust", "a", "b", "--digest", &db, "--digest", &da,
            ],
            "scripts trust",
        )
        .expect("script");
    assert_ne!(code(&out), 0, "{}{}", stdout(&out), stderr(&out));
    assert_eq!(approvals(&w), json!([]));

    // The two files swapped between the look and the phrase: each digest is
    // still one of the pins, but not under the name it was shown with.
    let swap = || {
        let tmp = w.root().join("swap.lua");
        fs::rename(&a, &tmp).expect("mv");
        fs::rename(&b, &a).expect("mv");
        fs::rename(&tmp, &b).expect("mv");
    };
    let (text, status) = w
        .at_terminal_after(
            &["scripts", "trust", "a", "b"],
            PHRASE,
            swap,
            "scripts trust",
        )
        .expect("script");
    assert!(!status.success(), "a swapped pair was trusted: {text}");
    assert!(text.contains("changed since you looked"), "{text}");
    assert_eq!(approvals(&w), json!([]), "{text}");
}

// ---- The diff a level-2 re-trust rests on -----------------------------------------------

/// A plain line of exactly `n` characters.
fn plain_line(n: usize) -> String {
    let mut s = String::from("-- ");
    while s.len() < n {
        s.push('x');
    }
    s.truncate(n);
    s
}

#[test]
fn the_diff_is_complete_only_within_its_bounds_and_plain() {
    let w = World::new();
    let base = "local t = require('teapot')\nreturn 1\n";
    write_hook(&w, base);
    if !person_trusts(&w, &["hook"]) {
        return;
    }
    let with = |added: &[String]| {
        let mut s = String::from("local t = require('teapot')\n");
        for l in added {
            s.push_str(l);
            s.push('\n');
        }
        s.push_str("return 1\n");
        write_hook(&w, &s);
        look(&w, "hook")
    };
    let cases: Vec<(&str, Vec<String>, bool)> = vec![
        ("one line of 160", vec![plain_line(160)], true),
        ("one line of 161", vec![plain_line(161)], false),
        ("a tab", vec!["--\tx".to_owned()], true),
        (
            "a carriage return",
            vec!["x = 1\r os.exit()".to_owned()],
            false,
        ),
        ("a form feed", vec!["x = 1\u{c}".to_owned()], false),
        ("a NUL", vec!["x = 1\0".to_owned()], false),
        (
            "a terminal escape",
            vec!["-- \u{1b}[1A\u{1b}[2K".to_owned()],
            false,
        ),
        (
            "a bidi isolate",
            vec!["-- \u{2066}x\u{2069}".to_owned()],
            false,
        ),
        (
            "a zero-width space",
            vec!["x\u{200b} = 1".to_owned()],
            false,
        ),
        (
            "200 lines",
            (0..200).map(|i| format!("-- {i}")).collect(),
            true,
        ),
        (
            "201 lines",
            (0..201).map(|i| format!("-- {i}")).collect(),
            false,
        ),
    ];
    for (what, added, complete) in cases {
        let row = with(&added);
        let diff = &row["diff"];
        assert_eq!(diff["complete"], complete, "{what}: {row:#}");
        assert_eq!(row["level"], if complete { 2 } else { 3 }, "{what}");
        // A tab reads as `\t`; anything else not plain ASCII as `\u{..}`.
        let shown = diff["lines"].to_string();
        match what {
            "a tab" => assert!(shown.contains(r"--\\tx"), "{what}: {shown}"),
            "a zero-width space" => assert!(shown.contains(r"x\\u{200b} = 1"), "{what}: {shown}"),
            _ => {}
        }
        let lines = diff["lines"].as_array().expect("lines");
        assert!(lines.len() <= 200, "{what}");
        for l in lines {
            let l = l.as_str().expect("line");
            assert!(
                l.bytes().all(|b| (b' '..=b'~').contains(&b) || b == b'\t'),
                "{what}: a shown line is not plain: {l:?}"
            );
        }
        if !complete {
            let digest = row["digest"].as_str().expect("digest");
            let r = w.json(
                &[
                    "scripts",
                    "trust",
                    "hook",
                    "--changed",
                    "--digest",
                    digest,
                    "--yes",
                ],
                4,
            );
            assert_eq!(
                r["error"]["reason"], "re-trust-needs-a-person",
                "{what}: {r}"
            );
        }
    }
    assert_eq!(approvals(&w).as_array().map(Vec::len), Some(1));
}

#[test]
fn a_kept_text_tampered_with_is_no_base_for_a_diff() {
    let w = World::new();
    write_hook(&w, "return 1\n");
    if !person_trusts(&w, &["hook"]) {
        return;
    }
    write_hook(&w, "return 2\n");
    assert_eq!(look(&w, "hook")["level"], 2);
    let state = state_dir(&w);
    let kept = files_under(&state.join("trusted-texts"));
    assert_eq!(kept.len(), 1, "{kept:?}");
    let kept = &kept[0];
    let bytes = fs::read(kept).expect("read");

    // The kept text made to say something else (here: that the revision
    // trusted was already `return 2`, so the change would look empty).
    let at = bytes
        .windows(8)
        .position(|w| w == b"return 1")
        .expect("the text is kept");
    let mut forged = bytes.clone();
    forged[at + 7] = b'2';
    fs::write(kept, &forged).expect("forge");
    let row = look(&w, "hook");
    assert_eq!(
        (row["level"].as_u64(), &row["diff"]),
        (Some(3), &Value::Null),
        "{row}"
    );
    // Readable by others, or a link: ignored as well.
    fs::write(kept, &bytes).expect("restore");
    assert_eq!(look(&w, "hook")["level"], 2);
    fs::set_permissions(kept, fs::Permissions::from_mode(0o644)).expect("chmod");
    assert_eq!(look(&w, "hook")["level"], 3);
    fs::set_permissions(kept, fs::Permissions::from_mode(0o600)).expect("chmod");
    let aside = w.root().join("kept.bin");
    fs::rename(kept, &aside).expect("mv");
    std::os::unix::fs::symlink(&aside, kept).expect("link");
    assert_eq!(look(&w, "hook")["level"], 3);
}

/// Applies the shown edits of a complete one-file diff of `hook.lua` to
/// `old` (its lines): what a person reading the diff believes `new` is.
fn apply(old: &[String], lines: &[Value]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut at = 0;
    for line in lines {
        let line = line.as_str().expect("line");
        let (sign, rest) = line.split_at(1);
        let rest = rest.strip_prefix(" hook.lua:").expect("name");
        let (num, text) = rest
            .split_once(": ")
            .unwrap_or_else(|| (rest.trim_end_matches(':'), ""));
        let num: usize = num.parse().expect("number");
        if sign == "-" {
            while at + 1 < num {
                out.push(old[at].clone());
                at += 1;
            }
            at += 1;
        } else {
            while out.len() + 1 < num {
                out.push(old[at].clone());
                at += 1;
            }
            // A tab is shown as `\t` (the only escape a complete diff of
            // these lines holds).
            out.push(text.replace("\\t", "\t"));
        }
    }
    out.extend(old[at..].iter().cloned());
    out
}

/// Lines a diff may meet: plain, at and past the length bound, and ones
/// that display as something they are not.
fn line_strategy() -> impl Strategy<Value = String> {
    prop_oneof![
        4 => "[a-c ]{0,3}",
        1 => Just(plain_line(160)),
        1 => Just(plain_line(161)),
        1 => Just("a\rb".to_owned()),
        1 => Just("a\u{202e}b".to_owned()),
        1 => Just("\t".to_owned()),
    ]
}

/// The `diff` of a dry run of `hook.lua` written as `lines`.
fn diff_of(w: &World, lines: &[String]) -> Value {
    let mut text = lines.join("\n");
    if !lines.is_empty() {
        text.push('\n');
    }
    write_hook(w, &text);
    look(w, "hook")["diff"].clone()
}

#[test]
fn a_complete_diff_shows_every_change_whole_property() {
    let w = World::new();
    let old: Vec<String> = ["a", "b", "c", "", "ab", "c"]
        .iter()
        .map(|s| (*s).to_owned())
        .collect();
    let mut text = old.join("\n");
    text.push('\n');
    write_hook(&w, &text);
    if !person_trusts(&w, &["hook"]) {
        return;
    }
    let config = ProptestConfig {
        cases: 40,
        failure_persistence: None,
        ..ProptestConfig::default()
    };
    proptest!(config, |(new in proptest::collection::vec(line_strategy(), 0..12))| {
        let diff = diff_of(&w, &new);
        if new == old {
            // Unchanged: the trusted digest, no diff.
            return Ok(());
        }
        let complete = diff["complete"].as_bool().expect("complete");
        let lines = diff["lines"].as_array().expect("lines").clone();
        // A line only the new text has, that does not show as it is, can
        // never be part of a complete diff.
        let hidden = new.iter().any(|l| {
            !old.contains(l) && (l.len() > 160 || !l.bytes().all(|b| (b' '..=b'~').contains(&b) || b == b'\t'))
        });
        prop_assert!(!(complete && hidden), "{:?}: {}", new, diff);
        if complete {
            // What the diff shows turns the trusted text into the new one.
            prop_assert_eq!(apply(&old, &lines), new);
            let shown = diff["added"].as_u64().unwrap_or(0) + diff["removed"].as_u64().unwrap_or(0);
            prop_assert_eq!(shown, lines.len() as u64);
        } else {
            prop_assert!(hidden, "{:?}: incomplete with only plain short lines: {}", new, diff);
        }
    });
}

#[test]
fn the_digest_tells_apart_every_split_of_the_same_bytes_property() {
    // The digest covers the script and each module, length-prefixed: the
    // same bytes split differently between the script and a module, or
    // between a module's name and its text, never share a digest.
    //
    // bn-2358: each case makes three comparisons, each between two digests
    // of its own; the three run at once, each in a world of its own (a
    // digest is only ever compared with one made in the same world). One
    // after another they were 96 serial runs of teapot (26 s on CI).
    let worlds = [World::new(), World::new(), World::new()];
    for w in &worlds {
        fs::create_dir_all(w.scripts().join("lib")).expect("lib");
    }
    let digest = |w: &World, script: &[u8], modules: &[(&str, &[u8])]| {
        let lib = w.scripts().join("lib");
        for e in fs::read_dir(&lib).expect("ls").flatten() {
            fs::remove_file(e.path()).expect("rm");
        }
        fs::write(w.scripts().join("hook.lua"), script).expect("write");
        for (name, text) in modules {
            fs::write(lib.join(name), text).expect("write");
        }
        digest_of(w, "hook")
    };
    let config = ProptestConfig {
        cases: 16,
        failure_persistence: None,
        ..ProptestConfig::default()
    };
    proptest!(config, |(bytes in proptest::collection::vec(any::<u8>(), 2..24), cut in 0usize..24, other in 0usize..24)| {
        let (at, other_at) = (cut % (bytes.len() + 1), other % (bytes.len() + 1));
        let b = bytes.as_slice();
        let [splits, alone_empty, boundaries] = &worlds;
        let ((one, two), (alone, empty), (first, second)) = std::thread::scope(|scope| {
            let splits = scope.spawn(|| {
                (
                    digest(splits, &b[..at], &[("m.lua", &b[at..])]),
                    digest(splits, &b[..other_at], &[("m.lua", &b[other_at..])]),
                )
            });
            let alone_empty = scope.spawn(|| {
                (
                    digest(alone_empty, b, &[]),
                    digest(alone_empty, b, &[("m.lua", b"")]),
                )
            });
            let boundaries = (
                digest(boundaries, b"", &[("a.lua", &b[..at]), ("b.lua", &b[at..])]),
                digest(boundaries, b"", &[("a.lua", &b[..other_at]), ("b.lua", &b[other_at..])]),
            );
            let join = |t: std::thread::ScopedJoinHandle<'_, (String, String)>| {
                t.join().unwrap_or_else(|panic| std::panic::resume_unwind(panic))
            };
            (join(splits), join(alone_empty), boundaries)
        });
        prop_assert_eq!(one == two, at == other_at, "{:?} split at {} and {}", bytes, at, other_at);
        // No module, the whole text in the script, is not an empty module.
        prop_assert_ne!(alone, empty);
        // The boundary between two modules.
        prop_assert_eq!(first == second, at == other_at);
    });
}

// ---- --follow ---------------------------------------------------------------------------

#[test]
fn untrust_ends_following_and_a_restart_ends_it_too() {
    let w = World::new();
    let (one, two) = (w.scripts().join("one.lua"), w.scripts().join("two.lua"));
    fs::write(&one, marking(&w.marker("one-a"))).expect("write");
    fs::write(&two, marking(&w.marker("two-a"))).expect("write");
    if !person_trusts(&w, &["one", "two"]) {
        return;
    }
    w.start();
    wait_for(&w.marker("one-a"));
    wait_for(&w.marker("two-a"));
    let Some(out) = w.at_terminal(
        &["scripts", "trust", "one", "two", "--follow"],
        "scripts trust",
    ) else {
        return;
    };
    assert_eq!(code(&out), 0, "{}{}", stdout(&out), stderr(&out));
    let status = w.json(&["proxy", "status"], 0);
    assert_eq!(
        status["proxy"]["health"]["scripts_following"],
        json!(["one", "two"]),
        "{status}"
    );
    // Untrust one: it is no longer followed, nor trusted, and stops.
    let r = w.json(&["scripts", "untrust", "one"], 0);
    assert_eq!(r["scripts"][0]["change"], "untrusted", "{r}");
    assert_eq!(
        listed(&w, &w.project, "one", "project")["state"],
        "untrusted"
    );
    // Both saved again: the followed one is loaded (a watcher look ran),
    // the untrusted one is not.
    fs::write(&one, marking(&w.marker("one-b"))).expect("write");
    fs::write(&two, marking(&w.marker("two-b"))).expect("write");
    wait_for(&w.marker("two-b"));
    let status = w.json(&["proxy", "status"], 0);
    assert_eq!(
        status["proxy"]["health"]["scripts_following"],
        json!(["two"]),
        "{status}"
    );
    w.stop();
    assert!(
        !w.marker("one-b").exists(),
        "an untrusted file was followed"
    );
    // After a restart nothing is followed and the saved revision is not
    // trusted: nothing of it runs.
    let _ = fs::remove_file(w.marker("two-b"));
    let loaded = mark_loaded(&w, "user-loaded");
    w.start();
    wait_for(&loaded);
    let status = w.json(&["proxy", "status"], 0);
    assert_eq!(status["proxy"]["health"]["scripts_following"], json!([]));
    w.stop();
    assert!(!w.marker("two-b").exists() && !w.marker("one-b").exists());
    assert!(next(&w.json(&["scripts", "trust", "two", "--dry-run"], 0)).contains("--digest"));
}
