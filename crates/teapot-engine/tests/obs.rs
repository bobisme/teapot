//! bn-1du on real loopback sockets: the health snapshot of a running engine,
//! `ca regenerate` through the engine's registry, a start-up failure after the
//! capture supervisor started, and the privacy of the log under a scripted
//! hostile session.
//!
//! Tests that install the process-wide log subscriber, or count this
//! process's threads and descriptors, run in a child process of their own
//! (this binary re-run with `--exact <name> --ignored`), so nothing else in
//! the process disturbs them. Every listener binds 127.0.0.1; every engine
//! has a temporary project and temporary runtime, data and state directories.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::sync::mpsc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use rustls::RootCertStore;
use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::ServerCertVerifier;
use rustls_pki_types::{ServerName, UnixTime};
use teapot_api::registry::{ClientKind, Confirmation, NoItems};
use teapot_api::socket::client::{ClientConfig, Connection};
use teapot_api::socket::protocol::Hello;
use teapot_core::dirs::Env;
use teapot_engine::ca::authority::{CaStore, CertificateAuthority};
use teapot_engine::ca::mint::LeafName;
use teapot_engine::engine::{self, EngineError, EngineOptions, Started, Stopped};
use teapot_engine::obs::log::LogOptions;
use teapot_engine::obs::status::HealthSnapshot;
use teapot_store::lock::EngineLock;
use teapot_store::project::ProjectDir;
use teapot_test_support::sock::{bounded, bounded_within};

const CHILD_VAR: &str = "TEAPOT_OBS_TEST_CHILD";

/// The paths the hostile user-information requests log as (bn-wgw2). The
/// word rule withholds the whole word before the `@`, the `/relay/` prefix too.
const WITHHELD_PATHS: [&str; 7] = [
    "[redacted]@example.test/private",
    "[redacted]@example.test/private",
    "[redacted]@example.test/private",
    "[redacted]@example.test/private",
    "[redacted]@example.test/private",
    "[redacted]%40example.test/private",
    "/relay/https://example.test/plain?[redacted]",
];

// Planted secrets: none may reach the log.
const MARKERS: [&str; 12] = [
    "MARKER-AUTHZ-7f3a",
    "MARKER-COOKIE-91bc",
    "MARKER-QUERY-22de",
    "MARKER-BODY-4410",
    "MARKER-SETCOOKIE-a0a0",
    "MARKER-RESPBODY-5e5e",
    "MARKER-PROXYAUTH-c3c3",
    "MARKER-USERINFO-0d0d",
    "MARKER-CMDARG-6b6b",
    // bn-wgw2: URL user information inside an origin-form path or query.
    "MARKER-PATHUSER-1e1e",
    "MARKER-PATHPASS-2f2f",
    "MARKER-QUERYUSER-3a3a",
];

struct Scratch {
    dir: PathBuf,
    _tmp: Option<tempfile::TempDir>,
}

impl Scratch {
    fn new(config: &str) -> Self {
        let tmp = tempfile::tempdir().expect("tempdir");
        let dir = Self::at(tmp.path(), config).dir;
        Self {
            dir,
            _tmp: Some(tmp),
        }
    }

    fn at(dir: &Path, config: &str) -> Self {
        std::fs::create_dir_all(dir.join("p/.teapot")).expect("project dir");
        std::fs::create_dir_all(dir.join("run")).expect("runtime dir");
        std::fs::write(dir.join("p/.teapot/config.toml"), config).expect("config");
        Self {
            dir: dir.to_owned(),
            _tmp: None,
        }
    }

    fn env(&self) -> Env {
        Env::new()
            .with("XDG_RUNTIME_DIR", self.dir.join("run"))
            .with("XDG_DATA_HOME", self.dir.join("data"))
            .with("XDG_STATE_HOME", self.dir.join("state"))
    }

    fn options(&self, log: Option<LogOptions>) -> EngineOptions {
        let mut options = EngineOptions::new(ProjectDir::new(self.dir.join("p")), self.env());
        options.handle_signals = false;
        options.log = log;
        options
    }

    fn ca_store(&self) -> CaStore {
        CaStore::default_location(&self.env()).expect("ca store")
    }

    fn log_dir(&self) -> PathBuf {
        self.dir.join("state/teapot/logs")
    }

    fn lock_is_free(&self) -> bool {
        EngineLock::holder(&ProjectDir::new(self.dir.join("p")).lock_path())
            .expect("holder")
            .is_none()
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
        let Ok(started) = rx.recv_timeout(Duration::from_secs(30)) else {
            panic!("the engine did not start: {:?}", thread.join());
        };
        Self { started, thread }
    }

    fn stop(self) -> Stopped {
        self.started.shutdown.request();
        self.thread
            .join()
            .expect("engine thread")
            .expect("engine stopped cleanly")
    }
}

/// An upstream on loopback that answers every request with a planted cookie
/// and body, then closes.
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
            let body = format!("ok {}", MARKERS[5]);
            let _ = write!(
                stream,
                "HTTP/1.1 200 OK\r\nset-cookie: sid={}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                MARKERS[4],
                body.len()
            );
        }
    });
    addr
}

/// Sends `request` on a new connection and reads until the engine closes
/// (or ten seconds of silence).
fn exchange(proxy: SocketAddr, request: &[u8]) -> Vec<u8> {
    let stream = TcpStream::connect(proxy).expect("connect");
    let mut stream = bounded_within(stream, Duration::from_secs(10));
    stream.write_all(request).expect("write");
    let mut got = Vec::new();
    let mut buf = [0_u8; 4096];
    while let Ok(n) = stream.read(&mut buf) {
        if n == 0 {
            break;
        }
        got.extend_from_slice(&buf[..n]);
    }
    got
}

fn wait_for(what: &str, mut f: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(30);
    while !f() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn verifies(root: &CertificateAuthority, leaf: &rustls::sign::CertifiedKey, name: &str) -> bool {
    let mut roots = RootCertStore::empty();
    roots.add(root.cert_der().clone()).expect("root");
    let provider = teapot_tls::provider();
    let verifier = WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider)
        .build()
        .expect("verifier");
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("after 1970");
    verifier
        .verify_server_cert(
            &leaf.cert[0],
            &leaf.cert[1..],
            &ServerName::try_from(name.to_owned()).expect("name"),
            &[],
            UnixTime::since_unix_epoch(now),
        )
        .is_ok()
}

fn control(started: &Started) -> Connection {
    Connection::connect(
        &started.control_socket,
        &Hello::new(ClientKind::Cli, Some(started.project_id.to_string())),
        &ClientConfig::default(),
    )
    .expect("control socket")
}

#[test]
fn health_shows_capture_and_ca_regenerate_through_the_engine_swaps_the_minter() {
    let scratch = Scratch::new("[proxy]\nport = 0\nworkers = 2\n");
    let running = Running::start(scratch.options(None));
    let started = running.started.clone();
    assert!(started.ca_created, "a first start creates the CA");
    let summary = started.summary().join("\n");
    assert!(summary.contains("created a new CA"), "{summary}");

    // One forward through the stand-in: one dial, counted.
    let up = upstream();
    let reply = exchange(
        started.listener,
        // bn-2g9: the proxy keeps the client connection; `close` ends it.
        format!("GET http://{up}/ HTTP/1.1\r\nhost: {up}\r\nconnection: close\r\n\r\n").as_bytes(),
    );
    assert!(reply.starts_with(b"HTTP/1.1 200 OK"), "{reply:?}");
    wait_for("the connection to end", || {
        started.engine.health().connections.ended() == 1
    });

    let health = started.engine.health();
    assert_eq!(health.connections.accepted, 1);
    assert_eq!(health.counters.upstream.dials, 1);
    assert_eq!(health.counters.upstream.dial_failures, 0);
    assert_eq!(health.capture.state, "capturing");
    let writer = health.capture.writer.as_ref().expect("writer numbers");
    assert_eq!(writer.state, "running");
    assert!(health.capture.store_bytes.is_some(), "{:?}", health.capture);
    assert_eq!(health.process.runtime.workers, 2);
    assert_eq!(health.process.runtime.reactor.backend, "epoll");
    let tasks = health.process.tasks.expect("task counts");
    assert!(tasks.total >= 1, "{tasks:?}");
    assert!(health.process.open_fds.expect("fds") > 3);

    // What `proxy status --json` carries (bn-1du acceptance).
    let json = serde_json::to_value(&health).expect("json");
    for pointer in [
        "/connections/accepted",
        "/connections/active",
        "/connections/over_cap",
        "/counters/flows/completed",
        "/counters/upstream/dials",
        "/counters/upstream/dial_failures",
        "/counters/upstream/open",
        "/counters/tls/client_handshakes",
        "/counters/tls/upstream_failures",
        "/counters/gate_refusals",
        "/counters/events_dropped",
        "/capture/state",
        "/capture/store_bytes",
        "/capture/max_store_bytes",
        "/capture/min_free_bytes",
        "/capture/writer/queued_bytes",
        "/capture/writer/queued_records",
        "/capture/writer/oldest_uncommitted_ms",
        "/capture/flows_not_captured",
        "/process/tasks/total",
        "/process/tasks/running",
        "/process/tasks/cancelling",
        "/process/open_fds",
        "/process/runtime/reactor/backend",
        "/pending/index_backlog",
        "/pending/pass",
        "/pending/playpen_last_drops",
        "/uptime_secs",
    ] {
        assert!(
            json.pointer(pointer).is_some(),
            "{pointer} missing: {json:#}"
        );
    }

    regenerate_through_the_engine(&scratch, &started);

    let stopped = running.stop();
    assert!(stopped.proxy.quiescent);
    assert_eq!(stopped.capture_error, None);
    assert_eq!(started.engine.health().capture.state, "stopped");
    assert!(scratch.lock_is_free());

    // A second start loads the same root.
    let running = Running::start(scratch.options(None));
    assert!(!running.started.ca_created);
    let minter = running.started.engine.minter.get().expect("minter");
    let root = scratch.ca_store().load().expect("root");
    assert_eq!(minter.authority().spki_der(), root.spki_der());
    running.stop();
}

/// `ca regenerate` through the control socket and the engine's registry:
/// new leaves chain to the new root, not the old one.
fn regenerate_through_the_engine(scratch: &Scratch, started: &Started) {
    let name = LeafName::from_server_name(b"app.example.test").expect("name");
    let old_minter = started.engine.minter.get().expect("minter");
    let old_root = scratch.ca_store().load().expect("old root");
    assert_eq!(old_minter.authority().spki_der(), old_root.spki_der());
    let old_leaf = old_minter.certified_key(&name).expect("old leaf");
    assert!(verifies(&old_root, &old_leaf, "app.example.test"));

    let mut conn = control(started);
    let refused = conn
        .call(
            "ca.regenerate",
            &serde_json::json!({}),
            Confirmation::None,
            &mut NoItems,
        )
        .expect_err("needs --yes");
    assert_eq!(refused.exit().code(), 1, "{refused:?}");
    let mut conn = control(started);
    let done = conn
        .call(
            "ca.regenerate",
            &serde_json::json!({}),
            Confirmation::Yes,
            &mut NoItems,
        )
        .expect("regenerated");
    assert_eq!(done.value["engine_updated"], true, "{:?}", done.value);

    let new_root = scratch.ca_store().load().expect("new root");
    assert_ne!(new_root.spki_der(), old_root.spki_der());
    let new_minter = started.engine.minter.get().expect("minter");
    assert_eq!(new_minter.authority().spki_der(), new_root.spki_der());
    let new_leaf = new_minter.certified_key(&name).expect("new leaf");
    assert!(verifies(&new_root, &new_leaf, "app.example.test"));
    assert!(!verifies(&old_root, &new_leaf, "app.example.test"));

    // `ca show` in the engine reports the root now on disk.
    let mut conn = control(started);
    let shown = conn
        .call(
            "ca.show",
            &serde_json::json!({}),
            Confirmation::None,
            &mut NoItems,
        )
        .expect("show");
    assert_eq!(
        shown.value["fingerprint_sha256"],
        done.value["current"]["fingerprint_sha256"]
    );
    drop(conn);
}

// --- In a child process ----------------------------------------------------

/// Runs `name` (an ignored test below) in a child process with `dir` in the
/// environment, and returns its output after it passed.
fn in_child(name: &str, dir: &Path) -> String {
    use std::os::unix::process::ExitStatusExt;
    let started = Instant::now();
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
    // A child that dies by a signal has no exit code and often no output, so
    // say which it was and for how long it ran.
    assert!(
        out.status.success(),
        "child {name} failed ({}, after {:?}):\n{text}",
        out.status.signal().map_or_else(
            || format!("exit code {:?}", out.status.code()),
            |s| format!(
                "signal {s}{}",
                if out.status.core_dumped() {
                    ", core dumped"
                } else {
                    ""
                }
            )
        ),
        started.elapsed()
    );
    assert!(
        text.contains("CHILD DONE"),
        "child {name} did not run:\n{text}"
    );
    text
}

/// The directory a child role was given; `None` when this process is not
/// one. A role must not outlive the test that started it (bn-2sce).
fn child_dir() -> Option<PathBuf> {
    let dir = std::env::var_os(CHILD_VAR).map(PathBuf::from)?;
    teapot_test_support::exit_with_parent();
    Some(dir)
}

/// Names of this process's threads.
fn thread_names() -> Vec<String> {
    std::fs::read_dir("/proc/self/task")
        .expect("tasks")
        .filter_map(|e| std::fs::read_to_string(e.ok()?.path().join("comm")).ok())
        .map(|n| n.trim().to_owned())
        .collect()
}

#[test]
#[ignore = "run in a child process by a_start_up_failure_after_the_supervisor_started_leaves_nothing_behind"]
fn child_start_up_failure() {
    let Some(dir) = child_dir() else { return }; // skip-guard: a role: runs only when its test sets its variable
    let taken = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = taken.local_addr().expect("addr").port();
    let scratch = Scratch::at(&dir, &format!("[proxy]\nport = {port}\n"));
    let log = Some(LogOptions::default());
    // The listener is bound after the CA, the lock, logging, recovery and the
    // capture supervisor: all of them ran when it fails.
    let err = engine::run(scratch.options(log), |_| panic!("must not start")).expect_err("refused");
    assert!(matches!(err, EngineError::Listen(_)), "{err}");
    // `engine::run` joined these threads before it returned (`Writer::join`
    // joins the writer thread, which joins the checkpoint thread;
    // `CaptureSupervisor::stop` joins the monitor), but a joined thread can
    // stay listed in /proc for a moment after its joiner woke. Wait until the
    // names are gone; the bound is a hang guard, not a speed bound, and a
    // thread really left running still fails the wait.
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let names = thread_names();
        let left: Vec<_> = ["teapot-writer", "teapot-budget", "teapot-checkpoint"]
            .into_iter()
            .filter(|p| names.iter().any(|n| n.starts_with(p)))
            .collect();
        if left.is_empty() {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "{left:?} left running: {names:?}"
        );
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(scratch.lock_is_free(), "lock left held");
    let sockets: Vec<_> = walk(&dir.join("run"));
    assert!(sockets.is_empty(), "left behind: {sockets:?}");
    // The writer ran and stopped cleanly: the WAL was truncated.
    let wal = dir.join("p/.teapot/project.db-wal");
    assert!(
        std::fs::metadata(&wal).map_or(0, |m| m.len()) == 0,
        "WAL left with data"
    );
    // Logging was up and recorded the start-up.
    let log = std::fs::read_to_string(walk(&scratch.log_dir())[0].clone()).expect("log");
    assert!(log.contains("engine starting"), "{log}");
    println!("CHILD DONE");
}

#[test]
fn a_start_up_failure_after_the_supervisor_started_leaves_nothing_behind() {
    let tmp = tempfile::tempdir().expect("tempdir");
    in_child("child_start_up_failure", tmp.path());
}

#[test]
fn a_start_up_failure_after_the_lua_host_started_leaves_no_thread_behind() {
    let tmp = tempfile::tempdir().expect("tempdir");
    in_child("child_lua_threads", tmp.path());
}

/// Lua threads (`lua-hook`, `lua-check`) of this process.
fn lua_threads() -> Vec<String> {
    thread_names()
        .into_iter()
        .filter(|n| n.starts_with("lua-"))
        .collect()
}

/// Waits until this process has exactly `count` Lua threads. The bound is a
/// hang guard, not a speed bound.
fn wait_for_lua_threads(count: usize, what: &str) {
    let deadline = Instant::now() + Duration::from_secs(30);
    while lua_threads().len() != count {
        assert!(
            Instant::now() < deadline,
            "{what}: wanted {count}, have {:?}",
            lua_threads()
        );
        std::thread::sleep(Duration::from_millis(5));
    }
}

#[test]
#[ignore = "run in a child process by a_start_up_failure_after_the_lua_host_started_leaves_no_thread_behind"]
fn child_lua_threads() {
    use teapot_engine::lua::Lua;
    use teapot_store::config::lua::LuaConfig;
    if child_dir().is_none() {
        return; // skip-guard: a role: runs only when its test sets its variable
    }
    // What `engine::run` does on a failure after `Lua::start`: `stop`.
    let lua = Lua::start(&LuaConfig::default());
    // A thread names itself from the inside, so the name shows a moment
    // after the spawn returns.
    wait_for_lua_threads(2, "started");
    lua.stop();
    // `stop` joins, and a joined thread can stay listed in /proc for a
    // moment; one that is really left running fails the wait.
    wait_for_lua_threads(0, "left running after stop");
    // And when the host is only dropped (an early return that skipped `stop`):
    // the threads are told to stop and end by themselves.
    drop(Lua::start(&LuaConfig::default()));
    let deadline = Instant::now() + Duration::from_secs(30);
    while !lua_threads().is_empty() {
        // A hang guard, not a speed bound.
        assert!(
            Instant::now() < deadline,
            "left running: {:?}",
            lua_threads()
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    println!("CHILD DONE");
}

fn walk(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let Ok(entries) = std::fs::read_dir(dir) else {
        return out;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            out.extend(walk(&path));
        } else {
            out.push(path);
        }
    }
    out.sort();
    out
}

#[test]
#[ignore = "run in a child process by process_numbers_follow_parked_connections"]
fn child_process_numbers() {
    let Some(dir) = child_dir() else { return }; // skip-guard: a role: runs only when its test sets its variable
    let scratch = Scratch::at(&dir, "[proxy]\nport = 0\nworkers = 2\n");
    let running = Running::start(scratch.options(None));
    let engine = Arc::clone(&running.started.engine);
    let fds = |h: &HealthSnapshot| h.process.open_fds.expect("fds");
    let tasks = |h: &HealthSnapshot| h.process.tasks.expect("tasks").total;
    let say = |h: &HealthSnapshot| {
        let t = h.process.tasks.expect("tasks");
        format!(
            "{} tasks ({} running, {} cancelling), {} fds, {} connections active",
            t.total,
            t.running,
            t.cancelling,
            fds(h),
            h.connections.active
        )
    };
    // bn-1528: `before` may be taken while `engine::run` is still spawning
    // its serve tasks (5 to 9 tasks, measured), so it is at most the
    // engine's own count. That holds only because no engine task ends by
    // itself before shutdown; the self-stop task did (at its first poll,
    // without a pass) and a `before` that counted it was one task too high
    // for good, so the old wait for `before + 20` could never end.
    let before = engine.health();
    let parked: Vec<TcpStream> = (0..20)
        .map(|_| TcpStream::connect(running.started.listener).expect("connect"))
        .collect();
    wait_for("20 active connections", || {
        engine.health().connections.active == 20
    });
    // The accept loop takes a connection's slot (`active`) and spawns its
    // task with no await between, one connection after the other: once a
    // 21st connection is active, the 20 parked ones have their tasks. This
    // waits for that event, not for a task count that depends on what else
    // runs.
    let fence = TcpStream::connect(running.started.listener).expect("connect");
    wait_for("the fence connection", || {
        engine.health().connections.active == 21
    });
    let during = engine.health();
    // 20 client ends and 20 accepted ends; 20 connection tasks.
    assert!(
        fds(&during) >= fds(&before) + 40,
        "{} -> {}",
        say(&before),
        say(&during)
    );
    assert!(
        tasks(&during) >= tasks(&before) + 20,
        "{} -> {}",
        say(&before),
        say(&during)
    );
    drop(parked);
    drop(fence);
    wait_for("the connections to end", || {
        engine.health().connections.active == 0
    });
    // A connection's task leaves the count a moment after it gives its slot
    // back: the count falls by the 20 parked ones (the fence's own task may
    // or may not have been counted in `during`). The bound is a hang guard.
    let deadline = Instant::now() + Duration::from_secs(30);
    let after = loop {
        let now = engine.health();
        if tasks(&now) + 20 <= tasks(&during) {
            break now;
        }
        assert!(
            Instant::now() < deadline,
            "the task count did not fall by 20 after the connections ended: {} -> {} -> {}",
            say(&before),
            say(&during),
            say(&now)
        );
        std::thread::sleep(Duration::from_millis(10));
    };
    // And no task the engine had at `before` ended by itself.
    assert!(
        tasks(&after) >= tasks(&before),
        "an engine task ended after start: {} -> {} -> {}",
        say(&before),
        say(&during),
        say(&after)
    );
    running.stop();
    println!("CHILD DONE");
}

#[test]
fn process_numbers_follow_parked_connections() {
    let tmp = tempfile::tempdir().expect("tempdir");
    in_child("child_process_numbers", tmp.path());
}

/// Two lines of the log that stand for themselves, or for missing ones.
fn flood_or_lost(text: &str) -> (u64, u64) {
    let (mut flood, mut lost) = (0, 0);
    for line in text.lines() {
        let line: serde_json::Value = serde_json::from_str(line).expect("one object a line");
        lost += line["lost_lines"].as_u64().unwrap_or(0);
        if let Some(number) = line["flood"].as_u64() {
            assert!(number >= flood, "out of order: {line}");
            flood = number + 1;
        }
    }
    (flood, lost)
}

/// bn-2t1km: the log is a pipe nobody reads, so a write to it does not come
/// back, as on a mount whose server is gone.
#[test]
#[ignore = "run in a child process by an_engine_whose_log_does_not_answer_works_and_ends_as_usual"]
fn child_blocked_log() {
    const FLOOD: u64 = 20_000;
    let Some(dir) = child_dir() else { return }; // skip-guard: a role: runs only when its test sets its variable
    let scratch = Scratch::at(&dir, "[proxy]\nport = 0\nworkers = 2\n");
    let project = ProjectDir::new(dir.join("p"));
    let id = project.acquire("first").expect("a store").id;
    let logs = scratch.log_dir();
    std::fs::create_dir_all(&logs).expect("log dir");
    let path = logs.join(format!("{id}.log"));
    let made = std::process::Command::new("mkfifo").arg(&path).status();
    assert!(made.expect("mkfifo").success());
    // Both ends, so that the engine's open does not wait for a reader.
    let mut pipe = std::fs::File::options()
        .read(true)
        .write(true)
        .open(&path)
        .expect("pipe");

    let running = Running::start(scratch.options(Some(LogOptions::default())));
    let engine = Arc::clone(&running.started.engine);
    let proxy = running.started.listener;
    for flood in 0..FLOOD {
        tracing::info!(target: "teapot_engine::test", flood, "a line of the flood");
    }
    let file = || engine.health().log.expect("logging").file;
    assert!(file().dropped_lines > 0, "{:?}", file());
    wait_for("the writer to count as stuck", || {
        file().state == teapot_engine::obs::log_file::LogFileState::Stuck
    });

    // It relays, and says how its log is.
    let up = upstream();
    let ask = format!("GET http://{up}/ HTTP/1.1\r\nhost: {up}\r\nconnection: close\r\n\r\n");
    let reply = exchange(proxy, ask.as_bytes());
    assert!(reply.starts_with(b"HTTP/1.1 200 OK"), "{reply:?}");
    let status = control(&running.started)
        .call(
            "proxy.status",
            &serde_json::json!({}),
            Confirmation::None,
            &mut NoItems,
        )
        .expect("proxy status")
        .value
        .to_string();
    assert!(status.contains(r#""state":"stuck""#), "{status}");

    // An end cuts a request whose server never answers, and has its bound.
    let silent = TcpListener::bind("127.0.0.1:0").expect("bind");
    let at = silent.local_addr().expect("addr");
    let mut client = bounded(TcpStream::connect(proxy).expect("connect"));
    write!(client, "GET http://{at}/ HTTP/1.1\r\nhost: {at}\r\n\r\n").expect("write");
    let (_server, _) = silent.accept().expect("the request reaches its server");
    let began = Instant::now();
    let stopped = running.stop();
    let took = began.elapsed();
    let _ = client.read_to_end(&mut Vec::new());
    assert!(stopped.proxy.quiescent, "{stopped:?}");
    // Far under the 5 minutes after which a stuck end is cut off.
    assert!(took < Duration::from_secs(60), "{took:?}");
    assert!(scratch.lock_is_free(), "lock left held");

    // It answers again: every line is there, or told as missing.
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let mut text = Vec::new();
        let mut buffer = vec![0; 1 << 16];
        while !(text.ends_with(b"\n") && text.windows(7).any(|w| w == b"the end")) {
            let n = pipe.read(&mut buffer).expect("read");
            text.extend_from_slice(&buffer[..n]);
        }
        let _ = tx.send(String::from_utf8(text).expect("UTF-8"));
    });
    wait_for("the queue to be written", || file().queued_lines == 0);
    tracing::info!(target: "teapot_engine::test", flood = FLOOD, "the end");
    let text = rx.recv_timeout(Duration::from_secs(60)).expect("the log");
    let (flood, lost) = flood_or_lost(&text);
    assert_eq!(flood, FLOOD + 1);
    assert_eq!(lost, file().dropped_lines, "told and counted");
    println!("CHILD DONE");
}

#[test]
fn an_engine_whose_log_does_not_answer_works_and_ends_as_usual() {
    let tmp = tempfile::tempdir().expect("tempdir");
    in_child("child_blocked_log", tmp.path());
}

/// The hostile session: planted credentials in every place a request can
/// carry them, control bytes and bidirectional overrides in the host and the
/// path, a flood that rotates the log.
#[test]
#[ignore = "run in a child process by the_log_carries_no_secret_and_no_control_byte_and_stays_under_its_cap"]
fn child_hostile_session() {
    let Some(dir) = child_dir() else { return }; // skip-guard: a role: runs only when its test sets its variable
    let scratch = Scratch::at(
        &dir,
        "[proxy]\nport = 0\n[log]\nlevel = \"trace\"\nmax-file-kib = 16\nkeep-files = 2\n",
    );
    let running = Running::start(scratch.options(Some(LogOptions::default())));
    let proxy = running.started.listener;
    let up = upstream();

    // A flood first, so the log rotates; the hostile lines come last and are
    // in the files that are kept. bn-2g9: the flood asks the proxy for
    // itself (answered `403 loop-detected` locally), and no request names a
    // host that would need a lookup, so nothing reaches the network.
    for i in 0..300 {
        let reply = exchange(
            proxy,
            format!(
                "GET http://{proxy}/flood/{i} HTTP/1.1\r\nhost: {proxy}\r\nconnection: close\r\n\r\n"
            )
            .as_bytes(),
        );
        assert!(reply.starts_with(b"HTTP/1.1 403"), "{reply:?}");
    }

    let m = MARKERS;
    let mut hostile: Vec<Vec<u8>> = vec![
        // Forwarded to the upstream: query, authorization, cookie, proxy
        // authorization, user information; the response sets a cookie and
        // carries a planted body.
        format!(
            "GET http://u:{}@{up}/login?token={}&x=1 HTTP/1.1\r\nhost: {up}\r\nauthorization: Bearer {}\r\ncookie: session={}\r\nproxy-authorization: Basic {}\r\nconnection: close\r\n\r\n",
            m[7], m[2], m[0], m[1], m[6]
        )
        .into_bytes(),
        // A body.
        format!(
            "POST /submit?k={} HTTP/1.1\r\nhost: {up}\r\nconnection: close\r\ncontent-length: {}\r\n\r\n{}",
            m[2],
            m[3].len(),
            m[3]
        )
        .into_bytes(),
    ];
    // bn-wgw2: user information in a URL that an origin-form path carries,
    // in a malformed target, after a bare `//`, and in a query: none of it
    // reaches the log, and the path is otherwise logged as it came.
    for target in [
        format!("/relay/https://{}:{}@example.test/private", m[9], m[10]),
        format!("/relay/1http://{}:{}@example.test/private", m[9], m[10]),
        format!("/relay//{}:{}@example.test/private", m[9], m[10]),
        // Three and four slashes, and a percent-encoded form (th-53o16j).
        format!("/relay///{}:{}@example.test/private", m[9], m[10]),
        format!("/relay////{}:{}@example.test/private", m[9], m[10]),
        format!(
            "/relay/https:%2F%2F{}:{}%40example.test/private",
            m[9], m[10]
        ),
        format!("/relay/https://example.test/plain?u=https://{}:x@h/", m[11]),
    ] {
        hostile.push(
            format!("GET {target} HTTP/1.1\r\nhost: {up}\r\nconnection: close\r\n\r\n")
                .into_bytes(),
        );
    }
    // Hosts and paths with C1 CSI, a bidirectional override, DEL, an escape
    // and a forged line.
    let mut evil_host = b"GET /evil\xc2\x9b31m\xe2\x80\xaepath?q=".to_vec();
    evil_host.extend_from_slice(m[2].as_bytes());
    evil_host
        .extend_from_slice(b" HTTP/1.1\r\nhost: evil\xc2\x9b2J\xe2\x80\xae\x7f.example\r\n\r\n");
    hostile.push(evil_host);
    hostile.push(b"GET /esc HTTP/1.1\r\nhost: esc\x1b]0;owned\x07.example\r\n\r\n".to_vec());
    hostile.push(format!("GET /x HTTP/1.1\r\nhost: {proxy}\r\nx-forged: 1\r\n\r\n").into_bytes());
    for request in &hostile {
        let _ = exchange(proxy, request);
    }
    // A command argument with a planted value, through the control socket.
    let mut conn = control(&running.started);
    let _ = conn.call(
        "ca.export",
        &serde_json::json!({ "out": format!("/nonexistent/{}", m[8]) }),
        Confirmation::None,
        &mut NoItems,
    );
    drop(conn);
    let stopped = running.stop();
    assert!(stopped.proxy.quiescent);
    println!("CHILD DONE");
}

#[test]
fn the_log_carries_no_secret_and_no_control_byte_and_stays_under_its_cap() {
    let tmp = tempfile::tempdir().expect("tempdir");
    in_child("child_hostile_session", tmp.path());
    let scratch = Scratch {
        dir: tmp.path().to_owned(),
        _tmp: None,
    };
    let files = walk(&scratch.log_dir());
    assert_ne!(files.len(), 0);
    let cap = 16 * 1024;
    let mut total = 0;
    let mut lines = Vec::new();
    for file in &files {
        let meta = std::fs::metadata(file).expect("meta");
        assert_eq!(
            meta.permissions().mode() & 0o777,
            0o600,
            "{}",
            file.display()
        );
        assert!(
            meta.len() <= cap,
            "{} is {} bytes",
            file.display(),
            meta.len()
        );
        total += meta.len();
        let bytes = std::fs::read(file).expect("read");
        for marker in MARKERS {
            assert!(
                !bytes.windows(marker.len()).any(|w| w == marker.as_bytes()),
                "{marker} in {}",
                file.display()
            );
        }
        let text = String::from_utf8(bytes).expect("utf8");
        for line in text.lines() {
            assert!(
                !line.chars().any(teapot_engine::obs::mask::is_unsafe_char),
                "unsafe character in {line:?}"
            );
            let value: serde_json::Value =
                serde_json::from_str(line).expect("one JSON object per line");
            lines.push(value);
        }
    }
    let dir_mode = std::fs::metadata(scratch.log_dir())
        .expect("dir")
        .permissions()
        .mode();
    assert_eq!(dir_mode & 0o777, 0o700);
    assert!(files.len() <= 3, "{files:?}");
    assert!(total <= 3 * cap);
    assert!(
        files
            .iter()
            .any(|f| f.to_string_lossy().ends_with(".log.1")),
        "never rotated: {files:?}"
    );

    // Not vacuous: the hostile requests were logged, escaped.
    let field =
        |line: &serde_json::Value, key: &str| line[key].as_str().unwrap_or_default().to_owned();
    let hosts: Vec<String> = lines
        .iter()
        .map(|l| field(l, "host"))
        .filter(|h| !h.is_empty())
        .collect();
    let paths: Vec<String> = lines
        .iter()
        .map(|l| field(l, "path"))
        .filter(|p| !p.is_empty())
        .collect();
    assert!(
        hosts
            .iter()
            .any(|h| h.starts_with("evil\\xc2\\x9b2J\\xe2\\x80\\xae\\x7f.example")),
        "{hosts:?}"
    );
    assert!(paths.iter().any(|p| p == "/login?[redacted]"), "{paths:?}");
    assert!(paths.iter().any(|p| p == "/submit?[redacted]"), "{paths:?}");
    // bn-wgw2: the user information is withheld, the rest of the path is not.
    for shown in WITHHELD_PATHS {
        assert!(paths.iter().any(|p| p == shown), "{shown}: {paths:?}");
    }
    assert!(
        paths.iter().any(|p| p.starts_with("/evil\\xc2\\x9b31m")),
        "{paths:?}"
    );
    assert!(
        lines
            .iter()
            .any(|l| field(l, "message") == "connection ended")
    );
    assert!(
        lines
            .iter()
            .any(|l| field(l, "message") == "engine stopped")
    );
}
