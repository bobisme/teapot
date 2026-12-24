//! The engine on real loopback sockets (bn-1kw): start-up refusals that leave
//! nothing behind, the engine lock, signals in a child process, the listen
//! backlog under 500 new connections, and the region-overhead measurement.
//!
//! Every listener binds 127.0.0.1. Every engine runs with a temporary project
//! and a temporary `XDG_RUNTIME_DIR`.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::mpsc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use teapot_core::dirs::Env;
use teapot_engine::engine::{self, EngineError, EngineOptions, Started, Stopped};
use teapot_store::lock::EngineLock;
use teapot_store::project::ProjectDir;
use teapot_test_support::pipe::{DRAIN_BOUND, Line, LineReader};
use teapot_test_support::sock::{Bounded, bounded};

const CHILD_VAR: &str = "TEAPOT_ENGINE_TEST_CHILD";
const LINGER_VAR: &str = "TEAPOT_ENGINE_TEST_LINGER";
/// The end of the proxy's loop refusal (bn-2g9).
const REPLY_END: &[u8] = b"code: loop-detected\n";

/// The runtime, data (CA) and state (log) directories, all under `dir`, so
/// no test touches the real `~/.local`.
fn scratch_env(dir: &Path) -> Env {
    Env::new()
        .with("XDG_RUNTIME_DIR", dir.join("run"))
        .with("XDG_DATA_HOME", dir.join("data"))
        .with("XDG_STATE_HOME", dir.join("state"))
}

struct Scratch {
    _dir: tempfile::TempDir,
    project: PathBuf,
    runtime: PathBuf,
}

impl Scratch {
    fn new(config: &str) -> Self {
        let dir = tempfile::tempdir().expect("tempdir");
        let project = dir.path().join("p");
        let runtime = dir.path().join("run");
        std::fs::create_dir_all(project.join(".teapot")).expect("project dir");
        std::fs::create_dir_all(&runtime).expect("runtime dir");
        std::fs::write(project.join(".teapot/config.toml"), config).expect("config");
        Self {
            _dir: dir,
            project,
            runtime,
        }
    }

    fn options(&self) -> EngineOptions {
        let mut options = EngineOptions::new(
            ProjectDir::new(&self.project),
            scratch_env(self.project.parent().expect("parent")),
        );
        options.handle_signals = false;
        // Several engines run in this process; a process-wide subscriber
        // can be installed once (bn-1du's tests/obs.rs covers logging).
        options.log = None;
        options
    }

    /// What a child engine has logged so far.
    fn log(&self) -> String {
        let logs = self
            .project
            .parent()
            .expect("parent")
            .join("state/teapot/logs");
        std::fs::read_dir(logs)
            .into_iter()
            .flatten()
            .filter_map(|entry| std::fs::read(entry.ok()?.path()).ok())
            .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
            .collect()
    }

    fn lock_path(&self) -> PathBuf {
        ProjectDir::new(&self.project).lock_path()
    }

    fn lock_is_free(&self) -> bool {
        EngineLock::holder(&self.lock_path())
            .expect("holder")
            .is_none()
    }

    /// Every file under the runtime directory (sockets included).
    fn runtime_files(&self) -> Vec<PathBuf> {
        fn walk(dir: &Path, out: &mut Vec<PathBuf>) {
            let Ok(entries) = std::fs::read_dir(dir) else {
                return;
            };
            for entry in entries.flatten() {
                let path = entry.path();
                if path.is_dir() {
                    walk(&path, out);
                } else {
                    out.push(path);
                }
            }
        }
        let mut out = Vec::new();
        walk(&self.runtime, &mut out);
        out
    }
}

/// An engine running in a thread of this process.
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
        let started = rx
            .recv_timeout(Duration::from_secs(30))
            .expect("the engine started");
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

/// Asks the proxy for itself: answered locally (`403 loop-detected`), with no
/// lookup and no dial, so no test reaches the network.
fn exchange(stream: &mut Bounded<TcpStream>) -> Vec<u8> {
    let proxy = stream.peer_addr().expect("peer");
    let request = format!("GET http://{proxy}/ HTTP/1.1\r\nhost: {proxy}\r\n\r\n");
    stream.write_all(request.as_bytes()).expect("write");
    let mut got = Vec::new();
    let mut buf = [0_u8; 1024];
    while !got.windows(REPLY_END.len()).any(|w| w == REPLY_END) {
        let n = stream.read(&mut buf).expect("read");
        assert_ne!(n, 0, "closed early: {}", String::from_utf8_lossy(&got));
        got.extend_from_slice(&buf[..n]);
    }
    got
}

#[test]
fn a_running_engine_serves_reports_workers_and_cleans_up() {
    let scratch = Scratch::new("[proxy]\nport = 0\nworkers = 3\n");
    let running = Running::start(scratch.options());
    let started = running.started.clone();
    assert!(started.listener.ip().is_loopback());
    assert_eq!(started.runtime.workers, 3);
    assert_eq!(started.runtime.reactor.backend, "epoll");
    let summary = started.summary().join("\n");
    assert!(summary.contains("3 worker threads"), "{summary}");
    assert!(!summary.contains("WARNING"), "{summary}");
    assert!(started.control_socket.exists());
    assert!(!scratch.lock_is_free());

    let mut client = bounded(TcpStream::connect(started.listener).expect("connect"));
    let reply = exchange(&mut client);
    assert!(reply.starts_with(b"HTTP/1.1 403"));
    drop(client);

    let stopped = running.stop();
    assert!(stopped.proxy.quiescent, "{stopped:?}");
    assert_eq!(stopped.control_error, None);
    assert!(!started.control_socket.exists(), "socket left behind");
    assert!(scratch.lock_is_free(), "lock left held");
}

#[test]
fn a_taken_port_refuses_start_up_and_leaves_nothing_behind() {
    let taken = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = taken.local_addr().expect("addr").port();
    let scratch = Scratch::new(&format!("[proxy]\nport = {port}\n"));
    let err = engine::run(scratch.options(), |_| panic!("must not start")).expect_err("refused");
    assert!(matches!(err, EngineError::Listen(_)), "{err}");
    assert!(err.to_string().contains("in use"), "{err}");
    assert!(scratch.lock_is_free(), "lock left held");
    assert_eq!(
        scratch.runtime_files(),
        Vec::<PathBuf>::new(),
        "socket left behind"
    );
}

const PASS: &str = r#"
format = 1
id = "moved"
name = "moved"
[approval]
owner = "Owner"
reference = "lab"
operator = "tester"
valid_from = "2030-01-01T00:00:00Z"
valid_until = "2030-01-02T00:00:00Z"
revoked = false
[[destination]]
label = "app"
address = "192.0.2.36"
protocol = "tcp"
ports = 443
[ceilings]
requests = 100
"#;

/// bn-v362f (review cr-3p5pi7, th-3a0tgo): a project that moves while its
/// engine starts ends that start, which leaves no lock, socket or marker, and
/// the next start, where the project is now, works.
///
/// The move falls between the read of the pass and its binding to the
/// project: a store without its project row gets one at the start, and this
/// test holds the write lock that needs. By then the start has read the pass,
/// locked the project and opened the store's files.
#[test]
fn a_project_that_moves_during_the_start_leaves_nothing_that_stops_the_next() {
    use std::os::unix::fs::PermissionsExt as _;

    for copy in [true, false] {
        let mut scratch = Scratch::new("[proxy]\nport = 0\n");
        let old = scratch.project.clone();
        // As the kernel names it: the temp directory may be behind a link,
        // and stays so here, where the real path is too long for a socket.
        let real = old.canonicalize().expect("path");
        let moved = old.with_file_name("moved");
        let write_pass = |project: &Path| {
            std::fs::create_dir_all(project).expect("directory");
            let pass = project.join("own.pass.toml");
            std::fs::write(&pass, PASS).expect("pass");
            std::fs::set_permissions(&pass, std::fs::Permissions::from_mode(0o600)).expect("chmod");
            pass
        };
        // The store is there and up to date before the start under test.
        drop(ProjectDir::new(&old).acquire("first").expect("a store"));
        let mut options = scratch.options();
        options.policy.pass = Some(write_pass(&old));

        let database = ProjectDir::new(&old).db_path();
        let log = PathBuf::from(format!(
            "{}-wal",
            ProjectDir::new(&real).db_path().display()
        ));
        let opened = || {
            let files = std::fs::read_dir("/proc/self/fd").expect("descriptors");
            files
                .filter_map(|file| std::fs::read_link(file.ok()?.path()).ok())
                .filter(|file| *file == log)
                .count()
        };
        let database = rusqlite::Connection::open(database).expect("open");
        database
            .execute_batch("DELETE FROM project; BEGIN IMMEDIATE;")
            .expect("hold the write lock");
        let own = opened();
        assert!(own > 0, "no write-ahead log");
        let start = std::thread::spawn(move || engine::run(options, |_| panic!("must not start")));
        let bound = Instant::now() + Duration::from_secs(30);
        while opened() == own {
            assert!(!start.is_finished(), "ended early: {:?}", start.join());
            assert!(Instant::now() < bound, "the start never opened the store");
            std::thread::sleep(Duration::from_millis(1));
        }
        assert!(ProjectDir::new(&old).root_held().expect("probe"));
        std::fs::rename(&old, &moved).expect("move");
        if copy {
            write_pass(&old);
        }
        drop(database);

        let err = start.join().expect("start thread").expect_err("refused");
        assert!(matches!(err, EngineError::Pass(_)), "{err:?}");
        let message = err.to_string();
        assert!(
            message.contains("moved while the engine started"),
            "{message}"
        );
        assert!(
            message.contains(real.with_file_name("moved").to_str().expect("UTF-8")),
            "{message}"
        );

        scratch.project = moved;
        let now = ProjectDir::new(&scratch.project);
        assert!(scratch.lock_is_free(), "lock left held");
        assert!(!now.root_held().expect("probe"), "project left held");
        assert_eq!(scratch.runtime_files(), Vec::<PathBuf>::new());

        let mut options = scratch.options();
        options.policy.pass = Some(scratch.project.join("own.pass.toml"));
        let running = Running::start(options);
        assert_eq!(running.started.project_root, scratch.project);
        let mut client = bounded(TcpStream::connect(running.started.listener).expect("connect"));
        assert!(exchange(&mut client).starts_with(b"HTTP/1.1 403"));
        drop(client);
        running.stop();
        assert!(scratch.lock_is_free(), "lock left held");
        // What was put at the old path is as it was.
        let left = std::fs::read_dir(&old).map_or(0, Iterator::count);
        assert_eq!(left, usize::from(copy));
    }
}

#[test]
fn an_out_of_range_setting_refuses_start_up_with_the_range() {
    let scratch = Scratch::new("[budget]\nwarn-percent = 5\n");
    let err = engine::run(scratch.options(), |_| panic!("must not start")).expect_err("refused");
    assert!(matches!(err, EngineError::Config(_)), "{err}");
    let message = err.to_string();
    assert!(
        message.contains("budget.warn-percent must be between 50 and 99"),
        "{message}"
    );
    // `config reload` loads the file the same way and so says the same.
    let reload = teapot_store::config::Config::load(&scratch.project.join(".teapot/config.toml"))
        .expect_err("invalid");
    assert_eq!(reload.to_string(), message);
    assert!(scratch.lock_is_free(), "lock left held");
}

#[test]
fn a_second_engine_for_the_project_is_refused_by_the_lock() {
    let scratch = Scratch::new("[proxy]\nport = 0\n");
    let running = Running::start(scratch.options());
    let socket = running.started.control_socket.clone();
    let err = engine::run(scratch.options(), |_| panic!("must not start")).expect_err("refused");
    assert!(matches!(err, EngineError::Project(_)), "{err}");
    // The first engine is untouched by the attempt.
    assert!(socket.exists());
    let mut client = bounded(TcpStream::connect(running.started.listener).expect("connect"));
    assert!(exchange(&mut client).starts_with(b"HTTP/1.1 403"));
    drop(client);
    running.stop();
    assert!(scratch.lock_is_free());
}

#[test]
fn a_non_loopback_address_is_warned_about() {
    // Only the summary is checked: the engine is not started on a non-loopback
    // address (tests bind loopback only).
    let scratch = Scratch::new("[proxy]\nport = 0\n");
    let running = Running::start(scratch.options());
    let mut started = running.started.clone();
    running.stop();
    started.exposure = teapot_engine::listener::Exposure::NonLoopback;
    started.listener = "192.0.2.1:8080".parse().expect("addr");
    let summary = started.summary().join("\n");
    assert!(
        summary.contains("WARNING: the proxy listens on 192.0.2.1:8080"),
        "{summary}"
    );
}

fn listen_overflows() -> Option<u64> {
    let text = std::fs::read_to_string("/proc/net/netstat").ok()?;
    let mut lines = text.lines().filter(|l| l.starts_with("TcpExt:"));
    let names = lines.next()?;
    let values = lines.next()?;
    let at = names
        .split_whitespace()
        .position(|n| n == "ListenOverflows")?;
    values.split_whitespace().nth(at)?.parse().ok()
}

#[test]
fn five_hundred_new_connections_cause_no_listen_overflow() {
    let scratch = Scratch::new("[proxy]\nport = 0\nworkers = 2\n");
    let running = Running::start(scratch.options());
    let addr = running.started.listener;
    let before = listen_overflows().expect("TcpExtListenOverflows");
    // Open all 500 at once from 50 threads before any is used, so they all
    // wait in the backlog together.
    let barrier = Arc::new(std::sync::Barrier::new(50));
    #[allow(clippy::needless_collect)] // every thread must start before any is joined
    let threads: Vec<_> = (0..50)
        .map(|_| {
            let barrier = Arc::clone(&barrier);
            std::thread::spawn(move || {
                barrier.wait();
                (0..10)
                    .map(|_| TcpStream::connect(addr).expect("connect"))
                    .collect::<Vec<_>>()
            })
        })
        .collect();
    let mut streams: Vec<_> = threads
        .into_iter()
        .flat_map(|t| t.join().expect("connect thread"))
        .map(bounded)
        .collect();
    assert_eq!(streams.len(), 500);
    for stream in &mut streams {
        // The streams waited in the backlog; each exchange has the whole bound.
        stream.restart();
        assert!(exchange(stream).starts_with(b"HTTP/1.1 403"));
    }
    let after = listen_overflows().expect("TcpExtListenOverflows");
    drop(streams);
    let stopped = running.stop();
    assert_eq!(
        after,
        before,
        "TcpExtListenOverflows rose by {}",
        after - before
    );
    assert!(stopped.proxy.quiescent);
}

// --- Signals, in a child process ------------------------------------------

/// The child: runs an engine with signals handled and prints its listener.
#[test]
#[ignore = "run by the signal tests in a child process"]
fn signal_child() {
    let Some(dir) = std::env::var_os(CHILD_VAR) else {
        return; // skip-guard: a role: runs only when its test sets its variable
    };
    teapot_test_support::exit_with_parent();
    let dir = PathBuf::from(dir);
    let mut options = EngineOptions::new(ProjectDir::new(dir.join("p")), scratch_env(&dir));
    options.linger_before_teardown = std::env::var(LINGER_VAR)
        .ok()
        .map(|s| Duration::from_secs(s.parse().expect("linger")));
    let stopped = engine::run(options, |started| {
        println!(
            "READY {} {}",
            started.listener,
            started.control_socket.display()
        );
        std::io::stdout().flush().expect("flush");
    })
    .expect("engine");
    println!("STOPPED quiescent={}", stopped.proxy.quiescent);
}

struct ChildEngine {
    child: Child,
    listener: SocketAddr,
    socket: PathBuf,
    lines: LineReader,
    /// What the child printed after `READY`, once it has exited and its
    /// stdout is read to the end (`ChildEngine::wait`).
    printed: Vec<String>,
}

impl ChildEngine {
    fn start(scratch: &Scratch, linger: Option<u64>) -> Self {
        let dir = scratch.project.parent().expect("parent").to_owned();
        let mut command = teapot_test_support::role_command("signal_child");
        command
            .args(["--ignored", "--nocapture", "--test-threads=1"])
            .env(CHILD_VAR, &dir)
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        if let Some(linger) = linger {
            command.env(LINGER_VAR, linger.to_string());
        }
        let mut child = command.spawn().expect("spawn child");
        let stdout = child.stdout.take().expect("stdout");
        let lines = LineReader::spawn(stdout);
        let ready_by = Instant::now() + Duration::from_secs(30);
        let ready = loop {
            let Line::Text(line) = lines.recv_until(ready_by) else {
                let _ = child.kill();
                let _ = child.wait();
                panic!("the child engine did not start");
            };
            // libtest prints `test signal_child ... ` before it on the line.
            if let Some((_, rest)) = line.split_once("READY ") {
                break rest.to_owned();
            }
        };
        let (listener, socket) = ready.split_once(' ').expect("ready line");
        Self {
            child,
            listener: listener.parse().expect("listener"),
            socket: PathBuf::from(socket),
            lines,
            printed: Vec::new(),
        }
    }

    fn signal(&self, signal: rustix::process::Signal) {
        let pid = rustix::process::Pid::from_raw(i32::try_from(self.child.id()).expect("pid"))
            .expect("pid");
        rustix::process::kill_process(pid, signal).expect("kill");
    }

    fn wait(&mut self, within: Duration) -> std::process::ExitStatus {
        let deadline = Instant::now() + within;
        loop {
            if let Some(status) = self.child.try_wait().expect("try_wait") {
                // The child is gone; the reader may not have forwarded its
                // last lines yet: take them now, so a test reads `printed`
                // after this without a race (bn-16vk).
                self.printed.extend(self.lines.drain(DRAIN_BOUND));
                return status;
            }
            if Instant::now() > deadline {
                let _ = self.child.kill();
                let _ = self.child.wait();
                panic!("the child engine did not exit within {within:?}");
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}

impl Drop for ChildEngine {
    fn drop(&mut self) {
        // Never leave a child engine running, whatever failed.
        if self.child.try_wait().ok().flatten().is_none() {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

#[test]
fn sigterm_shuts_the_engine_down_gracefully() {
    let scratch = Scratch::new("[proxy]\nport = 0\n");
    let mut child = ChildEngine::start(&scratch, None);
    let mut client = bounded(TcpStream::connect(child.listener).expect("connect"));
    assert!(exchange(&mut client).starts_with(b"HTTP/1.1 403"));
    assert!(child.socket.exists());
    child.signal(rustix::process::Signal::TERM);
    let status = child.wait(Duration::from_secs(30));
    assert!(status.success(), "{status:?}");
    let last = &child.printed;
    assert!(
        last.iter().any(|l| l.contains("STOPPED quiescent=true")),
        "{last:?}"
    );
    // The kept-alive client was closed by the shutdown.
    let mut buf = [0_u8; 16];
    assert_eq!(client.read(&mut buf).unwrap_or(0), 0);
    assert!(!child.socket.exists(), "socket left behind");
    assert!(scratch.lock_is_free(), "lock left held");
}

#[test]
fn a_second_signal_exits_at_once() {
    let scratch = Scratch::new("[proxy]\nport = 0\n");
    // The engine lingers 60 s after the first signal; only the second ends it.
    let mut child = ChildEngine::start(&scratch, Some(60));
    child.signal(rustix::process::Signal::INT);
    // Until the engine has taken the first signal, a second one can merge
    // with it. Hang guard only.
    let deadline = Instant::now() + Duration::from_secs(30);
    while !scratch.log().contains("SIGINT received") {
        assert!(Instant::now() < deadline, "the first signal was not taken");
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(
        child.child.try_wait().expect("try_wait").is_none(),
        "exited on the first signal"
    );
    child.signal(rustix::process::Signal::INT);
    // Hang guard only (the linger is 60 s): the second signal ends it at once.
    let status = child.wait(Duration::from_secs(30));
    assert_eq!(
        status.code(),
        Some(engine::FORCED_EXIT_STATUS),
        "{status:?}"
    );
    let log = scratch.log();
    assert!(log.contains("second signal, exiting now"), "{log}");
    // The process is gone, so the kernel released the lock.
    assert!(scratch.lock_is_free());
}

// --- Region overhead (notes/m1-region-overhead.md) --------------------------

/// Requests per second from `oha` against `addr` for `secs` seconds.
fn oha(addr: SocketAddr, secs: u64, keepalive: bool) -> f64 {
    let oha = std::env::var("OHA").unwrap_or_else(|_| "oha".to_owned());
    let mut command = Command::new(oha);
    command.args([
        "-z",
        &format!("{secs}s"),
        "-c",
        "50",
        "--no-tui",
        "--output-format",
        "json",
    ]);
    if !keepalive {
        command.arg("--disable-keepalive");
    }
    let out = command
        .arg(format!("http://{addr}/"))
        .output()
        .expect("run oha");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let json: serde_json::Value = serde_json::from_slice(&out.stdout).expect("oha json");
    json["summary"]["requestsPerSec"]
        .as_f64()
        .expect("requestsPerSec")
}

/// Serves the stand-in on loopback in `mode` while `f` runs.
fn with_listener(mode: teapot_engine::listener::RegionMode, f: impl FnOnce(SocketAddr)) {
    use teapot_engine::dispatch::{ConnContext, ConnSettings, Dispatcher};
    use teapot_engine::listener::{self, ListenSpec, ListenerStats, ServeConfig};
    use teapot_engine::runtime::{self, RuntimeSettings};
    use teapot_store::config::proxy::PortChoice;

    let bound = listener::bind(ListenSpec {
        address: "127.0.0.1".parse().expect("addr"),
        port: PortChoice::Exact(0),
        backlog: 1024,
    })
    .expect("bind");
    let addr = bound.addr;
    let stop = Arc::new(asupersync::signal::ShutdownController::new());
    let mut rx = stop.subscribe();
    let server = std::thread::spawn(move || {
        let rt = runtime::build(RuntimeSettings::new(4)).expect("runtime");
        rt.runtime.block_on(async move {
            let cx = asupersync::Cx::current().expect("cx");
            let ctx = Arc::new(ConnContext::new(
                teapot_engine::clock::SystemClock::shared(),
                Arc::new(engine::NoResolver),
                Arc::new(teapot_engine::upstream::dial::TcpDialer),
                ConnSettings::new(Duration::from_secs(30), Duration::from_secs(60)),
            ));
            let config = ServeConfig {
                max_connections: 512,
                shutdown_grace: Duration::from_secs(5),
                regions: mode,
            };
            listener::serve(
                &cx,
                bound.listener,
                Arc::new(Dispatcher),
                ctx,
                config,
                Arc::new(ListenerStats::default()),
                async move { rx.wait().await },
            )
            .await
            .expect("serve")
        })
    });
    f(addr);
    stop.shutdown();
    server.join().expect("server thread");
}

/// The measurement behind `notes/m1-region-overhead.md`: one region per
/// connection against one shared region, on spike 1's load shape (50
/// connections, keep-alive and a new connection per request), interleaved
/// rounds. Needs `oha` on `PATH` or in `OHA`. Prints a table.
#[test]
#[ignore = "a measurement; run with --ignored --nocapture in release mode"]
fn region_overhead() {
    use teapot_engine::listener::RegionMode;
    let secs = std::env::var("REGION_BENCH_SECS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(8);
    let rounds = 3;
    for keepalive in [true, false] {
        let mut per = Vec::new();
        let mut shared = Vec::new();
        for round in 0..rounds {
            // Alternate which mode goes first, so drift does not favour one.
            let order = if round % 2 == 0 {
                [RegionMode::PerConnection, RegionMode::Shared]
            } else {
                [RegionMode::Shared, RegionMode::PerConnection]
            };
            for mode in order {
                with_listener(mode, |addr| {
                    let rps = oha(addr, secs, keepalive);
                    match mode {
                        RegionMode::PerConnection => per.push(rps),
                        RegionMode::Shared => shared.push(rps),
                    }
                });
            }
        }
        let mean =
            |v: &[f64]| v.iter().sum::<f64>() / f64::from(u32::try_from(v.len()).expect("few"));
        let (p, s) = (mean(&per), mean(&shared));
        println!(
            "keepalive={keepalive}: per-connection {per:.0?} mean {p:.0} req/s; \
             shared {shared:.0?} mean {s:.0} req/s; cost {:.2} %",
            (s - p) / s * 100.0
        );
    }
}
