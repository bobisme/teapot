//! Stall tests (plan 14, Storage): a stalled UI and a stalled writer at
//! 5,000 events a second stay inside their memory budgets, and the stop
//! still acts during the stall.
//!
//! The engine runs in a child process (this test binary again, running the
//! ignored `stall::engine_child` with `TEAPOT_STALL_DIR` set), with a load
//! generator that sends 5,000 requests a second through its proxy to an
//! origin on loopback over keep-alive connections. This process is the TUI,
//! wired as `teapot tui` wires itself (the attachment's flow stream into the
//! bridge, its command client), so its resident memory is the TUI's alone.
//!
//! - **UI stall.** After a 20 s warm-up (100,000 flows), the TUI handles
//!   nothing for 10 s while the flows keep arriving. During it a replay is
//!   in flight (its origin holds it) and `teapot stop` from a CLI connection
//!   cancels it: the replay ends `operator`. The TUI's RSS at the end of the
//!   stall and 5 s after is within 1 MiB of before it, and the load ran at
//!   5,000 a second throughout.
//! - **Writer stall.** Another process (the `sqlite3` shell) holds the
//!   database's write lock for 10 s, so the engine's writer commits nothing.
//!   The load offers 5,000 a second; once the bounded queue is full the
//!   proxy pushes back (by design, plan 5.4: a flow waits for room up to the
//!   writer's stall limit), so fewer are answered; the rate is reported. A
//!   replay started during the stall waits for room to record its flow:
//!   in flight, nothing sent. The TUI's stop key cancels it: the toast and
//!   the header say so, the replay ends `operator` and its origin never
//!   hears from it. The TUI's RSS stays within 1 MiB; the engine's RSS is
//!   flat (within 1 MiB) from 2 s into the stall, once its queue is full, to
//!   the end of it.
//!
//! The durations are the plan's stall lengths and a warm-up, not
//! performance bounds; nothing asserts how long anything took. Both run in
//! real time (about 40 s each) and need a release build to reach 5,000
//! requests a second (a debug engine relays about 1,900 to 4,400), so they
//! are ignored; run them alone:
//!
//! ```text
//! cargo test --release -p teapot-tui --test sim stall:: -- --ignored --test-threads=1 --nocapture
//! ```
//!
//! Owner: bn-191.

use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, mpsc};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use teapot_api::registry::{ClientKind, CollectItems, CommandError, Confirmation, Envelope};
use teapot_api::socket::client::{ClientConfig, Connection};
use teapot_api::socket::dir::ProjectKey;
use teapot_api::socket::protocol::Hello;
use teapot_core::dirs::Env;
use teapot_engine::engine::{self, EngineOptions};
use teapot_store::project::ProjectDir;
use teapot_test_support::pipe::{Line, LineReader};
use teapot_tui::app::App;
use teapot_tui::app::attach::{Attachment, Endpoint};
use teapot_tui::app::client::SharedClient;
use teapot_tui::app::keymap::Keymap;
use teapot_tui::bridge::Bridge;
use teapot_tui::render_backend::{Event, Key, LogBuffer, Simulator};

use super::support::LARGE;
use teapot_test_support::sock::{Bounded, bounded_within};

/// Hang guard for every wait: never a performance bound.
const HANG: Duration = Duration::from_secs(60);
/// Requests a second through the proxy.
const RATE: u64 = 5_000;
/// The stall.
pub const STALL: Duration = Duration::from_secs(10);
/// Load before the stall: 100,000 flows, five store-lengths of the
/// TUI's 20,000-row view, so the allocator has reached its high water (with
/// 5 s, 25,000 flows, the TUI's RSS was still rising by about 4 MiB).
pub const WARM_UP: Duration = Duration::from_secs(20);
/// After the stall.
pub const SETTLE: Duration = Duration::from_secs(5);
/// The memory budget: growth of resident memory.
pub const LIMIT_KIB: u64 = 1024;
/// Keep-alive connections the load uses.
const LOAD_CONNECTIONS: usize = 32;
/// The child's working directory, in its environment.
const DIR_VAR: &str = "TEAPOT_STALL_DIR";
/// A pass the child's engine is bound to (and then it runs no load).
const PASS_VAR: &str = "TEAPOT_STALL_PASS";

pub fn rss_kib(pid: &str) -> u64 {
    let status = std::fs::read_to_string(format!("/proc/{pid}/status")).expect("proc status");
    status
        .lines()
        .find_map(|l| l.strip_prefix("VmRSS:"))
        .and_then(|v| v.trim().trim_end_matches("kB").trim().parse().ok())
        .expect("VmRSS")
}

// ---- the child: the engine and its load ------------------------------------------

/// An origin that answers every request on a keep-alive connection with a
/// small `200`.
fn fast_origin() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(stream) = stream else { continue };
            let _ = stream.set_nodelay(true);
            thread::spawn(move || {
                let stream = bounded_within(stream, HANG);
                let mut reader = BufReader::new(stream.try_clone().expect("clone"));
                let mut writer = stream;
                let mut line = String::new();
                loop {
                    // A request head (the load sends no body); each request has
                    // the whole bound.
                    writer.restart();
                    let mut blank = false;
                    while !blank {
                        line.clear();
                        if reader.read_line(&mut line).unwrap_or(0) == 0 {
                            return;
                        }
                        blank = line == "\r\n";
                    }
                    if writer
                        .write_all(b"HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: 11\r\n\r\n{\"ok\":true}")
                        .is_err()
                    {
                        return;
                    }
                }
            });
        }
    });
    addr
}

/// One keep-alive connection through the proxy, sending its share of
/// [`RATE`] on a schedule, counting answered requests into `done`.
fn load(
    proxy: SocketAddr,
    origin: SocketAddr,
    lane: u64,
    done: &AtomicU64,
    flags: &[AtomicBool; 2],
) {
    let (stop, paused) = (&flags[0], &flags[1]);
    let lanes = LOAD_CONNECTIONS as u64;
    let per_lane = RATE / lanes;
    let mut stream: Option<(BufReader<Bounded<TcpStream>>, Bounded<TcpStream>)> = None;
    let mut began = Instant::now();
    let mut sent = 0_u64;
    let mut scheduled = 0_u64;
    let mut head = String::new();
    while !stop.load(Ordering::Relaxed) {
        if paused.load(Ordering::Relaxed) {
            // Paused: the schedule starts again afterwards, with no burst.
            thread::sleep(Duration::from_millis(5));
            began = Instant::now();
            scheduled = 0;
            continue;
        }
        let due = Duration::from_micros(scheduled * 1_000_000 / per_lane);
        if let Some(wait) = due.checked_sub(began.elapsed()) {
            thread::sleep(wait);
        }
        if stream.is_none() {
            let Ok(s) = TcpStream::connect(proxy) else {
                thread::sleep(Duration::from_millis(10));
                continue;
            };
            let s = bounded_within(s, HANG);
            let _ = s.set_nodelay(true);
            stream = Some((BufReader::new(s.try_clone().expect("clone")), s));
        }
        let Some((reader, writer)) = stream.as_mut() else {
            continue;
        };
        sent += 1;
        scheduled += 1;
        // One request, one bound: the connection lives for the whole load.
        writer.restart();
        let request =
            format!("GET http://{origin}/load/{lane}/{sent} HTTP/1.1\r\nhost: {origin}\r\n\r\n");
        let mut ok = writer.write_all(request.as_bytes()).is_ok();
        // The head, then a content-length body.
        let mut length = 0_usize;
        while ok {
            head.clear();
            match reader.read_line(&mut head) {
                Ok(0) | Err(_) => ok = false,
                Ok(_) if head == "\r\n" => break,
                Ok(_) => {
                    if let Some(v) = head.to_ascii_lowercase().strip_prefix("content-length:") {
                        length = v.trim().parse().unwrap_or(0);
                    }
                }
            }
        }
        let mut body = vec![0_u8; length];
        ok = ok && reader.read_exact(&mut body).is_ok();
        if ok {
            done.fetch_add(1, Ordering::Relaxed);
        } else {
            stream = None;
        }
    }
}

/// The child process: an engine with `127.0.0.1` in scope, and the load.
/// Writes `started.json` and then `done` (answered requests) every 20 ms
/// into its directory; the load pauses while `pause` is there; ends when
/// `stop` appears there.
#[test]
#[ignore = "child process of the stall tests (TEAPOT_STALL_DIR)"]
fn engine_child() {
    let Some(root) = std::env::var_os(DIR_VAR).map(PathBuf::from) else {
        return; // skip-guard: a role: runs only when its test sets its variable
    };
    teapot_test_support::exit_with_parent();
    let project = root.join("p");
    std::fs::create_dir_all(project.join(".teapot")).expect("project dir");
    std::fs::create_dir_all(root.join("run")).expect("run dir");
    std::fs::write(
        project.join(".teapot/config.toml"),
        "[proxy]\nport = 0\nworkers = 4\n\n[[scope]]\nhost = \"127.0.0.1\"\n",
    )
    .expect("config");
    let env = Env::new()
        .with("XDG_RUNTIME_DIR", root.join("run"))
        .with("XDG_DATA_HOME", root.join("data"))
        .with("XDG_STATE_HOME", root.join("state"));
    let mut options = EngineOptions::new(ProjectDir::new(&project), env);
    options.handle_signals = false;
    options.log = None;
    // A pass: the parent set HOME and XDG_STATE_HOME for this process, so
    // hallpass's witness goes under the test's directory.
    options.policy.pass = std::env::var_os(PASS_VAR).map(PathBuf::from);
    let with_load = std::env::var_os(PASS_VAR).is_none();
    let (tx, rx) = mpsc::channel();
    let engine = thread::spawn(move || {
        engine::run(options, |started| {
            tx.send(started.clone()).expect("send started");
        })
    });
    let started = rx.recv_timeout(HANG).expect("the engine started");
    let origin = fast_origin();
    let done = Arc::new(AtomicU64::new(0));
    let flags = Arc::new([AtomicBool::new(false), AtomicBool::new(false)]);
    let lanes: Vec<JoinHandle<()>> = (0..if with_load {
        LOAD_CONNECTIONS as u64
    } else {
        0
    })
        .map(|lane| {
            let (done, flags) = (Arc::clone(&done), Arc::clone(&flags));
            let proxy = started.listener;
            thread::spawn(move || load(proxy, origin, lane, &done, &flags))
        })
        .collect();
    let info = json!({
        "socket": started.control_socket,
        "project_id": started.project_id.to_string(),
        "instance": started.instance,
        "listener": started.listener.to_string(),
        "project": project,
        "pid": std::process::id(),
    });
    std::fs::write(root.join("started.json.tmp"), info.to_string()).expect("started");
    std::fs::rename(root.join("started.json.tmp"), root.join("started.json")).expect("rename");
    while !root.join("stop").exists() {
        flags[1].store(root.join("pause").exists(), Ordering::Relaxed);
        std::fs::write(
            root.join("done.tmp"),
            done.load(Ordering::Relaxed).to_string(),
        )
        .expect("done");
        std::fs::rename(root.join("done.tmp"), root.join("done")).expect("rename");
        thread::sleep(Duration::from_millis(20));
    }
    flags[0].store(true, Ordering::Relaxed);
    for lane in lanes {
        let _ = lane.join();
    }
    started.shutdown.request();
    let _ = engine.join();
}

// ---- the parent: the TUI ------------------------------------------------------------

/// The child engine, as this process sees it.
pub struct Engine {
    child: Child,
    root: PathBuf,
    info: Value,
}

impl Engine {
    pub fn start(root: &Path) -> Self {
        Self::spawn(root, None)
    }

    /// The engine alone, bound to `pass`, with `127.0.0.1` in scope: for
    /// tests that need hallpass to spend (its witness directory comes from
    /// the process environment, so the engine cannot run in this process).
    pub fn with_pass(root: &Path, pass: &Path) -> Self {
        Self::spawn(root, Some(pass))
    }

    fn spawn(root: &Path, pass: Option<&Path>) -> Self {
        let mut command = teapot_test_support::role_command("stall::engine_child");
        command
            .args(["--ignored", "--test-threads=1", "--nocapture"])
            .env(DIR_VAR, root)
            .env("HOME", root)
            .env("XDG_STATE_HOME", root.join("state"))
            .env("XDG_DATA_HOME", root.join("data"))
            .env("XDG_RUNTIME_DIR", root.join("run"))
            .env_remove("TEAPOT_PASS")
            .env_remove(PASS_VAR);
        if let Some(pass) = pass {
            command.env(PASS_VAR, pass);
        }
        let child = command
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::inherit())
            .spawn()
            .expect("the child runs");
        let began = Instant::now();
        let file = root.join("started.json");
        while !file.exists() {
            assert!(began.elapsed() < HANG, "the child engine did not start");
            thread::sleep(Duration::from_millis(20));
        }
        let info = serde_json::from_str(&std::fs::read_to_string(&file).expect("read"))
            .expect("started.json");
        Self {
            child,
            root: root.to_owned(),
            info,
        }
    }

    fn pid(&self) -> String {
        self.info["pid"].to_string()
    }

    fn socket(&self) -> PathBuf {
        PathBuf::from(self.info["socket"].as_str().expect("socket"))
    }

    fn project_id(&self) -> String {
        self.info["project_id"].as_str().expect("id").to_owned()
    }

    pub fn listener(&self) -> SocketAddr {
        self.info["listener"]
            .as_str()
            .and_then(|s| s.parse().ok())
            .expect("listener")
    }

    fn project(&self) -> ProjectDir {
        ProjectDir::new(Path::new(self.info["project"].as_str().expect("project")))
    }

    pub fn endpoint(&self) -> Endpoint {
        Endpoint {
            socket: self.socket(),
            project: ProjectKey::parse(&self.project_id()).expect("key"),
            instance: self.info["instance"].as_str().expect("instance").to_owned(),
            via: None,
        }
    }

    /// Holds the database's write lock. The load pauses while it is taken,
    /// since an outside writer starves against a writer committing every
    /// few milliseconds (as `crates/teapot/tests/cli/kill.rs` found).
    fn stall_the_writer(&self) -> WriteLock {
        let pause = self.root.join("pause");
        std::fs::write(&pause, "").expect("pause");
        thread::sleep(Duration::from_millis(300));
        let lock = WriteLock::hold(&self.project());
        std::fs::remove_file(&pause).expect("resume the load");
        lock
    }

    /// Requests the load has had answered so far.
    fn answered(&self) -> u64 {
        std::fs::read_to_string(self.root.join("done"))
            .ok()
            .and_then(|s| s.trim().parse().ok())
            .unwrap_or(0)
    }

    pub fn call(&self, command: &str, args: &Value) -> Result<Envelope, CommandError> {
        call(&self.socket(), &self.project_id(), command, args)
    }
}

impl Drop for Engine {
    fn drop(&mut self) {
        let _ = std::fs::write(self.root.join("stop"), "");
        let began = Instant::now();
        while self.child.try_wait().ok().flatten().is_none() {
            if began.elapsed() > HANG {
                let _ = self.child.kill();
                break;
            }
            thread::sleep(Duration::from_millis(20));
        }
        let _ = self.child.wait();
    }
}

fn call(
    socket: &Path,
    project: &str,
    command: &str,
    args: &Value,
) -> Result<Envelope, CommandError> {
    Connection::connect(
        socket,
        &Hello::new(ClientKind::Cli, Some(project.to_owned())),
        &ClientConfig::default(),
    )
    .expect("control socket")
    .call(
        command,
        args,
        Confirmation::None,
        &mut CollectItems::default(),
    )
}

/// An origin that answers its first connection (the capture) with `200` and
/// holds every later request unanswered, saying on `heard` that it arrived.
pub fn holding_origin(heard: mpsc::Sender<()>) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    thread::spawn(move || {
        for (n, stream) in listener.incoming().enumerate() {
            let Ok(stream) = stream else { continue };
            let heard = heard.clone();
            thread::spawn(move || {
                let stream = bounded_within(stream, HANG);
                let mut reader = BufReader::new(stream.try_clone().expect("clone"));
                let mut writer = stream;
                let mut line = String::new();
                loop {
                    line.clear();
                    if reader.read_line(&mut line).unwrap_or(0) == 0 {
                        return;
                    }
                    if line == "\r\n" {
                        break;
                    }
                }
                if n == 0 {
                    let _ = writer.write_all(
                        b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok",
                    );
                    return;
                }
                let _ = heard.send(());
                // Held: read until the peer gives up (or the bound, which is
                // longer than any test here).
                writer.restart();
                let mut sink = [0_u8; 256];
                while reader.read(&mut sink).is_ok_and(|n| n > 0) {}
            });
        }
    });
    addr
}

/// Holds the database's write lock from another process (the `sqlite3`
/// shell; this crate has no SQLite binding), inside `BEGIN IMMEDIATE`, until
/// dropped.
struct WriteLock(Child);

impl WriteLock {
    /// Takes the lock; a race lost to the engine's writer ends the shell
    /// (`.bail on`) and another is started.
    fn hold(dir: &ProjectDir) -> Self {
        let began = Instant::now();
        loop {
            let mut child = Command::new("sqlite3")
                .arg(dir.db_path())
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .spawn()
                .expect("the sqlite3 shell runs");
            child
                .stdin
                .as_mut()
                .expect("stdin")
                .write_all(b".bail on\n.timeout 30000\nBEGIN IMMEDIATE;\nSELECT 'held';\n")
                .expect("write");
            let out = LineReader::spawn(child.stdout.take().expect("stdout"));
            // The shell's own `.timeout` is 30 s: the bound is for a shell
            // that neither says `held` nor ends.
            let line = match out.recv_until(began + HANG) {
                Line::Text(line) => line,
                Line::TimedOut => {
                    let _ = child.kill();
                    let _ = child.wait();
                    panic!("the write lock was never taken: the shell said nothing");
                }
                Line::Eof | Line::Overflow => String::new(),
            };
            if line.trim() == "held" {
                return Self(child);
            }
            let _ = child.wait();
            assert!(began.elapsed() < HANG, "the write lock was never taken");
        }
    }
}

impl Drop for WriteLock {
    fn drop(&mut self) {
        if let Some(stdin) = self.0.stdin.as_mut() {
            let _ = stdin.write_all(b"ROLLBACK;\n.quit\n");
        }
        drop(self.0.stdin.take());
        let _ = self.0.wait();
    }
}

/// The TUI as `teapot tui` builds it on an engine it attaches to.
pub fn tui(engine: &Engine) -> (Simulator<App>, Attachment) {
    let (bridge, feed) = Bridge::new(20_000);
    let attachment = Attachment::start_with(
        engine.endpoint(),
        feed,
        teapot_tui::views::flows::noise::effective("", true),
    )
    .expect("attach");
    let app = App::new(LogBuffer::default())
        .with_keymap(Keymap::defaults(teapot_tui::app::actions::ACTIONS))
        .with_bridge(bridge)
        .with_client(SharedClient::new(attachment.command_client()))
        .with_selection(attachment.selection())
        .with_tail_filter(attachment.tail_filter());
    (Simulator::new(app), attachment)
}

/// The UI loop for `period`: a Dirty and a frame every 33 ms (the active
/// tick), as the runtime would.
pub fn run_ui(sim: &mut Simulator<App>, period: Duration) {
    let until = Instant::now() + period;
    while Instant::now() < until {
        sim.event(&Event::Dirty);
        let _ = sim.screen(LARGE.0, LARGE.1);
        thread::sleep(Duration::from_millis(33));
    }
}

/// Captures one request to `origin` and returns its flow ID.
fn capture(engine: &Engine, origin: SocketAddr) -> u64 {
    let mut stream = bounded_within(
        TcpStream::connect(engine.listener()).expect("connect"),
        HANG,
    );
    write!(
        stream,
        "GET http://{origin}/capture HTTP/1.1\r\nhost: {origin}\r\nconnection: close\r\n\r\n"
    )
    .expect("write");
    let mut reply = Vec::new();
    let _ = stream.read_to_end(&mut reply);
    assert!(reply.starts_with(b"HTTP/1.1 200"), "{reply:?}");
    let began = Instant::now();
    loop {
        let listed = engine
            .call("flows.list", &json!({"filter": ["path:/capture"]}))
            .expect("flows list");
        if let Some(id) = listed
            .value
            .as_array()
            .and_then(|rows| rows.iter().find(|r| r["state"] == "complete"))
            .and_then(|r| r["id"].as_u64())
        {
            return id;
        }
        assert!(began.elapsed() < HANG, "the capture was not stored");
        thread::sleep(Duration::from_millis(20));
    }
}

/// Starts `flows replay <flow>` from a CLI connection on a thread.
fn replay(engine: &Engine, flow: u64) -> JoinHandle<Result<Envelope, CommandError>> {
    let (socket, project) = (engine.socket(), engine.project_id());
    thread::spawn(move || {
        call(
            &socket,
            &project,
            "flows.replay",
            &json!({"flow": flow.to_string()}),
        )
    })
}

/// Waits for a thread's result, with the hang guard.
fn join<T: Send + 'static>(handle: JoinHandle<T>) -> T {
    let began = Instant::now();
    while !handle.is_finished() {
        assert!(began.elapsed() < HANG, "the replay never ended");
        thread::sleep(Duration::from_millis(10));
    }
    handle.join().expect("the thread")
}

fn assert_cut_by_the_stop(result: Result<Envelope, CommandError>) {
    let error = result.expect_err("the stop cut the replay");
    assert_eq!(error.reason(), "operator", "{error:?}");
}

/// The load's rate over a window, requests a second.
fn rate(from: u64, to: u64, window: Duration) -> u64 {
    (to - from) * 1_000 / u64::try_from(window.as_millis()).unwrap_or(u64::MAX).max(1)
}

#[test]
#[ignore = "real time: 40 s at 5,000 requests/s; run alone in release (module docs)"]
fn a_ui_stalled_10_s_at_5000_a_second_holds_its_rss_and_teapot_stop_cuts_a_replay_during_it() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let engine = Engine::start(tmp.path());
    let (heard_tx, heard) = mpsc::channel();
    let origin = holding_origin(heard_tx);
    let flow = capture(&engine, origin);
    let (mut sim, attachment) = tui(&engine);
    let me = std::process::id().to_string();

    let warm = engine.answered();
    let warm_began = Instant::now();
    run_ui(&mut sim, WARM_UP);
    let offered = rate(warm, engine.answered(), warm_began.elapsed());
    eprintln!(
        "UI stall: after warm-up RSS KiB {}, {:?}",
        rss_kib(&me),
        sim.model().bridge().feed().stats()
    );
    let before = rss_kib(&me);
    let answered = engine.answered();
    let shown_before = sim.model().bridge().rows().last().map(|r| r.id);
    let sent = sim.model().bridge().feed().stats().dirty_sent;
    let began = Instant::now();

    // The stall: this thread does not touch the TUI.
    let replayed = replay(&engine, flow);
    heard
        .recv_timeout(HANG)
        .expect("the replay reached its origin");
    let stop = engine.call("stop", &json!({})).expect("teapot stop acts");
    let cancelled = stop.value["cancelled"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    assert_eq!(cancelled.len(), 1, "{stop:?}");
    assert_eq!(cancelled[0]["kind"], "replay", "{stop:?}");
    assert_cut_by_the_stop(join(replayed));
    let mut samples = Vec::new();
    while began.elapsed() < STALL {
        samples.push(rss_kib(&me));
        thread::sleep(Duration::from_millis(500).min(STALL.saturating_sub(began.elapsed())));
    }
    eprintln!(
        "UI stall: TUI RSS KiB every 0.5 s during the stall {samples:?}, store bytes {}",
        sim.model().bridge().allocated()
    );
    let during = rss_kib(&me);
    let stalled_rate = rate(answered, engine.answered(), began.elapsed());
    let stats = sim.model().bridge().feed().stats();
    assert!(
        stats.dirty_sent - sent <= 1,
        "one Dirty outstanding: {stats:?}"
    );

    run_ui(&mut sim, SETTLE);
    let after = rss_kib(&me);
    let shown_after = sim.model().bridge().rows().last().map(|r| r.id);
    eprintln!(
        "UI stall: TUI RSS KiB before {before}, end of stall {during}, +5 s {after}; \
         {stalled_rate} requests/s during the stall; {stats:?}"
    );
    assert!(
        offered >= RATE * 95 / 100,
        "the load reached {offered}/s before"
    );
    assert!(
        stalled_rate >= RATE * 95 / 100,
        "the load reached {stalled_rate}/s"
    );
    assert!(
        during.saturating_sub(before) <= LIMIT_KIB,
        "the TUI grew {} KiB during the stall",
        during - before
    );
    assert!(
        after.saturating_sub(before) <= LIMIT_KIB,
        "the TUI grew {} KiB after the stall",
        after - before
    );
    assert!(shown_after > shown_before, "the TUI caught up");
    drop(sim);
    drop(attachment);
}

#[test]
#[ignore = "real time: 40 s at 5,000 requests/s; run alone in release (module docs)"]
fn a_writer_stalled_10_s_at_5000_a_second_holds_rss_and_the_stop_key_cuts_a_replay_during_it() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let engine = Engine::start(tmp.path());
    let (heard_tx, heard) = mpsc::channel();
    let origin = holding_origin(heard_tx);
    let flow = capture(&engine, origin);
    let (mut sim, attachment) = tui(&engine);
    let me = std::process::id().to_string();

    let warm = engine.answered();
    let warm_began = Instant::now();
    run_ui(&mut sim, WARM_UP);
    let offered = rate(warm, engine.answered(), warm_began.elapsed());
    let before = rss_kib(&me);
    let engine_before = rss_kib(&engine.pid());
    // The stall: nothing can be committed. The queue fills within the
    // first two seconds; from then on the proxy pushes back on the load.
    let lock = engine.stall_the_writer();
    let answered = engine.answered();
    let began = Instant::now();
    run_ui(&mut sim, Duration::from_secs(2));
    let engine_full = rss_kib(&engine.pid());
    // A replay now waits for room in the full queue to record its flow: it
    // is in flight but has sent nothing. The TUI's stop key cuts it.
    let replayed = replay(&engine, flow);
    run_ui(&mut sim, Duration::from_secs(1));
    assert!(!replayed.is_finished(), "the replay is in flight");
    sim.key(Key::ctrl('x'));
    let key_at = began.elapsed();
    let text = sim.screen(LARGE.0, LARGE.1).text();
    assert!(
        text.contains(&format!("stopped 1: replay of flow {flow}")),
        "the toast: {text}"
    );
    assert!(text.contains("stopped: 1 cancelled"), "the header: {text}");
    let result = join(replayed);
    let stopped_at = began.elapsed();
    eprintln!(
        "writer stall: stop key answered at {key_at:?}, the replay ended at {stopped_at:?}: {result:?}"
    );
    assert_cut_by_the_stop(result);
    assert!(stopped_at < STALL, "the stop acted during the stall");
    assert!(heard.try_recv().is_err(), "the cut replay sent nothing");
    let mut samples = Vec::new();
    while began.elapsed() < STALL {
        run_ui(
            &mut sim,
            Duration::from_millis(500).min(STALL.saturating_sub(began.elapsed())),
        );
        samples.push((rss_kib(&me), rss_kib(&engine.pid())));
    }
    let during = rss_kib(&me);
    let engine_during = rss_kib(&engine.pid());
    let stalled_rate = rate(answered, engine.answered(), began.elapsed());
    drop(lock);

    run_ui(&mut sim, SETTLE);
    let after = rss_kib(&me);
    eprintln!(
        "writer stall: {offered} requests/s offered before the stall, {stalled_rate}/s answered during it; \
         stop acted at {stopped_at:?}; TUI RSS KiB before {before}, end of stall {during}, +5 s {after}; \
         engine RSS KiB before {engine_before}, +2 s {engine_full}, end of stall {engine_during}; \
         (TUI, engine) every 0.5 s {samples:?}"
    );
    assert!(offered >= RATE * 95 / 100, "the load reached {offered}/s");
    assert!(
        during.saturating_sub(before) <= LIMIT_KIB,
        "the TUI grew {} KiB during the stall",
        during - before
    );
    assert!(
        after.saturating_sub(before) <= LIMIT_KIB,
        "the TUI grew {} KiB after the stall",
        after - before
    );
    assert!(
        engine_during.saturating_sub(engine_full) <= LIMIT_KIB,
        "the engine grew {} KiB with its queue full",
        engine_during - engine_full
    );
    drop(sim);
    drop(attachment);
}
