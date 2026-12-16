//! bn-3czy: `teapot engine pipe`, the built binary between a client that
//! speaks the control protocol on the pipe's standard input and output and
//! a real engine (`proxy start --detach`) on loopback.
//!
//! Every wait has a hang guard; nothing asserts a wall-clock duration. Each
//! test stops its engine and checks that no process it started is left.

use std::fs;
use std::io::{Read as _, Write as _};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use teapot_api::registry::{ClientKind, Confirmation, error_schema};
use teapot_api::socket::protocol::{
    ClientFrame, Hello, MAX_CLIENT_FRAME, MAX_SERVER_FRAME, RequestFrame, ServerFrame, decode,
    encode,
};
use teapot_store::lock::EngineLock;
use teapot_store::project::ProjectDir;
use teapot_test_support::pipe::{DRAIN_BOUND, Line, LineReader, first_line, read_all};

use crate::exit_codes::{code, stderr, stdout};
use teapot_test_support::sock::{bounded, bounded_within};

/// Hang guard for one wait.
const GUARD: Duration = Duration::from_secs(45);

/// The pipe's one buffer per direction (`engine_pipe::CHUNK`).
const CHUNK: u64 = 64 * 1024;

struct World {
    tmp: tempfile::TempDir,
}

impl World {
    fn new() -> Self {
        let tmp = tempfile::tempdir().expect("tempdir");
        for dir in ["run", "data", "state"] {
            fs::create_dir(tmp.path().join(dir)).expect("dir");
        }
        fs::set_permissions(tmp.path().join("run"), fs::Permissions::from_mode(0o700))
            .expect("chmod");
        Self { tmp }
    }

    fn root(&self) -> &Path {
        self.tmp.path()
    }

    fn project(&self) -> PathBuf {
        self.root().join("p")
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut cmd = self.prepared(env!("CARGO_BIN_EXE_teapot"));
        cmd.args(args);
        cmd
    }

    /// `program` with the test's private directories and environment.
    fn prepared(&self, program: &str) -> Command {
        let mut cmd = Command::new(program);
        cmd.env("HOME", self.root())
            .env("XDG_RUNTIME_DIR", self.root().join("run"))
            .env("XDG_DATA_HOME", self.root().join("data"))
            .env("XDG_STATE_HOME", self.root().join("state"))
            .env_remove("XDG_CACHE_HOME")
            .env_remove("TEAPOT_PASS")
            .env_remove("TEAPOT_FORMAT")
            .env_remove("TEAPOT_PLAYPEN")
            .env_remove("TEAPOT_ENFORCED")
            .env_remove("TEAPOT_DETACHED")
            .env_remove("NO_COLOR")
            .current_dir(self.root())
            .stdin(Stdio::null());
        cmd
    }

    /// `teapot ARGS --project p --json`: the exit code and the last JSON
    /// line of stdout (success) or stderr.
    fn json(&self, args: &[&str]) -> (i32, Value) {
        self.json_at(&self.project(), args)
    }

    /// [`World::json`] for the project at `project`.
    fn json_at(&self, project: &Path, args: &[&str]) -> (i32, Value) {
        let mut all = args.to_vec();
        all.extend(["--project", project.to_str().expect("utf-8"), "--json"]);
        let out = self.command(&all).output().expect("teapot runs");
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
        (
            code(&out),
            serde_json::from_str(last).unwrap_or(Value::Null),
        )
    }

    /// Starts the project's engine; its proxy listener.
    fn start(&self) -> String {
        let (exit, value) = self.json(&["proxy", "start", "--detach", "--listen", "127.0.0.1:0"]);
        assert_eq!(exit, 0, "{value:#}");
        value["proxy"]["engine"]["listener"]
            .as_str()
            .expect("listener")
            .to_owned()
    }

    fn stop(&self) {
        let (exit, value) = self.json(&["proxy", "stop", "--timeout", "10"]);
        assert_eq!(exit, 0, "{value:#}");
        self.assert_no_engine();
    }

    fn holder(&self) -> Option<teapot_store::lock::Holder> {
        EngineLock::holder(&ProjectDir::new(self.project()).lock_path()).expect("lock readable")
    }

    fn assert_no_engine(&self) {
        wait_for("the engine to be gone", || self.holder().is_none());
        teapot_test_support::procs::wait_none_left(self.root(), GUARD)
            .expect("no process of the test is left");
    }

    /// `teapot engine pipe --project p` with its standard streams piped.
    fn pipe(&self, extra: &[&str]) -> Pipe {
        let project = self.project();
        let mut args = vec![
            "engine",
            "pipe",
            "--project",
            project.to_str().expect("utf-8"),
        ];
        args.extend_from_slice(extra);
        Pipe::spawn(self.command(&args))
    }

    /// The project's socket directory, under the runtime directory.
    fn socket_dir(&self) -> PathBuf {
        let base = self.root().join("run/teapot");
        let mut dirs: Vec<PathBuf> = fs::read_dir(&base)
            .expect("runtime dir")
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.is_dir())
            .collect();
        assert_eq!(dirs.len(), 1, "{dirs:?}");
        dirs.remove(0)
    }
}

impl Drop for World {
    fn drop(&mut self) {
        if self.holder().is_some() {
            let _ = self.json(&["proxy", "stop", "--timeout", "10"]);
        }
        teapot_test_support::procs::kill_mentioning(self.root());
    }
}

fn wait_for(what: &str, mut done: impl FnMut() -> bool) {
    let deadline = Instant::now() + GUARD;
    while !done() {
        assert!(Instant::now() < deadline, "no {what} within {GUARD:?}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// A running pipe: its stdin, its stdout's lines through a reader thread,
/// and its stderr.
struct Pipe {
    child: Child,
    stdin: Option<ChildStdin>,
    lines: LineReader,
}

impl Pipe {
    fn spawn(mut command: Command) -> Self {
        let mut child = command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn the pipe");
        let stdin = child.stdin.take();
        let out = child.stdout.take().expect("stdout");
        // A frame is at most `MAX_SERVER_FRAME` bytes.
        let lines = LineReader::spawn_capped(out, MAX_SERVER_FRAME + 1);
        Self {
            child,
            stdin,
            lines,
        }
    }

    fn pid(&self) -> u32 {
        self.child.id()
    }

    fn send(&mut self, frame: &ClientFrame) {
        let bytes = encode(frame, MAX_CLIENT_FRAME).expect("encode");
        let stdin = self.stdin.as_mut().expect("stdin open");
        stdin.write_all(&bytes).expect("write to the pipe");
        stdin.flush().expect("flush");
    }

    fn hello(&mut self) {
        self.send(&ClientFrame::Hello(Hello::new(ClientKind::Cli, None)));
    }

    fn request(&mut self, id: u64, command: &str, args: Value) {
        self.send(&ClientFrame::Request(RequestFrame {
            id,
            command: command.to_owned(),
            args,
            confirmation: Confirmation::None,
        }));
    }

    /// The next line on stdout, as it came.
    fn line(&self) -> String {
        let Line::Text(line) = self.lines.recv_until(Instant::now() + GUARD) else {
            panic!("no line from the pipe within {GUARD:?}");
        };
        line
    }

    /// The next frame on stdout.
    fn frame(&self) -> ServerFrame {
        let Line::Text(line) = self.lines.recv_until(Instant::now() + GUARD) else {
            panic!("no frame from the pipe within {GUARD:?}");
        };
        decode(line.as_bytes(), MAX_SERVER_FRAME)
            .unwrap_or_else(|e| panic!("not a frame ({e}): {line}"))
    }

    /// The welcome, checked against the project's lock.
    fn welcome(&self, world: &World) -> teapot_api::socket::protocol::Welcome {
        let ServerFrame::Welcome(welcome) = self.frame() else {
            panic!("the first frame is not a welcome");
        };
        let holder = world.holder().expect("an engine holds the project");
        assert_eq!(welcome.instance, holder.instance);
        assert_eq!(welcome.pid, holder.pid);
        welcome
    }

    /// Closes the pipe's stdin.
    fn close_input(&mut self) {
        self.stdin = None;
    }

    /// Waits for the pipe to exit: its exit code, the rest of stdout (whole
    /// lines) and stderr.
    fn finish(self) -> (i32, Vec<String>, String) {
        self.finish_within(DRAIN_BOUND)
    }

    /// [`Pipe::finish`] with a bound of the caller's choice on the wait for
    /// the pipe's output to end.
    fn finish_within(mut self, bound: Duration) -> (i32, Vec<String>, String) {
        self.stdin = None;
        let deadline = Instant::now() + GUARD;
        let status = loop {
            if let Some(status) = self.child.try_wait().expect("wait") {
                break status;
            }
            assert!(
                Instant::now() < deadline,
                "the pipe did not end within {GUARD:?}"
            );
            std::thread::sleep(Duration::from_millis(10));
        };
        // The child is gone, but a grandchild may still hold its stdout:
        // take what the reader has, with a bound (`rx.iter()` would wait for
        // ever; bn-v0tg).
        let rest = self.lines.drain(bound);
        let err = self.child.stderr.take().map_or_else(String::new, read_all);
        (status.code().expect("exited, not killed"), rest, err)
    }
}

impl Drop for Pipe {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// bn-v0tg: a pipe that exits but leaves a grandchild holding its stdout
/// fails `finish` within the bound. `finish` used to collect the reader's
/// channel with `rx.iter()`, which waits until the grandchild lets go: the
/// test hung for the life of the grandchild (here 3 s; in a real run, for
/// ever).
#[test]
fn finish_fails_in_bounded_time_when_a_grandchild_holds_the_pipes_stdout() {
    let mut command = Command::new("sh");
    command.args(["-c", "echo first; sleep 3 & exit 0"]);
    let pipe = Pipe::spawn(command);
    let began = Instant::now();
    let failed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _ = pipe.finish_within(Duration::from_millis(300));
    }));
    let message = failed
        .expect_err("a stdout that stays open must fail finish")
        .downcast::<String>()
        .expect("a formatted message");
    assert!(
        message.contains("did not reach end of file within"),
        "{message}"
    );
    assert!(
        began.elapsed() < Duration::from_secs(3),
        "failed at the bound, not when the grandchild ended: {:?}",
        began.elapsed()
    );
}

/// The done frame of request `id`: its exit and body.
fn done(frame: ServerFrame, id: u64) -> (u8, Value) {
    match frame {
        ServerFrame::Done {
            id: got,
            exit,
            body,
        } if got == id => (exit.code(), body),
        other => panic!("expected done {id}, got {other:?}"),
    }
}

/// A loopback origin answering every request with `ok`.
fn origin() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind origin");
    let addr = listener.local_addr().expect("addr");
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(s) = stream else { return };
            let mut s = bounded(s);
            let mut buf = [0u8; 4096];
            let mut seen = Vec::new();
            while !seen.windows(4).any(|w| w == b"\r\n\r\n") {
                match s.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => seen.extend_from_slice(&buf[..n]),
                }
            }
            let _ =
                s.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok");
        }
    });
    addr
}

fn get_via(proxy: &str, origin: SocketAddr) -> String {
    let mut s = bounded_within(TcpStream::connect(proxy).expect("proxy"), GUARD);
    write!(
        s,
        "GET http://{origin}/pipe HTTP/1.1\r\nHost: {origin}\r\nConnection: close\r\n\r\n"
    )
    .expect("write");
    let mut out = String::new();
    let _ = s.read_to_string(&mut out);
    out
}

/// The socket inodes process `pid` holds, from its descriptors.
fn socket_inodes(pid: u32) -> Vec<String> {
    fs::read_dir(format!("/proc/{pid}/fd"))
        .expect("fds")
        .flatten()
        .filter_map(|e| fs::read_link(e.path()).ok())
        .filter_map(|l| {
            l.to_str()?
                .strip_prefix("socket:[")?
                .strip_suffix(']')
                .map(str::to_owned)
        })
        .collect()
}

/// The inodes in one of `/proc/PID/net/{tcp,tcp6,unix}` (any state).
fn net_inodes(pid: u32, table: &str) -> Vec<String> {
    let text = fs::read_to_string(format!("/proc/{pid}/net/{table}")).unwrap_or_default();
    let column = if table == "unix" { 6 } else { 9 };
    text.lines()
        .skip(1)
        .filter_map(|l| l.split_whitespace().nth(column).map(str::to_owned))
        .collect()
}

/// The pipe holds one socket, a Unix one (its two directions hold one
/// descriptor each): no TCP socket, listening or not. It runs its main
/// thread and its input thread, and starts no process.
fn assert_one_unix_socket_two_threads_no_children(pid: u32) {
    let mut sockets = socket_inodes(pid);
    sockets.sort();
    sockets.dedup();
    let unix = net_inodes(pid, "unix");
    assert_eq!(sockets.len(), 1, "{sockets:?}");
    assert!(
        unix.contains(&sockets[0]),
        "{sockets:?} is not a Unix socket"
    );
    assert!(
        !["tcp", "tcp6"]
            .iter()
            .any(|t| net_inodes(pid, t).contains(&sockets[0])),
        "{sockets:?} is a TCP socket"
    );
    let tasks: Vec<String> = fs::read_dir(format!("/proc/{pid}/task"))
        .expect("tasks")
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    // `comm` is cut to 15 bytes. Under the tests the binary also runs the
    // test-owner watch (bn-1zne), which a release build does not.
    let mut names: Vec<String> = tasks
        .iter()
        .map(|t| {
            fs::read_to_string(format!("/proc/{pid}/task/{t}/comm"))
                .expect("comm")
                .trim()
                .to_owned()
        })
        .filter(|n| n != "teapot-test-own")
        .collect();
    names.sort();
    assert_eq!(names, ["engine-pipe-inp", "teapot"], "threads");
    for task in &tasks {
        let children =
            fs::read_to_string(format!("/proc/{pid}/task/{task}/children")).expect("children");
        assert!(children.trim().is_empty(), "children: {children}");
    }
}

/// A pair of processes, each a pipe and the client on its stdin and
/// stdout: one streams events (`flows tail`) while the other asks for
/// status, at the same time, through one engine. Then end of input on
/// each: the pipe half-closes, the engine closes, the pipe exits 0 with
/// whole frames on stdout and nothing on stderr.
#[test]
fn a_pair_of_pipes_carries_status_and_events_at_once_and_ends_on_end_of_input() {
    let world = World::new();
    let proxy = world.start();
    let origin = origin();

    let mut events = world.pipe(&[]);
    events.hello();
    let welcome = events.welcome(&world);
    assert_eq!(
        welcome.protocol,
        teapot_api::socket::protocol::PROTOCOL_VERSION
    );
    events.request(1, "flows.tail", json!({"since": "0"}));

    let mut status = world.pipe(&[]);
    status.hello();
    status.welcome(&world);
    status.request(7, "proxy.status", json!({}));
    let (exit, body) = done(status.frame(), 7);
    assert_eq!(exit, 0, "{body:#}");
    assert_eq!(body["proxy"]["running"], true, "{body:#}");

    // An event arrives on one pipe while the other keeps answering.
    assert!(get_via(&proxy, origin).starts_with("HTTP/1.1 200"));
    let item = loop {
        match events.frame() {
            ServerFrame::Item { id: 1, item } if item.to_string().contains("/pipe") => break item,
            ServerFrame::Item { id: 1, .. } | ServerFrame::Gap { id: 1, .. } => {}
            other => panic!("unexpected frame on the tail: {other:?}"),
        }
    };
    assert!(item.to_string().contains("/pipe"), "{item}");
    status.request(8, "proxy.status", json!({}));
    let (exit, _) = done(status.frame(), 8);
    assert_eq!(exit, 0);

    // Both directions run: the main thread and the input thread, one
    // Unix socket, no TCP socket, no child process.
    assert_one_unix_socket_two_threads_no_children(events.pid());
    assert_one_unix_socket_two_threads_no_children(status.pid());

    // End of input while the tail runs: the engine ends it and closes.
    events.close_input();
    let (exit, rest, err) = events.finish();
    assert_eq!(exit, 0, "{err}");
    assert_eq!(err, "");
    for line in &rest {
        decode::<ServerFrame>(line.as_bytes(), MAX_SERVER_FRAME)
            .unwrap_or_else(|e| panic!("a partial frame ({e}): {line}"));
    }
    // End of input between requests.
    let (exit, rest, err) = status.finish();
    assert_eq!((exit, rest.len(), err.as_str()), (0, 0, ""));

    world.stop();
}

/// The engine goes away while a stream runs: the pipe sees its end of
/// stream and exits 0; the client's end of the pipe gets end of file.
#[test]
fn the_engine_going_away_ends_the_pipe() {
    let world = World::new();
    world.start();
    let mut pipe = world.pipe(&[]);
    pipe.hello();
    pipe.welcome(&world);
    pipe.request(1, "flows.tail", json!({}));
    // The request was read before the engine goes: a status on another
    // connection answers after it.
    let (exit, value) = world.json(&["proxy", "status"]);
    assert_eq!(exit, 0, "{value:#}");
    let holder = world.holder().expect("engine");
    let killed = Command::new("kill")
        .args(["-KILL", &holder.pid.to_string()])
        .status()
        .expect("kill");
    assert!(killed.success());
    let (exit, rest, err) = pipe.finish();
    assert!(rest.is_empty(), "{rest:?}");
    assert_eq!((exit, err.as_str()), (0, ""));
    world.assert_no_engine();
}

/// A reader that does not read: the pipe stops reading the engine while
/// standard output is full, so its memory stays within its buffers however
/// much the engine has to send. Then the reader catches up and gets every
/// answer, in order.
#[test]
fn a_slow_reader_holds_the_pipe_to_its_buffers() {
    const REQUESTS: u64 = 400;
    let world = World::new();
    world.start();
    let mut child = world
        .command(&[
            "engine",
            "pipe",
            "--project",
            world.project().to_str().expect("utf-8"),
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn");
    let pid = child.id();
    let mut stdin = child.stdin.take().expect("stdin");
    // Nothing reads the pipe's stdout until the end of the stall: only the
    // welcome is taken (a byte at a time, so nothing past it), and a reader
    // thread starts after the stall.
    let stdout = child.stdout.take().expect("stdout");
    let hello = encode(
        &ClientFrame::Hello(Hello::new(ClientKind::Cli, None)),
        MAX_CLIENT_FRAME,
    )
    .expect("hello");
    stdin.write_all(&hello).expect("hello");
    let (line, stdout) = first_line(stdout, GUARD, "the welcome");
    assert!(line.contains("\"welcome\""), "{line}");
    // Each answer is the whole schema list, about 28 KiB: together far more
    // than the pipe's buffers and the kernel's.
    let writer = std::thread::spawn(move || {
        for id in 1..=REQUESTS {
            let frame = ClientFrame::Request(RequestFrame {
                id,
                command: "schema".to_owned(),
                args: json!({}),
                confirmation: Confirmation::None,
            });
            let bytes = encode(&frame, MAX_CLIENT_FRAME).expect("encode");
            stdin.write_all(&bytes).expect("request");
        }
        stdin
    });
    // The pipe's memory once the first answers are under way, then after
    // the engine had time to answer far more than every buffer between it
    // and the reader holds. A slower machine fills less, which cannot fail
    // the bound.
    std::thread::sleep(Duration::from_millis(500));
    let before = vm(pid, "VmRSS:");
    std::thread::sleep(Duration::from_secs(3));
    let peak = vm(pid, "VmHWM:");
    let grown = peak.saturating_sub(before);
    assert!(
        grown < 2 * CHUNK + 512 * 1024,
        "the pipe grew by {grown} bytes while its reader did not read (RSS {before}, peak {peak})"
    );
    let lines = LineReader::spawn_capped(stdout, MAX_SERVER_FRAME + 1);
    let mut bytes = 0u64;
    for id in 1..=REQUESTS {
        let line = lines.expect_line_before(Instant::now() + GUARD, "a frame");
        // The newline the reader took off counts as before.
        bytes += line.len() as u64 + 1;
        let frame = decode(line.as_bytes(), MAX_SERVER_FRAME).expect("a frame");
        let (exit, body) = done(frame, id);
        assert_eq!(exit, 0, "{body:#}");
    }
    assert!(
        bytes > 128 * CHUNK,
        "{bytes} bytes are too few to show a bound"
    );
    drop(writer.join().expect("all requests written"));
    let deadline = Instant::now() + GUARD;
    let status = loop {
        if let Some(status) = child.try_wait().expect("wait") {
            break status;
        }
        assert!(Instant::now() < deadline, "the pipe did not end");
        std::thread::sleep(Duration::from_millis(10));
    };
    assert_eq!(
        lines.recv_until(Instant::now() + GUARD),
        Line::Eof,
        "more on stdout after the last answer"
    );
    let err = read_all(child.stderr.take().expect("stderr"));
    assert_eq!((status.code(), err.as_str()), (Some(0), ""));
    world.stop();
}

/// A `/proc/PID/status` value in bytes.
fn vm(pid: u32, key: &str) -> u64 {
    let status = fs::read_to_string(format!("/proc/{pid}/status")).expect("status");
    let kib: u64 = status
        .lines()
        .find_map(|l| l.strip_prefix(key))
        .and_then(|v| v.split_whitespace().next())
        .and_then(|v| v.parse().ok())
        .expect("a value in kB");
    kib * 1024
}

/// The reader of the pipe's output goes away: the next write fails with
/// `EPIPE` and the pipe ends at once, exit 0, nothing on stderr. The engine
/// keeps running.
#[test]
fn a_reader_that_goes_away_ends_the_pipe_cleanly() {
    let world = World::new();
    world.start();
    let mut command = world.command(&[
        "engine",
        "pipe",
        "--project",
        world.project().to_str().expect("utf-8"),
    ]);
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn");
    let mut stdin = child.stdin.take().expect("stdin");
    let hello = encode(
        &ClientFrame::Hello(Hello::new(ClientKind::Cli, None)),
        MAX_CLIENT_FRAME,
    )
    .expect("hello");
    stdin.write_all(&hello).expect("hello");
    // The welcome, then the reader goes away: the pipe is closed, not read on.
    let (welcome, out) = first_line(child.stdout.take().expect("stdout"), GUARD, "the welcome");
    assert!(welcome.contains("\"welcome\""), "{welcome}");
    drop(out);
    let request = encode(
        &ClientFrame::Request(RequestFrame {
            id: 1,
            command: "proxy.status".to_owned(),
            args: json!({}),
            confirmation: Confirmation::None,
        }),
        MAX_CLIENT_FRAME,
    )
    .expect("request");
    stdin.write_all(&request).expect("request");
    let deadline = Instant::now() + GUARD;
    let status = loop {
        if let Some(status) = child.try_wait().expect("wait") {
            break status;
        }
        assert!(Instant::now() < deadline, "the pipe did not end on EPIPE");
        std::thread::sleep(Duration::from_millis(10));
    };
    let err = read_all(child.stderr.take().expect("stderr"));
    assert_eq!((status.code(), err.as_str()), (Some(0), ""));
    let (exit, value) = world.json(&["proxy", "status"]);
    assert_eq!(exit, 0, "{value:#}");
    world.stop();
}

/// With no engine the pipe exits 2 at once, without reading its input (it
/// is never closed here), with one error on stderr and nothing on stdout.
/// It starts no engine and creates nothing: no project, no lock, no socket
/// directory. With `--json` the error is the error envelope.
#[test]
fn with_no_engine_the_pipe_refuses_before_reading_and_starts_nothing() {
    let world = World::new();
    let mut pipe = world.pipe(&["--json"]);
    let stdin = pipe.stdin.take();
    let (exit, rest, err) = pipe.finish();
    drop(stdin);
    assert_eq!(exit, 2, "{err}");
    assert!(rest.is_empty(), "{rest:?}");
    let envelope: Value = serde_json::from_str(err.trim()).expect("one JSON line");
    assert_eq!(err.trim().lines().count(), 1, "{err}");
    let errors = crate::json_schema::check(&error_schema(), &envelope);
    assert!(errors.is_empty(), "{errors:?}\n{envelope:#}");
    let scrubbed = err.replace(world.root().to_str().expect("utf-8"), "<root>");
    insta::assert_snapshot!("engine_pipe_no_engine_json", scrubbed);
    assert!(!world.project().exists(), "the pipe created the project");
    assert!(!world.root().join("run/teapot").exists());
    assert!(world.holder().is_none());
    assert_eq!(
        teapot_test_support::procs::mentioning(world.root()),
        Vec::new()
    );

    // Text: the same error, and a project path with a quote and a space,
    // given through a real shell as `teapot --remote` quotes it (bn-1n7m),
    // arrives whole.
    let dir = world.root().join("it's a project");
    let quoted = teapot_api::shell::word(dir.to_str().expect("utf-8"));
    let out = world
        .prepared("sh")
        .arg("-c")
        .arg(format!(
            "exec {} engine pipe --project {quoted}",
            env!("CARGO_BIN_EXE_teapot")
        ))
        .output()
        .expect("sh runs");
    assert_eq!(code(&out), 2, "{}", stderr(&out));
    assert_eq!(stdout(&out), "");
    let text = stderr(&out).replace(world.root().to_str().expect("utf-8"), "<root>");
    insta::assert_snapshot!("engine_pipe_no_engine_text", text);
    assert!(!dir.exists());
}

/// The lock names one instance and another answers on the socket (a
/// copied project's engine): the pipe refuses with `wrong-engine`, writes
/// nothing on stdout, and exits 2.
#[test]
fn an_engine_that_is_not_the_lock_holder_is_refused_with_nothing_on_stdout() {
    let world = World::new();
    let _wrong =
        crate::test_support::LockedWrongEngine::start(&world.project(), &world.root().join("run"));
    let mut pipe = world.pipe(&["--json"]);
    pipe.hello();
    let (exit, rest, err) = pipe.finish();
    assert_eq!(exit, 2, "{err}");
    assert!(rest.is_empty(), "the pipe wrote {rest:?}");
    let envelope: Value = serde_json::from_str(err.trim()).expect("one JSON line");
    assert_eq!(envelope["error"]["reason"], "wrong-engine", "{envelope:#}");
    assert!(
        crate::json_schema::check(&error_schema(), &envelope).is_empty(),
        "{envelope:#}"
    );
}

/// The socket directory lets others in: the pipe refuses as every client
/// does (`socket-unsafe`), before it connects, with nothing on stdout.
#[test]
fn an_unsafe_socket_directory_is_refused() {
    let world = World::new();
    world.start();
    let dir = world.socket_dir();
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o750)).expect("chmod");
    let mut pipe = world.pipe(&["--json"]);
    pipe.hello();
    let (exit, rest, err) = pipe.finish();
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).expect("chmod back");
    assert_eq!(exit, 2, "{err}");
    assert!(rest.is_empty(), "{rest:?}");
    let envelope: Value = serde_json::from_str(err.trim()).expect("one JSON line");
    assert_eq!(envelope["error"]["reason"], "socket-unsafe", "{envelope:#}");
    world.stop();
}

/// A first frame that is not a hello is refused as input (exit 1) and
/// nothing reaches stdout; end of input before any byte is a clean end.
#[test]
fn the_first_frame_must_be_a_hello() {
    let world = World::new();
    world.start();
    let mut pipe = world.pipe(&["--json"]);
    pipe.request(1, "proxy.status", json!({}));
    let (exit, rest, err) = pipe.finish();
    assert_eq!(exit, 1, "{err}");
    assert!(rest.is_empty(), "{rest:?}");
    assert!(err.contains("\"malformed-frame\""), "{err}");
    let (exit, rest, err) = world.pipe(&[]).finish();
    assert_eq!((exit, rest.len(), err.as_str()), (0, 0, ""));
    world.stop();
}

#[test]
fn help() {
    let world = World::new();
    let out = world
        .command(&["engine", "pipe", "--help"])
        .output()
        .expect("help");
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    insta::assert_snapshot!("engine_pipe_help", stdout(&out));
    let out = world.command(&["engine"]).output().expect("noun");
    assert_eq!(code(&out), 1);
    assert_eq!(stdout(&out), "");
    insta::assert_snapshot!("engine_help", stderr(&out));
    let out = world
        .command(&["engine", "pipe", "--yes"])
        .output()
        .expect("unknown flag");
    assert_eq!(code(&out), 1);
    assert_eq!(stdout(&out), "");
    insta::assert_snapshot!("engine_pipe_unknown_flag", stderr(&out));
}

/// bn-w1ky2 (th-18itch): the pipe makes its start's check again before
/// each request. `--project` names a link to project A, whose engine the
/// pipe reaches; it says in the welcome that it checks each request. A
/// first request runs on A. Then the link is swapped to project B (its own
/// engine runs): the next request, a `scope add`, is not forwarded. The
/// pipe answers it with a `wrong-engine` error frame for its id, as a new
/// pipe's client would be refused, and exits 2. Neither engine ran it.
/// With the link swapped to a directory no engine holds, the answer is
/// `engine-not-running`, as a new pipe's.
#[test]
fn a_request_after_the_project_names_another_engine_is_refused_and_not_run() {
    let world = World::new();
    let (a, b) = (world.root().join("a"), world.root().join("b"));
    for project in [&a, &b] {
        let (exit, value) = world.json_at(
            project,
            &["proxy", "start", "--detach", "--listen", "127.0.0.1:0"],
        );
        assert_eq!(exit, 0, "{value:#}");
    }
    let holder = |dir: &Path| {
        EngineLock::holder(&ProjectDir::new(dir.to_owned()).lock_path())
            .expect("lock readable")
            .expect("an engine holds it")
    };
    let current = world.root().join("current");
    let point = |to: &Path| {
        let new = world.root().join("current.new");
        std::os::unix::fs::symlink(to, &new).expect("a link");
        fs::rename(&new, &current).expect("swapped at once");
    };
    let pipe_to_current = || {
        Pipe::spawn(world.command(&[
            "engine",
            "pipe",
            "--project",
            current.to_str().expect("utf-8"),
            "--json",
        ]))
    };

    point(&a);
    let mut pipe = pipe_to_current();
    pipe.hello();
    let line = pipe.line();
    assert!(
        teapot_api::socket::protocol::pipe_checks_each_request(line.as_bytes()),
        "{line}"
    );
    let ServerFrame::Welcome(welcome) = decode(line.as_bytes(), MAX_SERVER_FRAME).expect("a frame")
    else {
        panic!("not a welcome: {line}");
    };
    assert_eq!(welcome.instance, holder(&a).instance);
    pipe.request(1, "proxy.status", json!({}));
    assert_eq!(done(pipe.frame(), 1).0, 0);

    point(&b);
    pipe.request(2, "scope.add", json!({"target": "never-run.test"}));
    let ServerFrame::Error { id, body, .. } = pipe.frame() else {
        panic!("the request was answered by an engine");
    };
    assert_eq!(id, Some(2));
    assert_eq!(body["error"]["reason"], "wrong-engine", "{body:#}");
    let message = body["error"]["message"].as_str().unwrap_or_default();
    assert!(
        message.contains(&holder(&b).instance) && message.contains(&welcome.instance),
        "{message}"
    );
    let (exit, rest, err) = pipe.finish();
    assert_eq!(exit, 2, "{err}");
    assert!(rest.is_empty(), "{rest:?}");
    for project in [&a, &b] {
        let (exit, value) = world.json_at(project, &["scope", "list"]);
        assert_eq!(exit, 0, "{value:#}");
        assert!(!value.to_string().contains("never-run.test"), "{value:#}");
    }

    // A directory no engine holds.
    point(&a);
    let mut pipe = pipe_to_current();
    pipe.hello();
    let _ = pipe.frame();
    pipe.request(1, "proxy.status", json!({}));
    assert_eq!(done(pipe.frame(), 1).0, 0);
    point(&world.root().join("none"));
    pipe.request(2, "proxy.status", json!({}));
    let ServerFrame::Error { id, body, .. } = pipe.frame() else {
        panic!("the request was answered by an engine");
    };
    assert_eq!(id, Some(2));
    assert_eq!(body["error"]["reason"], "engine-not-running", "{body:#}");
    let (exit, _, err) = pipe.finish();
    assert_eq!(exit, 2, "{err}");

    for project in [&a, &b] {
        let (exit, value) = world.json_at(project, &["proxy", "stop", "--timeout", "10"]);
        assert_eq!(exit, 0, "{value:#}");
    }
    teapot_test_support::procs::wait_none_left(world.root(), GUARD)
        .expect("no process of the test is left");
}

/// bn-w1ky2 (th-18itch): projects `a` and `b` under the world's root, each
/// with its engine running, and a link `current` that names one of them.
struct Two {
    world: World,
    a: PathBuf,
    b: PathBuf,
    current: PathBuf,
}

impl Two {
    fn new() -> Self {
        let world = World::new();
        let (a, b) = (world.root().join("a"), world.root().join("b"));
        for project in [&a, &b] {
            let (exit, value) = world.json_at(
                project,
                &["proxy", "start", "--detach", "--listen", "127.0.0.1:0"],
            );
            assert_eq!(exit, 0, "{value:#}");
        }
        let current = world.root().join("current");
        let two = Self {
            world,
            a,
            b,
            current,
        };
        two.point(&two.a.clone());
        two
    }

    /// The engine lock's holder of `dir`.
    fn holder(dir: &Path) -> teapot_store::lock::Holder {
        EngineLock::holder(&ProjectDir::new(dir.to_owned()).lock_path())
            .expect("lock readable")
            .expect("an engine holds it")
    }

    /// `current` names `to`, swapped in one rename.
    fn point(&self, to: &Path) {
        let new = self.world.root().join("current.new");
        std::os::unix::fs::symlink(to, &new).expect("a link");
        fs::rename(&new, &self.current).expect("swapped at once");
    }

    /// The pipe's welcome: it names `a`'s engine and `a`'s canonical
    /// directory, and says that it checks each request when `checks`.
    fn welcome_from_a(pipe: &mut Pipe, a: &Path, checks: bool) {
        pipe.hello();
        let line = pipe.line();
        assert_eq!(
            teapot_api::socket::protocol::pipe_checks_each_request(line.as_bytes()),
            checks,
            "{line}"
        );
        let root = fs::canonicalize(a).expect("a's directory");
        assert_eq!(
            teapot_api::socket::protocol::pipe_project_root(line.as_bytes()).as_deref(),
            root.to_str(),
            "{line}"
        );
        let ServerFrame::Welcome(welcome) =
            decode(line.as_bytes(), MAX_SERVER_FRAME).expect("a frame")
        else {
            panic!("not a welcome: {line}");
        };
        assert_eq!(welcome.instance, Self::holder(a).instance);
    }

    /// A request the pipe refused: its error frame for `id`, with `reason`,
    /// and the pipe's exit 2.
    fn refused(pipe: Pipe, id: u64, reason: &str) {
        let ServerFrame::Error { id: got, body, .. } = pipe.frame() else {
            panic!("the request was answered by an engine");
        };
        assert_eq!(got, Some(id));
        assert_eq!(body["error"]["reason"], reason, "{body:#}");
        let (exit, rest, err) = pipe.finish();
        assert_eq!(exit, 2, "{err}");
        assert!(rest.is_empty(), "{rest:?}");
    }

    /// `scope list` of `project` does not have `target`.
    fn not_added(&self, project: &Path, target: &str) {
        let (exit, value) = self.world.json_at(project, &["scope", "list"]);
        assert_eq!(exit, 0, "{value:#}");
        assert!(!value.to_string().contains(target), "{value:#}");
    }

    /// Stops `a`'s engine, and `b`'s if it still names its own.
    fn stop(&self, b_too: bool) {
        let mut projects = vec![&self.a];
        if b_too {
            projects.push(&self.b);
        }
        for project in projects {
            let (exit, value) = self
                .world
                .json_at(project, &["proxy", "stop", "--timeout", "10"]);
            assert_eq!(exit, 0, "{value:#}");
        }
    }
}

/// bn-w1ky2 (th-18itch): before each request the pipe makes the whole
/// discovery a new pipe makes, not a check of the lock alone. `current`
/// names `a`; a request runs on `a`. Then `b`'s lock is replaced by a hard
/// link to `a`'s held lock, and `current` names `b`. The lock that
/// `current` leads to still names `a`'s engine, but a new pipe finds `b`'s
/// project ID and socket, where `b`'s engine answers, not the one the lock
/// names: the request is refused (`wrong-engine`) and `a` never runs it.
#[test]
fn a_request_after_the_project_names_a_hard_link_of_the_held_lock_is_refused() {
    let two = Two::new();
    let b_pid = Two::holder(&two.b).pid;
    let mut pipe = Pipe::spawn(two.world.command(&[
        "engine",
        "pipe",
        "--project",
        two.current.to_str().expect("utf-8"),
        "--json",
    ]));
    Two::welcome_from_a(&mut pipe, &two.a, true);
    pipe.request(1, "proxy.status", json!({}));
    assert_eq!(done(pipe.frame(), 1).0, 0);

    let a_lock = ProjectDir::new(two.a.clone()).lock_path();
    let b_lock = ProjectDir::new(two.b.clone()).lock_path();
    let linked = b_lock.with_file_name("lock.linked");
    fs::hard_link(&a_lock, &linked).expect("a hard link");
    fs::rename(&linked, &b_lock).expect("swapped at once");
    assert_eq!(Two::holder(&two.b).instance, Two::holder(&two.a).instance);
    two.point(&two.b);
    pipe.request(2, "scope.add", json!({"target": "never-run.test"}));
    Two::refused(pipe, 2, "wrong-engine");
    two.not_added(&two.a, "never-run.test");

    // `b`'s lock no longer leads to its engine: it is ended by its pid.
    two.stop(false);
    let killed = Command::new("kill")
        .arg(b_pid.to_string())
        .status()
        .expect("kill runs");
    assert!(killed.success());
    teapot_test_support::procs::wait_gone(b_pid, GUARD).expect("b's engine ended");
    teapot_test_support::procs::wait_none_left(two.world.root(), GUARD)
        .expect("no process of the test is left");
}

/// bn-w1ky2 (th-18itch): with nothing changed, the check before each
/// request finds what the pipe reached, and every request runs on the one
/// pipe: with `--project` naming the link, and naming `a` itself.
#[test]
fn with_nothing_changed_every_request_runs_on_one_pipe() {
    let two = Two::new();
    let current = two.current.to_str().expect("utf-8").to_owned();
    let a = two.a.to_str().expect("utf-8").to_owned();
    for args in [
        vec!["engine", "pipe", "--project", current.as_str(), "--json"],
        vec!["engine", "pipe", "--project", a.as_str(), "--json"],
    ] {
        let mut pipe = Pipe::spawn(two.world.command(&args));
        Two::welcome_from_a(&mut pipe, &two.a, true);
        for id in 1..=10 {
            pipe.request(id, "proxy.status", json!({}));
            assert_eq!(done(pipe.frame(), id).0, 0, "request {id} of {args:?}");
        }
        let (exit, rest, err) = pipe.finish();
        assert_eq!(exit, 0, "{err}");
        assert!(rest.is_empty(), "{rest:?}");
    }
    two.stop(true);
    teapot_test_support::procs::wait_none_left(two.world.root(), GUARD)
        .expect("no process of the test is left");
}

/// bn-w1ky2 (th-2v473d): a relative or absent `--project` is found from the
/// directory the pipe starts in, as for every command, whatever `$HOME`
/// is. With `$HOME` in project `b` and the pipe started in `a`, both
/// `--project .` and no `--project` reach `a`'s engine, and requests run
/// there. Such a pipe names `a`'s root in its welcome but does not say
/// that it checks each request, so a client never keeps it.
#[test]
fn a_relative_or_absent_project_is_found_from_the_start_directory_and_never_announced() {
    let two = Two::new();
    for (n, args) in [
        vec!["engine", "pipe", "--project", ".", "--json"],
        vec!["engine", "pipe", "--json"],
    ]
    .into_iter()
    .enumerate()
    {
        let mut pipe = Pipe::spawn({
            let mut command = two.world.command(&args);
            command.env("HOME", &two.b).current_dir(&two.a);
            command
        });
        Two::welcome_from_a(&mut pipe, &two.a, false);
        let target = format!("ran-on-a-{n}.test");
        for id in 1..=2 {
            pipe.request(id, "scope.add", json!({"target": target}));
            assert_eq!(done(pipe.frame(), id).0, 0, "request {id} of {args:?}");
        }
        let (exit, rest, err) = pipe.finish();
        assert_eq!(exit, 0, "{err}");
        assert!(rest.is_empty(), "{rest:?}");
        let (exit, value) = two.world.json_at(&two.a, &["scope", "list"]);
        assert_eq!(exit, 0, "{value:#}");
        assert!(value.to_string().contains(&target), "{value:#}");
        two.not_added(&two.b, &target);
    }
    two.stop(true);
    teapot_test_support::procs::wait_none_left(two.world.root(), GUARD)
        .expect("no process of the test is left");
}
