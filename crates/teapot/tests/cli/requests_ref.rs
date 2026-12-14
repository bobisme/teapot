//! CLI tests of `requests send --ref` and `requests lookup` (bn-1gah): the
//! built binary, a real engine on loopback started with `proxy start
//! --detach`, a private HOME and XDG directories, a pass that lists the
//! loopback origin of the test, and an origin server in this process that
//! counts every request it receives (so a lookup that sent anything, or an
//! engine that sent again after a restart, would show).
//!
//! The crash cases kill the engine with SIGKILL: only the engine this test
//! started, by the pid it wrote in its own project's lock file. Each holds
//! the send at a known point first (a response that never comes, a TLS
//! handshake that never completes, a redirect hop that stalls, the store's
//! write lock held from here) and waits for the evidence of that point
//! before the kill.
//!
//! Every lookup's output is checked against the published schema
//! (`snapshots.rs` lists `requests.lookup` as structural only, for this).
//!
//! Every wait has a hang guard of 30 s or more; nothing asserts a wall-clock
//! duration. Sends go only to `127.0.0.1`.

use std::fs;
use std::io::{ErrorKind, Read as _, Write as _};
use std::net::{TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use serde_json::Value;
use teapot_api::commands::requests::RequestsLookup;
use teapot_store::lock::EngineLock;
use teapot_store::project::ProjectDir;
use teapot_test_support::refused::RefusedPort;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use crate::exit_codes::{code, stderr, stdout};

/// Hang guard of every wait.
pub const GUARD: Duration = Duration::from_secs(45);

/// What the origin saw, shared with its threads.
#[derive(Default)]
struct Seen {
    /// Accepted TCP connections, including ones that send no HTTP bytes.
    connections: AtomicUsize,
    /// The request line of every HTTP request, in arrival order.
    requests: Mutex<Vec<String>>,
    /// Connections that opened with a TLS record.
    tls: AtomicUsize,
    /// `/slow` answers once this is set.
    go: AtomicBool,
    /// `/slow` saw the client close after its answer: the engine read it.
    slow_read: AtomicBool,
    /// Ends every thread.
    stop: AtomicBool,
}

/// A loopback origin. Paths: `/stall` never answers; `/close` reads the
/// whole request and closes without a byte of answer; `/slow` answers 200
/// once [`Seen::go`] is set; `/redir` answers 302 to `/stall`, `/redir-ok`
/// 302 to `/health`; anything else 200 `ok`. A TLS hello is held unanswered.
pub struct Origin {
    seen: Arc<Seen>,
    pub port: u16,
    accept: Option<JoinHandle<()>>,
}

impl Origin {
    fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().expect("addr").port();
        listener.set_nonblocking(true).expect("nonblocking");
        let seen = Arc::new(Seen::default());
        let shared = Arc::clone(&seen);
        let accept = std::thread::spawn(move || {
            while !shared.stop.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        shared.connections.fetch_add(1, Ordering::SeqCst);
                        let seen = Arc::clone(&shared);
                        std::thread::spawn(move || handle(stream, &seen, port));
                    }
                    Err(e) if e.kind() == ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => {}
                }
            }
        });
        Self {
            seen,
            port,
            accept: Some(accept),
        }
    }

    pub fn count(&self) -> usize {
        self.seen.requests.lock().expect("seen").len()
    }

    pub fn connections(&self) -> usize {
        self.seen.connections.load(Ordering::SeqCst)
    }

    pub fn requests(&self) -> Vec<String> {
        self.seen.requests.lock().expect("seen").clone()
    }

    pub fn tls(&self) -> usize {
        self.seen.tls.load(Ordering::SeqCst)
    }
}

impl Drop for Origin {
    fn drop(&mut self) {
        self.seen.stop.store(true, Ordering::SeqCst);
        if let Some(accept) = self.accept.take() {
            let _ = accept.join();
        }
    }
}

/// Reads until the peer closes (or the origin stops).
fn hold(stream: &mut TcpStream, seen: &Seen) {
    let mut buf = [0_u8; 4096];
    let deadline = Instant::now() + Duration::from_secs(300);
    while !seen.stop.load(Ordering::SeqCst) && Instant::now() < deadline {
        match stream.read(&mut buf) {
            Ok(0) => return,
            Ok(_) => {}
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {}
            Err(_) => return,
        }
    }
}

fn handle(mut stream: TcpStream, seen: &Seen, port: u16) {
    stream.set_nonblocking(false).expect("blocking");
    stream
        .set_read_timeout(Some(Duration::from_millis(50)))
        .expect("timeout");
    let mut head = Vec::new();
    let mut buf = [0_u8; 4096];
    let deadline = Instant::now() + GUARD;
    while !head.windows(4).any(|w| w == b"\r\n\r\n") {
        if head.first() == Some(&0x16) {
            seen.tls.fetch_add(1, Ordering::SeqCst);
            hold(&mut stream, seen);
            return;
        }
        if Instant::now() > deadline || seen.stop.load(Ordering::SeqCst) {
            return;
        }
        match stream.read(&mut buf) {
            Ok(0) => return,
            Ok(n) => head.extend_from_slice(&buf[..n]),
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {}
            Err(_) => return,
        }
    }
    let text = String::from_utf8_lossy(&head).into_owned();
    let line = text.lines().next().unwrap_or_default().to_owned();
    // Only bytes that look like an HTTP request count (bn-3n0s: a stray
    // loopback connect is not a request).
    if !line.contains(" HTTP/1.") {
        return;
    }
    let path = line.split(' ').nth(1).unwrap_or_default().to_owned();
    seen.requests.lock().expect("seen").push(line);
    let answer = |stream: &mut TcpStream, bytes: &str| {
        let _ = stream.write_all(bytes.as_bytes());
    };
    match path.as_str() {
        "/stall" => hold(&mut stream, seen),
        // The request was read whole; the connection closes unanswered.
        "/close" => {}
        "/slow" => {
            while !seen.go.load(Ordering::SeqCst) && !seen.stop.load(Ordering::SeqCst) {
                std::thread::sleep(Duration::from_millis(5));
            }
            answer(
                &mut stream,
                "HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\nslow",
            );
            hold(&mut stream, seen);
            seen.slow_read.store(true, Ordering::SeqCst);
        }
        "/redir" => answer(
            &mut stream,
            &format!(
                "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{port}/stall\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            ),
        ),
        "/redir-ok" => answer(
            &mut stream,
            "HTTP/1.1 302 Found\r\nLocation: /health\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        ),
        _ => answer(
            &mut stream,
            "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
        ),
    }
}

pub struct World {
    tmp: tempfile::TempDir,
    pub origin: Origin,
    /// A loopback port the pass lists and nothing listens on.
    pub closed: u16,
    /// bn-7cy2: holds `closed` bound and not listening, so the connection
    /// is refused and no other process can take the port meanwhile.
    _closed_hold: RefusedPort,
    /// bn-6e58: projects added beside `p` (their engines stop with it).
    others: Mutex<Vec<String>>,
    /// bn-1uz5: the log of each background send, by the CLI's pid.
    send_logs: Mutex<Vec<(u32, PathBuf)>>,
}

impl World {
    /// A project, the origin, and an engine under a pass that lists the
    /// origin with a `requests` ceiling of 100. 127.0.0.1 is in scope.
    pub fn new() -> Self {
        Self::with_pass(true)
    }

    /// bn-6e58: a world whose engine starts with no pass when `pass` is
    /// false (the gate then allows everything; 127.0.0.1 is in scope).
    pub fn with_pass(pass: bool) -> Self {
        let tmp = tempfile::tempdir().expect("tempdir");
        for dir in ["bin", "run", "p"] {
            fs::create_dir(tmp.path().join(dir)).expect("dir");
        }
        fs::set_permissions(tmp.path().join("run"), fs::Permissions::from_mode(0o700))
            .expect("chmod");
        // Held, not dropped: a dropped port is free for another process
        // (a parallel check) to answer on (bn-7cy2).
        let closed_hold = RefusedPort::new();
        let closed = closed_hold.port();
        let world = Self {
            tmp,
            origin: Origin::start(),
            closed,
            _closed_hold: closed_hold,
            others: Mutex::default(),
            send_logs: Mutex::default(),
        };
        if pass {
            world.write_pass();
            world.start_engine();
        } else {
            world.start_engine_in("p", None);
        }
        let (exit, value) = world.json(&["scope", "add", "127.0.0.1"]);
        assert_eq!(exit, 0, "{value:#}");
        world
    }

    pub fn root(&self) -> &Path {
        self.tmp.path()
    }

    pub fn dir(&self) -> ProjectDir {
        self.dir_of("p")
    }

    /// bn-6e58: the project directory `name` under the root.
    pub fn dir_of(&self, name: &str) -> ProjectDir {
        ProjectDir::new(self.root().join(name))
    }

    /// bn-6e58: another project `name` beside `p`, its own engine started
    /// on the same pass (or none), 127.0.0.1 in its scope.
    pub fn add_project(&self, name: &str, pass: bool) {
        fs::create_dir(self.root().join(name)).expect("dir");
        self.others.lock().expect("others").push(name.to_owned());
        let path = self.pass_path();
        self.start_engine_in(name, pass.then_some(path.as_path()));
        let (exit, value) = self.json_in(name, &["scope", "add", "127.0.0.1"]);
        assert_eq!(exit, 0, "{value:#}");
    }

    pub fn pass_path(&self) -> PathBuf {
        self.root().join("engagement.pass.toml")
    }

    pub fn write_pass(&self) {
        self.write_pass_with("", 100);
    }

    /// bn-6e58: the pass with `top` (top-level keys, each line ending in a
    /// newline) and a `requests` ceiling of `requests`.
    pub fn write_pass_with(&self, top: &str, requests: u64) {
        let stamp = |at: OffsetDateTime| {
            at.replace_nanosecond(0)
                .expect("ns")
                .format(&Rfc3339)
                .expect("format")
        };
        let now = OffsetDateTime::now_utc();
        let text = format!(
            "format = 1\nid = \"teapot-requests-ref-cli\"\nname = \"teapot requests --ref cli tests\"\n{top}\n\
             [approval]\nowner = \"teapot tests (loopback only)\"\nreference = \"bn-1gah\"\n\
             operator = \"teapot tests\"\nvalid_from = {}\nvalid_until = {}\nrevoked = false\n\n\
             [[destination]]\nlabel = \"origin\"\naddress = \"127.0.0.1\"\nprotocol = \"tcp\"\nports = [{}, {}]\n\n\
             [ceilings]\nrequests = {requests}\n",
            stamp(now - time::Duration::hours(1)),
            stamp(now + time::Duration::days(1)),
            self.origin.port,
            self.closed,
        );
        let path = self.pass_path();
        fs::write(&path, text).expect("pass");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).expect("chmod");
    }

    pub fn start_engine(&self) {
        let path = self.pass_path();
        self.start_engine_in("p", Some(path.as_path()));
    }

    /// bn-6e58: starts project `name`'s engine with `pass`, or with none.
    pub fn start_engine_in(&self, name: &str, pass: Option<&Path>) {
        let pass = pass.map(|p| p.to_string_lossy().into_owned());
        let mut args = vec!["proxy", "start", "--detach", "--listen", "127.0.0.1:0"];
        if let Some(pass) = &pass {
            args.extend(["--pass", pass.as_str()]);
        }
        let (exit, value) = self.json_in(name, &args);
        assert_eq!(exit, 0, "{value:#}");
    }

    /// SIGKILL to the engine this test started (the pid its lock file
    /// names), then waits until the project's lock is free.
    pub fn kill_engine(&self) {
        let holder = EngineLock::holder(&self.dir().lock_path())
            .expect("lock readable")
            .expect("an engine holds the project");
        let status = Command::new("kill")
            .args(["-KILL", &holder.pid.to_string()])
            .status()
            .expect("kill");
        assert!(status.success(), "kill -KILL {}", holder.pid);
        wait_for("the engine to be gone", || {
            EngineLock::holder(&self.dir().lock_path())
                .expect("lock readable")
                .is_none()
        });
    }

    pub fn stop_engine(&self) {
        let (exit, value) = self.json(&["proxy", "stop", "--timeout", "10"]);
        assert_eq!(exit, 0, "{value:#}");
        assert!(
            EngineLock::holder(&self.dir().lock_path())
                .expect("lock")
                .is_none()
        );
    }

    pub fn command(&self, args: &[&str]) -> Command {
        self.command_in("p", args)
    }

    /// bn-6e58: a command for project `name`.
    pub fn command_in(&self, name: &str, args: &[&str]) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_teapot"));
        cmd.args(args)
            .arg("--project")
            .arg(self.root().join(name))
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
            .env("TERM", "xterm")
            .env("NO_COLOR", "1")
            .current_dir(self.root())
            .stdin(Stdio::null());
        cmd
    }

    pub fn run(&self, args: &[&str]) -> Output {
        self.command(args).output().expect("teapot runs")
    }

    /// Runs with `--json`: the exit code and the envelope.
    pub fn json(&self, args: &[&str]) -> (i32, Value) {
        self.json_in("p", args)
    }

    /// bn-6e58: [`Self::json`] for project `name`.
    pub fn json_in(&self, name: &str, args: &[&str]) -> (i32, Value) {
        let mut all = args.to_vec();
        all.push("--json");
        let out = self.command_in(name, &all).output().expect("teapot runs");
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

    /// Starts `requests send` with `args` in the background: its output is
    /// the caller's lost reply. The output goes to `send-<n>.log` in the
    /// root, not away, so a wait that finds the CLI gone can say why
    /// ([`Self::wait_at_origin`]).
    pub fn send_in_background(&self, args: &[&str]) -> std::process::Child {
        let mut all = vec!["requests", "send"];
        all.extend_from_slice(args);
        all.push("--json");
        let mut logs = self.send_logs.lock().expect("send logs");
        let path = self.root().join(format!("send-{}.log", logs.len()));
        let log = fs::File::create(&path).expect("send log");
        let mut command = self.command(&all);
        command.stdout(log.try_clone().expect("clone")).stderr(log);
        let child = command.spawn().expect("spawn send");
        logs.push((child.id(), path));
        child
    }

    /// bn-1uz5: waits until the origin has read each request line in
    /// `lines` (`"GET /stall HTTP/1.1"`), and returns. Not "the origin has
    /// read one request": that count is shared with whatever else reaches
    /// the origin's port, and a wait on `count() == 1` that a second
    /// request overtakes never ends. It fails at once, with what the origin
    /// saw and what the CLI printed, when `send` has ended before the
    /// request arrived (a CLI that failed would otherwise be waited on for
    /// the whole guard), and at the guard with the same evidence.
    pub fn wait_at_origin(&self, send: &mut std::process::Child, lines: &[&str]) {
        self.wait_at_origin_until(send, &format!("{lines:?}"), || {
            let seen = self.origin.requests();
            lines.iter().all(|l| seen.iter().any(|s| s == l))
        });
    }

    /// [`Self::wait_at_origin`] for any condition on the origin.
    pub fn wait_at_origin_until(
        &self,
        send: &mut std::process::Child,
        what: &str,
        reached: impl Fn() -> bool,
    ) {
        let report = |send: &std::process::Child, ended: Option<String>| {
            let path = self
                .send_logs
                .lock()
                .expect("send logs")
                .iter()
                .find(|(pid, _)| *pid == send.id())
                .map(|(_, path)| path.clone());
            let out = path
                .and_then(|path| fs::read_to_string(path).ok())
                .unwrap_or_default();
            format!(
                "no {what} at the origin: the origin saw {:?} ({} connections, {} TLS); the \
                 send {}; its output: {out}",
                self.origin.requests(),
                self.origin.connections(),
                self.origin.tls(),
                ended.map_or_else(|| "was still running".to_owned(), |e| format!("ended: {e}")),
            )
        };
        let deadline = Instant::now() + GUARD;
        loop {
            if reached() {
                return;
            }
            if let Some(status) = send.try_wait().expect("the send's status") {
                // It may have ended just after the origin read it.
                assert!(reached(), "{}", report(send, Some(status.to_string())));
                return;
            }
            assert!(Instant::now() < deadline, "{}", report(send, None));
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    pub fn url(&self, path: &str) -> String {
        format!("http://127.0.0.1:{}{path}", self.origin.port)
    }

    /// The lookup's exit code and envelope, checked against the schema
    /// `teapot schema requests.lookup` publishes (the result on exit 0, the
    /// error otherwise).
    pub fn lookup(&self, reference: &str) -> (i32, Value) {
        self.lookup_in("p", reference)
    }

    /// bn-6e58: [`Self::lookup`] in project `name`.
    pub fn lookup_in(&self, name: &str, reference: &str) -> (i32, Value) {
        let (exit, value) = self.json_in(name, &["requests", "lookup", reference]);
        let info = teapot_api::registry::CommandInfo::of::<RequestsLookup>().expect("lookup");
        let schema = if exit == 0 {
            info.schema().result.clone()
        } else {
            teapot_api::registry::error_schema()
        };
        let errors = crate::json_schema::check(&schema, &value);
        assert!(
            errors.is_empty(),
            "lookup {reference}: {errors:#?}\n{value:#}"
        );
        (exit, value)
    }

    /// The `lookup` object of a lookup that must succeed.
    pub fn found(&self, reference: &str) -> Value {
        self.found_in("p", reference)
    }

    /// bn-6e58: [`Self::found`] in project `name`.
    pub fn found_in(&self, name: &str, reference: &str) -> Value {
        let (exit, value) = self.lookup_in(name, reference);
        assert_eq!(exit, 0, "{value:#}");
        value["lookup"].clone()
    }

    /// bn-6e58: the spend and debit lines of the pass's ledger, one JSON
    /// object each (the header line, which names the pass, left out).
    pub fn ledger(&self) -> Vec<Value> {
        let path = self.root().join("engagement.pass.toml.ledger");
        fs::read_to_string(&path)
            .unwrap_or_default()
            .lines()
            .map(|l| serde_json::from_str::<Value>(l).expect("a ledger line is JSON"))
            .filter(|l| l.get("hallpass_ledger").is_none())
            .collect()
    }

    /// Polls the lookup of `reference` until `done` holds; returns it.
    pub fn wait_lookup(&self, reference: &str, done: impl Fn(&Value) -> bool) -> Value {
        let deadline = Instant::now() + GUARD;
        loop {
            let (exit, value) = self.lookup(reference);
            if exit == 0 && done(&value["lookup"]) {
                return value["lookup"].clone();
            }
            assert!(Instant::now() < deadline, "lookup never matched: {value:#}");
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    pub fn spent(&self) -> u64 {
        let (exit, value) = self.json(&["pass", "show"]);
        assert_eq!(exit, 0, "{value:#}");
        value["pass"]["ceilings"]
            .as_array()
            .and_then(|c| c.iter().find(|c| c["counter"] == "requests"))
            .and_then(|c| c["spent"].as_u64())
            .unwrap_or_else(|| panic!("no requests ceiling: {value:#}"))
    }

    /// bn-6e58: replaces what varies from run to run in a lookup's
    /// `accounting` (the project id in each reference, the pass digest, the
    /// pass's path, the origin's port) with placeholders.
    pub fn steady_accounting(&self, lookup: &mut Value) {
        let mut text = lookup["accounting"].to_string();
        let project = lookup["accounting"]["charges"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|c| c["reference"].as_str())
            .find_map(|r| r.split('/').nth(1).map(str::to_owned));
        if let Some(project) = project {
            text = text.replace(&project, "<project>");
        }
        let digests: Vec<String> = std::iter::once(&lookup["accounting"]["pass"]["digest"])
            .chain(
                lookup["accounting"]["charges"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .map(|c| &c["digest"]),
            )
            .filter_map(|d| d.as_str().map(str::to_owned))
            .collect();
        for digest in digests {
            text = text.replace(&digest, "<digest>");
        }
        text = crate::test_support::normalize_temp_path(&text, self.root(), "<root>")
            .replace(&format!(":{}/tcp", self.origin.port), ":PORT/tcp");
        lookup["accounting"] = serde_json::from_str(&text).expect("accounting");
    }

    pub fn tags_of(&self, flow: u64) -> Vec<String> {
        let (exit, value) = self.json(&["flows", "show", &flow.to_string()]);
        assert_eq!(exit, 0, "{value:#}");
        value["flow"]["tags"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|t| t.as_str().map(str::to_owned))
            .collect()
    }
}

impl Drop for World {
    fn drop(&mut self) {
        let _ = self.command(&["proxy", "stop", "--timeout", "10"]).output();
        let others = std::mem::take(&mut *self.others.lock().expect("others"));
        for name in others {
            let _ = self
                .command_in(&name, &["proxy", "stop", "--timeout", "10"])
                .output();
        }
    }
}

/// Polls `what` (hang guard).
pub fn wait_for(what: &str, mut done: impl FnMut() -> bool) {
    let deadline = Instant::now() + GUARD;
    while !done() {
        assert!(Instant::now() < deadline, "no {what} within {GUARD:?}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

pub fn flow_ids(lookup: &Value) -> Vec<u64> {
    lookup["flows"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|f| f["flow"].as_u64())
        .collect()
}

/// The bone's reproduction: two identical GETs with two references, one
/// reply discarded. Each lookup names its own submission's flow; the origin
/// saw exactly two requests, and the lookups sent none.
#[test]
fn two_identical_sends_are_told_apart_by_their_references_and_a_lookup_sends_nothing() {
    let w = World::new();
    let url = w.url("/health");
    // The first reply is lost: its output is thrown away.
    let mut lost = w.send_in_background(&["GET", &url, "--session", "none", "--ref", "probe-a"]);
    assert!(lost.wait().expect("send").success());
    let (exit, kept) = w.json(&[
        "requests",
        "send",
        "GET",
        &url,
        "--session",
        "none",
        "--ref",
        "probe-b",
    ]);
    assert_eq!(exit, 0, "{kept:#}");
    let b_flow = kept["sent"]["flow"].as_u64().expect("flow");
    assert_eq!(w.origin.count(), 2);

    let before = w.origin.count();
    let a = w.found("probe-a");
    let b = w.found("probe-b");
    assert_eq!(w.origin.count(), before, "a lookup sent something");
    assert_eq!(w.origin.count(), 2);

    assert_eq!(a["state"], "completed", "{a:#}");
    assert_eq!(b["state"], "completed", "{b:#}");
    assert_eq!(flow_ids(&b), vec![b_flow], "{b:#}");
    let a_flows = flow_ids(&a);
    assert_eq!(a_flows.len(), 1, "{a:#}");
    assert_ne!(a_flows[0], b_flow, "the two submissions share a flow");
    assert_eq!(a["flows"][0]["hop"], 0);
    assert_eq!(a["flows"][0]["outcome"], "complete");
    assert_eq!(a["flows"][0]["source"], "record");
    assert_eq!(a["flows"][0]["status"], 200);
    assert_eq!(a["evidence"]["last_recorded"], "completed");
    assert_eq!(a["evidence"]["units_admitted"], 1);
    assert_eq!(a["evidence"]["units_used"], 1);
    assert_eq!(a["evidence"]["dial"], "started");
    assert_eq!(a["evidence"]["engine_running"], true);
    // Each flow carries its own reference's tag.
    assert!(
        w.tags_of(a_flows[0])
            .contains(&"send-ref:probe-a".to_owned())
    );
    assert!(w.tags_of(b_flow).contains(&"send-ref:probe-b".to_owned()));

    // Text and JSON, stable once the times and the engine id are named.
    let mut steady = a.clone();
    let mut names: Vec<(String, &str)> = Vec::new();
    for field in ["recorded_at", "dispatching_at", "ended_at"] {
        if let Some(t) = a["evidence"][field].as_str() {
            names.push((t.to_owned(), "<time>"));
        }
        steady["evidence"][field] = "<time>".into();
    }
    names.push((
        a["evidence"]["engine"].as_str().expect("engine").to_owned(),
        "<engine>",
    ));
    steady["evidence"]["engine"] = "<engine>".into();
    // bn-6e58: the accounting's project id and pass digest.
    let reference = a["accounting"]["charges"][0]["reference"]
        .as_str()
        .expect("a charge");
    let project = reference.split('/').nth(1).expect("project id").to_owned();
    names.push((project, "<project>"));
    names.push((
        a["accounting"]["pass"]["digest"]
            .as_str()
            .expect("digest")
            .to_owned(),
        "<digest>",
    ));
    let clean = |text: &str| {
        let text = crate::test_support::normalize_temp_path(text, w.root(), "<root>");
        let mut text = text;
        // The ids first, then the port only where one stands (bn-kr1b).
        for (from, to) in &names {
            text = text.replace(from.as_str(), to);
        }
        crate::port_text::unport(&text, w.origin.port, "PORT")
    };
    steady["message"] = clean(a["message"].as_str().unwrap_or_default()).into();
    w.steady_accounting(&mut steady);
    insta::assert_json_snapshot!("lookup-completed-json", steady);
    let text = clean(&stdout(&w.run(&["requests", "lookup", "probe-a"])));
    insta::assert_snapshot!("lookup-completed-text", text);
    assert_eq!(w.origin.count(), 2, "a lookup sent something");

    // Offline: the engine stopped, the same answer from the store alone.
    w.stop_engine();
    let offline = w.found("probe-a");
    assert_eq!(offline["state"], "completed");
    assert_eq!(flow_ids(&offline), a_flows);
    assert_eq!(offline["evidence"]["engine_running"], false);
    assert_eq!(w.origin.count(), 2);
}

/// A second send with a reference already recorded is refused before it
/// is admitted: nothing reaches the origin, no unit is spent, and the
/// lookup still shows the first submission.
#[test]
fn a_reused_reference_is_refused_before_dispatch_and_costs_no_unit() {
    let w = World::new();
    let url = w.url("/health");
    let (exit, first) = w.json(&["requests", "send", "GET", &url, "--ref", "once"]);
    assert_eq!(exit, 0, "{first:#}");
    let flow = first["sent"]["flow"].as_u64().expect("flow");
    let (count, units_before) = (w.origin.count(), w.spent());
    assert_eq!((count, units_before), (1, 1));

    let (exit, again) = w.json(&["requests", "send", "GET", &url, "--ref", "once"]);
    assert_eq!(exit, 4, "{again:#}");
    assert_eq!(again["error"]["reason"], "ref-in-use", "{again:#}");
    let fix = again["error"]["fix"].as_str().expect("fix");
    assert!(fix.starts_with("teapot requests lookup once"), "{fix}");
    assert_eq!(w.origin.count(), count, "a refused send reached the origin");
    assert_eq!(w.spent(), units_before, "a refused send spent a unit");

    let found = w.found("once");
    assert_eq!(found["state"], "completed");
    assert_eq!(flow_ids(&found), vec![flow]);

    // A dry run with a reference records nothing and does not use it.
    let (exit, dry) = w.json(&[
        "requests",
        "send",
        "GET",
        &url,
        "--ref",
        "later",
        "--dry-run",
    ]);
    assert_eq!(exit, 0, "{dry:#}");
    assert!(
        dry["advice"]
            .as_array()
            .into_iter()
            .flatten()
            .any(|a| a["type"] == "ref-not-recorded"),
        "{dry:#}"
    );
    let (exit, unknown) = w.lookup("later");
    assert_eq!(exit, 1, "{unknown:#}");
    assert_eq!(unknown["error"]["reason"], "unknown-ref");
    let (exit, sent) = w.json(&["requests", "send", "GET", &url, "--ref", "later"]);
    assert_eq!(exit, 0, "{sent:#}");
    assert_eq!(w.origin.count(), 2);
}

/// A refusal before admission (out of scope): refused with its reason, no
/// flow, the dial not started; distinct from uncertain. The reference is
/// used up by it.
#[test]
fn a_pre_dispatch_refusal_reads_refused_with_its_reason_and_no_flow() {
    let w = World::new();
    let (exit, value) = w.json(&["scope", "clear", "--yes"]);
    assert_eq!(exit, 0, "{value:#}");
    let url = w.url("/health");
    let (exit, refused) = w.json(&["requests", "send", "GET", &url, "--ref", "nope"]);
    assert_eq!(exit, 4, "{refused:#}");
    let reason = refused["error"]["reason"]
        .as_str()
        .expect("reason")
        .to_owned();
    assert_eq!(w.origin.count(), 0);

    let found = w.found("nope");
    assert_eq!(found["state"], "refused", "{found:#}");
    assert_eq!(found["reason"], reason.as_str(), "{found:#}");
    assert_eq!(found["flows"], Value::Array(Vec::new()));
    assert_eq!(found["evidence"]["dial"], "not-started");
    assert_eq!(found["evidence"]["units_admitted"], 0);
    assert_eq!(found["evidence"]["dispatching_at"], Value::Null);
    let mut steady = found;
    for field in ["recorded_at", "ended_at"] {
        steady["evidence"][field] = "<time>".into();
    }
    steady["evidence"]["engine"] = "<engine>".into();
    w.steady_accounting(&mut steady);
    insta::assert_json_snapshot!("lookup-refused-json", steady);

    // Used up: with the scope fixed, the same reference is refused.
    let (exit, value) = w.json(&["scope", "add", "127.0.0.1"]);
    assert_eq!(exit, 0, "{value:#}");
    let (exit, again) = w.json(&["requests", "send", "GET", &url, "--ref", "nope"]);
    assert_eq!(exit, 4, "{again:#}");
    assert_eq!(again["error"]["reason"], "ref-in-use");
    assert_eq!(w.origin.count(), 0);
}

/// A malformed reference is refused at parse with what to type; an unknown
/// one is its own reason and exit code.
#[test]
fn malformed_and_unknown_references_are_refused_with_what_to_type() {
    let w = World::new();
    let url = w.url("/health");
    let long = "x".repeat(129);
    for bad in ["a b", "a/b", "", long.as_str(), "naïve"] {
        let (exit, value) = w.json(&["requests", "send", "GET", &url, "--ref", bad]);
        assert_eq!(exit, 1, "{bad}: {value:#}");
        assert_eq!(value["error"]["reason"], "invalid-ref", "{bad}: {value:#}");
        let fix = value["error"]["fix"].as_str().expect("fix");
        assert!(fix.contains("--ref"), "{fix}");
        let (exit, value) = w.lookup(bad);
        assert_eq!(exit, 1, "{bad}: {value:#}");
        assert_eq!(value["error"]["reason"], "invalid-ref", "{bad}: {value:#}");
    }
    assert_eq!(w.origin.count(), 0);
    let (exit, value) = w.lookup("never-sent");
    assert_eq!(exit, 1, "{value:#}");
    assert_eq!(value["error"]["reason"], "unknown-ref", "{value:#}");
    w.stop_engine();
    let (exit, value) = w.lookup("never-sent");
    assert_eq!(exit, 1, "{value:#}");
    assert_eq!(value["error"]["reason"], "unknown-ref", "{value:#}");
}

/// `--follow`: one reference, every hop's flow in order. A raw-file send
/// takes a reference like any other.
#[test]
fn a_followed_redirect_names_every_hop_and_a_raw_send_takes_a_reference() {
    let w = World::new();
    let (exit, sent) = w.json(&[
        "requests",
        "send",
        "GET",
        &w.url("/redir-ok"),
        "--follow",
        "2",
        "--ref",
        "hops",
    ]);
    assert_eq!(exit, 0, "{sent:#}");
    let found = w.found("hops");
    assert_eq!(found["state"], "completed", "{found:#}");
    let hop_flows: Vec<u64> = sent["sent"]["hops"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|h| h["flow"].as_u64())
        .collect();
    assert_eq!(hop_flows.len(), 2, "{sent:#}");
    assert_eq!(flow_ids(&found), hop_flows, "{found:#}");
    // bn-z8rh: the shared `flow_ids` lists the redirect hops in order.
    assert_eq!(
        sent["sent"]["flow_ids"],
        serde_json::json!(hop_flows),
        "{sent:#}"
    );
    assert_eq!(found["flows"][0]["hop"], 0);
    assert_eq!(found["flows"][1]["hop"], 1);
    assert_eq!(found["flows"][0]["status"], 302);
    assert_eq!(found["flows"][1]["status"], 200);
    assert_eq!(found["evidence"]["units_used"], 2);

    let raw = w.root().join("req.http");
    fs::write(
        &raw,
        format!(
            "GET /health HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n",
            w.origin.port
        ),
    )
    .expect("raw");
    let (exit, sent) = w.json(&[
        "requests",
        "send",
        "--raw-file",
        &raw.to_string_lossy(),
        &w.url("/"),
        "--ref",
        "raw-1",
    ]);
    assert_eq!(exit, 0, "{sent:#}");
    let found = w.found("raw-1");
    assert_eq!(found["state"], "completed", "{found:#}");
    assert_eq!(
        flow_ids(&found),
        vec![sent["sent"]["flow"].as_u64().expect("flow")]
    );
    assert_eq!(w.origin.count(), 3);
}

/// The audit row of the send holds the reference as typed.
#[test]
fn the_audit_row_of_a_referenced_send_keeps_the_reference() {
    let w = World::new();
    let (exit, sent) = w.json(&[
        "requests",
        "send",
        "GET",
        &w.url("/health?token=T1"),
        "--ref",
        "audit:1",
    ]);
    assert_eq!(exit, 0, "{sent:#}");
    let (exit, again) = w.json(&[
        "requests",
        "send",
        "GET",
        &w.url("/health"),
        "--ref",
        "audit:1",
    ]);
    assert_eq!(exit, 4, "{again:#}");
    w.stop_engine();
    let conn = teapot_store::open::open_read(&w.dir()).expect("open");
    let rows = teapot_store::audit::recent(&conn, 50).expect("audit");
    let sends: Vec<_> = rows
        .iter()
        .filter(|r| r.command == "requests.send")
        .collect();
    assert_eq!(sends.len(), 2, "{rows:#?}");
    for row in &sends {
        let args: Value = serde_json::from_str(&row.args).expect("args");
        assert_eq!(args["ref"], "audit:1", "{}", row.args);
        assert!(!row.args.contains("T1"), "{}", row.args);
    }
    assert!(
        sends
            .iter()
            .any(|r| r.reason.as_deref() == Some("ref-in-use")),
        "{sends:#?}"
    );
}

/// Window: admitted, the dial started, no request byte written (a TLS
/// handshake the origin never answers). After a kill: uncertain,
/// dispatching, the dial may have started, no flow; never completed. The
/// next engine sends nothing again.
#[test]
fn a_kill_during_the_dial_reads_uncertain_with_no_flow_and_nothing_is_sent_again() {
    let w = World::new();
    let url = format!("https://127.0.0.1:{}/x", w.origin.port);
    let mut send = w.send_in_background(&["GET", &url, "--ref", "dial"]);
    w.wait_at_origin_until(&mut send, "TLS hello", || w.origin.tls() >= 1);
    let live = w.wait_lookup("dial", |l| l["state"] == "in-progress");
    assert_eq!(live["evidence"]["last_recorded"], "dispatching", "{live:#}");
    w.kill_engine();
    let _ = send.wait();

    let offline = w.found("dial");
    assert_eq!(offline["state"], "uncertain", "{offline:#}");
    assert_eq!(offline["evidence"]["last_recorded"], "dispatching");
    assert_eq!(offline["evidence"]["dial"], "may-have-started");
    assert_eq!(offline["evidence"]["units_admitted"], 1);
    assert_eq!(offline["evidence"]["engine_running"], false);
    assert_eq!(offline["flows"], Value::Array(Vec::new()));
    // bn-6e58: the debit was made before the dial: charged 1, used unknown.
    assert_eq!(offline["accounting"]["established"], false, "{offline:#}");
    assert_eq!(offline["accounting"]["why"], "record-incomplete");
    assert_eq!(offline["accounting"]["units"]["charged"], 1);
    assert_eq!(offline["accounting"]["units"]["used"], Value::Null);
    let mut steady = offline.clone();
    for field in ["recorded_at", "dispatching_at"] {
        steady["evidence"][field] = "<time>".into();
    }
    let engine = offline["evidence"]["engine"]
        .as_str()
        .expect("engine")
        .to_owned();
    steady["evidence"]["engine"] = "<engine>".into();
    steady["message"] = offline["message"]
        .as_str()
        .unwrap_or_default()
        .replace(&engine, "<engine>")
        .replace(
            offline["evidence"]["dispatching_at"]
                .as_str()
                .unwrap_or("-"),
            "<time>",
        )
        .into();
    w.steady_accounting(&mut steady);
    insta::assert_json_snapshot!("lookup-uncertain-json", steady);

    w.start_engine();
    let after = w.found("dial");
    assert_eq!(after["state"], "uncertain", "{after:#}");
    assert_eq!(after["evidence"]["engine"], engine.as_str());
    assert_eq!(w.origin.tls(), 1, "the next engine dialled again");
    assert_eq!(w.origin.count(), 0);
}

/// Window: the request written, the response stalled. After a kill:
/// uncertain, dispatching, the dial started, the flow (by its tag); after
/// the restart the same, the flow recovered as interrupted. Nothing is sent
/// again.
#[test]
fn a_kill_during_the_exchange_reads_uncertain_with_the_flow_and_nothing_is_sent_again() {
    let w = World::new();
    let mut send = w.send_in_background(&["POST", &w.url("/stall"), "--body", "x", "--ref", "mid"]);
    w.wait_at_origin(&mut send, &["POST /stall HTTP/1.1"]);
    let live = w.wait_lookup("mid", |l| {
        l["state"] == "in-progress" && !flow_ids(l).is_empty()
    });
    let flow = flow_ids(&live)[0];
    w.kill_engine();
    let _ = send.wait();

    let offline = w.found("mid");
    assert_eq!(offline["state"], "uncertain", "{offline:#}");
    assert_eq!(offline["evidence"]["last_recorded"], "dispatching");
    assert_eq!(offline["evidence"]["dial"], "started");
    assert_eq!(flow_ids(&offline), vec![flow]);
    assert_eq!(offline["flows"][0]["source"], "tag");
    assert_eq!(offline["flows"][0]["outcome"], Value::Null);

    w.start_engine();
    let after = w.found("mid");
    assert_eq!(after["state"], "uncertain", "{after:#}");
    assert_eq!(flow_ids(&after), vec![flow]);
    assert_eq!(after["flows"][0]["state"], "interrupted", "{after:#}");
    assert_eq!(w.origin.count(), 1, "the next engine sent it again");
}

/// Window: between redirect hops (the second hop stalls). After a kill:
/// uncertain with both hops' flows, in order.
#[test]
fn a_kill_between_redirect_hops_reads_uncertain_with_each_committed_hop() {
    let w = World::new();
    let mut send =
        w.send_in_background(&["GET", &w.url("/redir"), "--follow", "3", "--ref", "chain"]);
    w.wait_at_origin(&mut send, &["GET /redir HTTP/1.1", "GET /stall HTTP/1.1"]);
    let live = w.wait_lookup("chain", |l| flow_ids(l).len() == 2);
    assert_eq!(live["state"], "in-progress", "{live:#}");
    let flows = flow_ids(&live);
    w.kill_engine();
    let _ = send.wait();
    let offline = w.found("chain");
    assert_eq!(offline["state"], "uncertain", "{offline:#}");
    assert_eq!(flow_ids(&offline), flows);
    assert!(flows[0] < flows[1]);
    // bn-6e58: both hops were debited before their dial, in order.
    let accounting = &offline["accounting"];
    assert_eq!(accounting["why"], "record-incomplete", "{offline:#}");
    assert_eq!(accounting["units"]["charged"], 2, "{offline:#}");
    assert_eq!(accounting["units"]["used"], Value::Null);
    assert_eq!(accounting["charges"][0]["hop"], 0);
    assert_eq!(accounting["charges"][1]["hop"], 1);
    assert_eq!(accounting["charges"][1]["recorded"], true);
    w.start_engine();
    assert_eq!(w.found("chain")["state"], "uncertain");
    assert_eq!(
        w.origin.requests(),
        vec![
            "GET /redir HTTP/1.1".to_owned(),
            "GET /stall HTTP/1.1".to_owned()
        ]
    );
}

/// Window: the response read, its flow not yet stored (the store's write
/// lock is held from here, so nothing more commits). After a kill:
/// uncertain, never completed.
#[test]
fn a_kill_after_the_response_before_it_is_stored_reads_uncertain() {
    let w = World::new();
    let mut send = w.send_in_background(&["GET", &w.url("/slow"), "--ref", "late"]);
    w.wait_at_origin(&mut send, &["GET /slow HTTP/1.1"]);
    let at_origin = w.found("late");
    assert_eq!(
        at_origin["accounting"]["charges"][0]["recorded"], true,
        "{at_origin:#}"
    );
    w.wait_lookup("late", |l| {
        l["state"] == "in-progress" && !flow_ids(l).is_empty()
    });
    // Hold the write lock: from here the engine commits nothing.
    let conn = teapot_store::annotate::Connection::open(w.dir().db_path()).expect("open");
    conn.busy_timeout(GUARD).expect("busy");
    conn.execute_batch("BEGIN IMMEDIATE").expect("write lock");
    w.origin.seen.go.store(true, Ordering::SeqCst);
    wait_for("the engine to read the answer", || {
        w.origin.seen.slow_read.load(Ordering::SeqCst)
    });
    w.kill_engine();
    let _ = send.wait();
    conn.execute_batch("ROLLBACK").expect("release");
    drop(conn);

    let offline = w.found("late");
    assert_eq!(offline["state"], "uncertain", "{offline:#}");
    assert_eq!(offline["evidence"]["last_recorded"], "dispatching");
    assert_eq!(offline["evidence"]["ended_at"], Value::Null);
    assert_eq!(flow_ids(&offline).len(), 1, "{offline:#}");
    w.start_engine();
    assert_eq!(w.found("late")["state"], "uncertain");
    assert_eq!(w.origin.count(), 1);
}

/// Window: recorded, not yet admitted. The engine cannot be held there from
/// outside, so the row is written as that engine would leave it (through
/// the store's own function, under the lock, the engine stopped): the
/// lookup says uncertain, never admitted, the dial not started.
#[test]
fn a_reference_left_recorded_by_a_gone_engine_reads_uncertain_and_not_dialled() {
    let w = World::new();
    w.stop_engine();
    {
        let dir = w.dir();
        let acquired = dir.acquire("gone-engine").expect("acquire");
        let conn = teapot_store::open::open_write(&dir, &acquired.lock).expect("open");
        let now = i64::try_from(OffsetDateTime::now_utc().unix_timestamp_nanos()).expect("ns");
        teapot_store::send_refs::record(&conn, "early", "gone-engine", now).expect("record");
    }
    let found = w.found("early");
    assert_eq!(found["state"], "uncertain", "{found:#}");
    assert_eq!(found["evidence"]["last_recorded"], "recorded");
    assert_eq!(found["evidence"]["dial"], "not-started");
    assert_eq!(found["evidence"]["units_admitted"], 0);
    assert_eq!(found["evidence"]["engine"], "gone-engine");
    w.start_engine();
    assert_eq!(w.found("early")["state"], "uncertain");
    let (exit, again) = w.json(&[
        "requests",
        "send",
        "GET",
        &w.url("/health"),
        "--ref",
        "early",
    ]);
    assert_eq!(exit, 4, "{again:#}");
    assert_eq!(again["error"]["reason"], "ref-in-use");
    assert_eq!(w.origin.count(), 0);
}

/// Replaces the times and the engine id of a lookup with placeholders.
pub fn steadied(found: &Value) -> Value {
    let mut steady = found.clone();
    let engine = found["evidence"]["engine"]
        .as_str()
        .unwrap_or("-")
        .to_owned();
    let mut message = found["message"]
        .as_str()
        .unwrap_or_default()
        .replace(&engine, "<engine>");
    for field in ["recorded_at", "dispatching_at", "ended_at"] {
        if let Some(at) = found["evidence"][field].as_str() {
            message = message.replace(at, "<time>");
            steady["evidence"][field] = "<time>".into();
        }
    }
    steady["evidence"]["engine"] = "<engine>".into();
    steady["message"] = message.into();
    steady
}

/// The origin reads the whole request and closes without answering: the
/// send exits 2 (`outcome-unknown`) and the reference ends `failed`, never
/// `refused`: the request reached the target. Its flow is the record's.
#[test]
fn a_request_read_whole_and_closed_unanswered_reads_failed_with_its_flow() {
    let w = World::new();
    let (exit, sent) = w.json(&[
        "requests",
        "send",
        "GET",
        &w.url("/close"),
        "--ref",
        "closed",
    ]);
    assert_eq!(exit, 2, "{sent:#}");
    assert_eq!(sent["error"]["reason"], "outcome-unknown", "{sent:#}");
    assert_eq!(w.origin.count(), 1);

    let found = w.found("closed");
    assert_eq!(found["state"], "failed", "{found:#}");
    assert_eq!(found["reason"], "outcome-unknown");
    assert_eq!(found["evidence"]["last_recorded"], "failed");
    assert_eq!(found["evidence"]["dial"], "started");
    assert_eq!(found["evidence"]["units_admitted"], 1);
    assert_eq!(found["evidence"]["units_used"], 1);
    assert_eq!(
        found["flows"].as_array().map(Vec::len),
        Some(1),
        "{found:#}"
    );
    assert_eq!(found["flows"][0]["source"], "record");
    assert_eq!(found["flows"][0]["hop"], 0);
    assert_eq!(found["flows"][0]["outcome"], "unknown");
    assert_eq!(found["flows"][0]["present"], true);
    let mut steady = steadied(&found);
    steady["flows"][0]["flow"] = "<flow>".into();
    steady["message"] = steady["message"]
        .as_str()
        .unwrap_or_default()
        .replace(&found["flows"][0]["flow"].to_string(), "<flow>")
        .into();
    w.steady_accounting(&mut steady);
    insta::assert_json_snapshot!("lookup-failed-json", steady);
    assert_eq!(w.origin.count(), 1, "the lookup sent it again");
}

/// The origin never answers and `--timeout 1` ends the wait: `failed`
/// (`outcome-unknown`), with the flow, never `refused`.
#[test]
fn a_response_timeout_reads_failed_with_its_flow() {
    let w = World::new();
    let (exit, sent) = w.json(&[
        "requests",
        "send",
        "GET",
        &w.url("/stall"),
        "--timeout",
        "1",
        "--ref",
        "slowpoke",
    ]);
    assert_eq!(exit, 2, "{sent:#}");
    assert_eq!(sent["error"]["reason"], "outcome-unknown", "{sent:#}");
    let found = w.found("slowpoke");
    assert_eq!(found["state"], "failed", "{found:#}");
    assert_eq!(found["reason"], "outcome-unknown");
    assert_eq!(found["evidence"]["dial"], "started");
    assert_eq!(found["flows"][0]["source"], "record", "{found:#}");
    assert_eq!(found["flows"][0]["outcome"], "unknown");
    assert_eq!(w.origin.count(), 1);
}

/// Nothing listens on the port: the connection is refused before a byte of
/// the request could be written, so the reference reads `refused` after
/// admission (`dial: started`: a connect was tried), with no flow.
#[test]
fn a_refused_connection_reads_refused_with_no_flow() {
    let w = World::new();
    let url = format!("http://127.0.0.1:{}/x", w.closed);
    let (exit, sent) = w.json(&["requests", "send", "GET", &url, "--ref", "nobody"]);
    assert_ne!(exit, 0, "{sent:#}");
    let reason = sent["error"]["reason"].as_str().expect("reason").to_owned();
    let found = w.found("nobody");
    assert_eq!(found["state"], "refused", "{found:#}");
    assert_eq!(found["reason"], reason.as_str());
    assert_eq!(found["evidence"]["last_recorded"], "refused");
    assert_eq!(found["evidence"]["dial"], "started");
    assert_eq!(found["evidence"]["units_admitted"], 1);
    assert_eq!(found["evidence"]["units_used"], Value::Null);
    assert_eq!(found["flows"], Value::Array(Vec::new()));
    assert_eq!(w.origin.count(), 0);
}

/// bn-1uz5: a send that ends before its request reaches the origin (here:
/// refused at a closed port) ends the wait at once and says what the CLI
/// printed, where the old `count() == 1` wait ran out the 45 s guard
/// knowing nothing.
#[test]
#[should_panic(expected = "ended: exit status")]
fn a_wait_for_the_origin_stops_at_once_when_the_send_has_ended() {
    let w = World::new();
    let url = format!("http://127.0.0.1:{}/x", w.closed);
    let mut send = w.send_in_background(&["GET", &url, "--ref", "gone"]);
    let started = Instant::now();
    let guard = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        w.wait_at_origin(&mut send, &["GET /x HTTP/1.1"]);
    }));
    let Err(why) = guard else {
        panic!("the wait ended with no request at the origin");
    };
    assert!(started.elapsed() < GUARD / 2, "the wait ran to its guard");
    let text = why.downcast_ref::<String>().cloned().unwrap_or_default();
    assert!(
        text.contains("refused"),
        "the CLI's output is missing: {text}"
    );
    std::panic::resume_unwind(why);
}

/// The CLI process is killed mid-exchange and the engine keeps running: the
/// engine cancels the command (its caller went away), so no end is
/// recorded and the running engine's lookup says `uncertain` (not
/// `in-progress`, not `refused`), with the flow by its tag. Nothing is sent
/// again.
#[test]
fn a_caller_killed_mid_exchange_reads_uncertain_while_the_engine_runs() {
    let w = World::new();
    let mut send = w.send_in_background(&["GET", &w.url("/stall"), "--ref", "orphan"]);
    w.wait_at_origin(&mut send, &["GET /stall HTTP/1.1"]);
    let live = w.wait_lookup("orphan", |l| {
        l["state"] == "in-progress" && !flow_ids(l).is_empty()
    });
    let flow = flow_ids(&live)[0];
    // The test's own child: the CLI, never the engine.
    send.kill().expect("kill the CLI");
    let _ = send.wait();

    let found = w.wait_lookup("orphan", |l| l["state"] != "in-progress");
    assert_eq!(found["state"], "uncertain", "{found:#}");
    assert_eq!(found["evidence"]["engine_running"], true);
    assert_eq!(found["evidence"]["last_recorded"], "dispatching");
    assert_eq!(found["evidence"]["dial"], "started");
    assert_eq!(found["evidence"]["ended_at"], Value::Null);
    assert_eq!(flow_ids(&found), vec![flow]);
    assert_eq!(found["flows"][0]["source"], "tag");
    assert!(
        found["message"]
            .as_str()
            .unwrap_or_default()
            .contains("ended the send"),
        "{found:#}"
    );
    assert!(
        EngineLock::holder(&w.dir().lock_path())
            .expect("lock")
            .is_some()
    );
    assert_eq!(w.origin.count(), 1, "it was sent again");
}
